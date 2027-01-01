# SPDX-License-Identifier: MIT
"""Sending data through a link."""

import collections
import contextlib
import errno
import os
import pathlib
import socket
import struct
import tempfile
import threading
import unittest
import unittest.mock

from vasama import changes, lab, streams

UUID = "a1b2c3d4-0000-4000-8000-000000000002"


def end(device="0-3", **kwargs):
    return {"device": device, "uuid": UUID, "in_hopid": 10, "out_hopid": 11, "send": True, "receive": True,
            **kwargs}


def command(step="run", ends=None, seconds=1, **kwargs):
    return {"operation": "test-data", "step": step, "ends": ends or [end()], "seconds": seconds, "run": 5,
            **kwargs}


class Check(unittest.TestCase):
    def test_check(self):
        for good in (command(), command("reserve", seconds=0), command(ends=[end(), end("0-501")])):
            changes.check(good)
            self.assertIn("0-3", changes.describe(good))
        for bad in (
            command("other"), command(seconds=0), command(seconds=16), command(seconds=True), command(run=-1),
            command(ends=[end(), end()]), command(ends=[end(str(i)) for i in range(3)]), {**command(), "ends": []},
            command(ends=[end("../x")]), command(ends=[end(uuid="../x")]), command(ends=[end(in_hopid=7)]),
            command(ends=[end(out_hopid=64)]), command(more=1),
        ):
            with self.assertRaises(ValueError, msg=bad):
                changes.check(bad)


class Data(unittest.TestCase):
    def pair(self, relay=None):
        """Returns two connected ends. The function changes frames on the way."""
        ends = list(socket.socketpair())
        if relay:
            others = list(socket.socketpair())
            source, target = ends[1], others[0]
            ends[1] = others[1]

            def run():
                number = 0
                with contextlib.suppress(OSError):
                    while frame := source.recv(streams.FRAME, socket.MSG_WAITALL):
                        frame = relay(number, frame)
                        number += 1
                        if frame:
                            target.sendall(frame)

            threading.Thread(target=run, daemon=True).start()
            for s in (source, target):
                self.addCleanup(s.close)
        for s in ends:
            self.addCleanup(s.close)
        return [s.fileno() for s in ends]

    def transfer(self, relay=None, seconds=0.05, run=5):
        a, b = self.pair(relay)
        found = {}
        thread = threading.Thread(target=lambda: found.update(streams.send(a, run, seconds)))
        thread.start()
        result = streams.receive(b, run, seconds)
        thread.join()
        return {**result, "sent": found["sent"]}

    def test_good(self):
        result = self.transfer()
        self.assertGreater(result["sent"], 0)
        self.assertEqual(result["received"], result["sent"] + streams.CHUNK)
        self.assertEqual([result[k] for k in ("errors", "lost", "wrong", "problem")], [0, 0, 0, ""])
        self.assertGreater(result["rate"], 0)

    def test_lost(self):
        for lost in ({3}, {0}, {15, 16}, {5, 40, 41, 42}, set(range(20, 60))):
            result = self.transfer(lambda n, f: None if n in lost else f)
            self.assertEqual([result[k] for k in ("lost", "wrong", "problem")], [len(lost), 0, ""], lost)

    def test_end_is_lost(self):
        """The frame that tells how many there are can be lost too. Otherwise there would not be enough to read."""
        held = collections.deque()

        def relay(number, frame):
            number, i = streams.HEADER.unpack_from(frame)[1:]
            if number == streams.LAST:
                return None if i < 3 else frame
            held.append(frame)
            return held.popleft() if len(held) > streams.FRAMES - 3 else None

        result = self.transfer(relay)
        self.assertEqual([result[k] for k in ("lost", "wrong", "problem")], [3, 0, ""])

    def test_wrong(self):
        def change(number, frame):
            return frame[:100] + bytes([frame[100] ^ 1]) + frame[101:] if number in (7, 33) else frame

        result = self.transfer(change)
        self.assertEqual([result[k] for k in ("lost", "wrong", "problem")], [0, 2, ""])

    def test_previous_run(self):
        a, b = self.pair()
        old = streams.HEADER.pack(4, 9, 2).ljust(streams.FRAME, b"x")
        os.write(a, old * 3)
        thread = threading.Thread(target=streams.send, args=(a, 5, 0.05))
        thread.start()
        result = streams.receive(b, 5, 0.05)
        thread.join()
        self.assertEqual([result[k] for k in ("lost", "wrong", "problem")], [0, 0, ""])

    def test_damaged(self):
        a, b = self.pair()
        real, count = os.readv, [0]

        def readv(fd, buffers):
            count[0] += 1
            if count[0] in (2, 3):
                real(fd, [bytearray(streams.FRAME)])
                raise OSError(errno.EIO, "damaged")
            return real(fd, [buffers[0][:streams.FRAME]])

        thread = threading.Thread(target=streams.send, args=(a, 5, 0.02))
        thread.start()
        with unittest.mock.patch("os.readv", readv):
            result = streams.receive(b, 5, 0.02)
        thread.join()
        self.assertEqual([result[k] for k in ("errors", "lost", "wrong", "problem")], [2, 0, 0, ""])

    def test_nothing_comes(self):
        a, b = self.pair()
        with unittest.mock.patch.multiple(streams, START_TIME=0.05, IDLE_TIME=0.05):
            self.assertIn("nothing", streams.receive(b, 5, 1)["problem"])
            os.write(a, streams.HEADER.pack(5, 0, 0).ljust(streams.FRAME))
            self.assertIn("stopped", streams.receive(b, 5, 1)["problem"])

    def test_both_directions(self):
        a, b = self.pair()
        ends = [end("0-3"), end("0-501")]
        with unittest.mock.patch.object(streams, "EXTRA_TIME", 4):
            results = streams.run_test({"0-3": a, "0-501": b}, ends, 5, 0)
            self.assertTrue(lab.matches(results, [streams.DATA]))
            self.assertEqual([(r["device"], r["problem"], r["received"]) for r in results],
                             [("0-3", "", streams.CHUNK), ("0-501", "", streams.CHUNK)])
            self.assertNotIn("error", streams.describe_data(results).replace("no errors", ""))

    def test_latency(self):
        a, b = self.pair()
        os.write(b, streams.HEADER.pack(4, 0, 0).ljust(streams.FRAME))  # From the previous run
        ends = [end("0-3", receive=False), end("0-501", send=False)]
        results = streams.run_test({"0-3": a, "0-501": b}, ends, 5, 1, "latency")
        self.assertTrue(lab.matches(results, [streams.DATA]))
        self.assertEqual([r["problem"] for r in results], ["", ""])
        self.assertIsNone(results[1]["latency"])
        latency = results[0]["latency"]
        self.assertLessEqual(0, latency["typical"])
        self.assertLessEqual(latency["typical"], latency["slow"])
        self.assertLessEqual(latency["slow"], latency["worst"])
        self.assertIn("round trip", streams.describe_data(results))
        with unittest.mock.patch.multiple(streams, START_TIME=0.1):
            self.assertIn("nothing", streams.ping(a, 6, 1)["problem"])

    def test_sender_is_stopped(self):
        a, b = self.pair()
        with unittest.mock.patch.multiple(streams, START_TIME=0.2, EXTRA_TIME=2):
            # Nobody sends to the first one, and nobody reads what it sends.
            result = streams.run_test({"0-3": a}, [end()], 5, 1)[0]
        self.assertIn("nothing", result["problem"])
        self.assertIn("stuck", result["problem"])


class Reserve(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = pathlib.Path(directory.name)
        patch = unittest.mock.patch.multiple(
            streams, DEVICES=root / "devices", CONFIGFS=root, CONFIG=root / "stream", SOCKET=str(root / "s"),
            SERVICE_TIME=0)
        patch.start()
        self.addCleanup(patch.stop)
        (root / "stream").mkdir()
        for name, key in (("0-3.0", "network"), ("0-3.1", "stream")):
            (root / "devices" / name).mkdir(parents=True)
            (root / "devices" / name / "key").write_text(key + "\n")
        (root / "devices/0-3").mkdir()
        (root / "devices/0-3/unique_id").write_text(UUID + "\n")
        self.path = root / "stream/0-3.1/vasama"

    def test_reserve(self):
        streams.run(command("reserve", seconds=0))
        self.assertEqual(streams.hopids("0-3"), [10, 11])
        with self.assertRaisesRegex(ValueError, "not there"):
            streams.run(command("reserve", [end(uuid="1")], 0))
        with self.assertRaisesRegex(ValueError, "in use"):
            streams.run(command(ends=[end(in_hopid=12)]))
        with self.assertRaisesRegex(ValueError, "not open"):
            streams.run(command())
        for opened, works in (([10, 11], True), ([12, 13], False)):
            with unittest.mock.patch.object(streams, "ask", return_value=({"open": {"0-3": opened}}, [])):
                with contextlib.nullcontext() if works else self.assertRaisesRegex(ValueError, "in use"):
                    streams.run(command("reserve", seconds=0))

    def test_old_configuration(self):
        """The number can be different after the other host has been connected again."""
        old = streams.CONFIG / "0-3.0/vasama"
        old.mkdir(parents=True)
        for name in ("in_hopid", "out_hopid"):
            (old / name).write_text("5")
        with self.assertRaisesRegex(ValueError, "not been reserved"):
            streams.config("0-3")
        streams.run(command("reserve", seconds=0))
        self.assertEqual(streams.hopids("0-3"), [10, 11])

    def test_keeper(self):
        # Goes through the real process that keeps the streams.
        ours, theirs = socket.socketpair()
        for s in (ours, theirs):
            self.addCleanup(s.close)
        streams.run(command("reserve", seconds=0))
        # Everything is closed in the new process, so it has to be opened there.
        def loop(device):
            a, b = socket.socketpair()
            self.kept = b
            def echo():
                with contextlib.suppress(OSError):
                    while data := b.recv(1 << 16):
                        b.sendall(data)
            threading.Thread(target=echo, daemon=True).start()
            return a.detach()

        with unittest.mock.patch.object(streams, "open_stream", loop):
            self.assertEqual(streams.run(command("open", seconds=0)), [])
        self.assertEqual(streams.ask({"step": "status"}), ({"open": {"0-3": [10, 11]}}, []))
        for _ in range(2):
            result = streams.run(command(run=struct.unpack("<I", os.urandom(4))[0]))[0]
            self.assertEqual([result[k] for k in ("errors", "lost", "wrong", "problem")], [0, 0, 0, ""])
            self.assertGreater(result["received"], 1 << 20)
        # This one is a loop so it sends back by itself.
        result = streams.run(command("latency"))[0]
        self.assertEqual(result["problem"], "")
        self.assertGreater(result["latency"]["count"], 0)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
            s.connect(streams.SOCKET)
            pid = struct.unpack("iII", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
        os.kill(pid, 15)
