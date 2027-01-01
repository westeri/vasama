# SPDX-License-Identifier: MIT
"""Database and kernel log."""

import contextlib
import io
import json
import os
import pathlib
import re
import tempfile
import threading
import types
import unittest
import unittest.mock

from vasama import agent, collector, database, kernellog

from .test_network import host


def message(seq, text="thunderbolt 0-1: new device found", level=6, time=None):
    return {"seq": seq, "time": 1000.0 + seq if time is None else time, "timestamp": float(seq),
            "level": level, "text": text}


class Database(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = pathlib.Path(directory.name)
        self.database = database.Database(self.directory / "vasama.db")
        self.addCleanup(self.database.close)

    def seqs(self, **kwargs):
        return [int(m["timestamp"]) for m in self.database.find_log(**kwargs)[0]]

    def test_same_name(self):
        """USB devices and routers can have the same name."""
        for action, find in (("removed", self.database.removed), ("added", self.database.added_at)):
            self.database.add_events(5, "a", [(action, "Mouse (1-1)", "USB"), (action, "Hub (1-1)", "USB, 2 more behind it")])
            self.assertFalse(find("a", "1-1", 1))
            self.database.add_events(6, "a", [(action, "Dock (1-1)", "20 Gb/s x2")])
            self.assertTrue(find("a", "1-1", 1))

    def test_expected_when_offline(self):
        self.database.add_events(5, "a", [("removed", "Agent", "")])
        self.database.add_events(6, "a", [("changed", "Expected topology", "removed")])
        self.assertEqual(self.database.offline_since("a", 7), 5)

    def test_private(self):
        self.database.add_events(1, "a", [("added", "x", "")])
        for path in self.directory.iterdir():
            self.assertEqual(path.stat().st_mode & 0o077, 0, path)

    def test_import(self):
        event = {"time": 1.5, "host": "a", "action": "added", "what": "x", "details": "y"}
        change = {"time": 2.5, "host": "a", "who": "me", "action": "done",
                  "command": {"operation": "reset-port"}, "message": ""}
        events, changes = self.directory / "history.jsonl", self.directory / "changes.jsonl"
        events.write_text(json.dumps(event) + "\n" + '{"time": 1')
        changes.write_text(json.dumps(change) + "\n")
        for _ in range(2):
            self.database.import_files(events, changes)
            self.assertEqual(self.database.events(10), [{"id": 1, **event}])
            self.assertEqual(self.database.changes(), [{**change, "margins": []}])
        self.assertTrue(pathlib.Path(f"{events}.old").exists())

    def test_reset(self):
        path, old = self.directory / "vasama.db", self.directory / "history.jsonl.old"
        kept = self.directory / "agents.json"
        self.database.add_events(1, "a", [("added", "x", "")])
        for p in (old, kept):
            p.write_text("{}")

        def reset(yes=True, answer=""):
            with unittest.mock.patch("builtins.input", side_effect=[answer]), \
                    contextlib.redirect_stdout(io.StringIO()):
                collector.reset(types.SimpleNamespace(directory=self.directory, yes=yes))

        with self.assertRaisesRegex(SystemExit, "in use"):
            reset()
        self.assertEqual(len(self.database.events(10)), 1)
        self.database.close()
        for answer in ("", "n", EOFError):
            with self.assertRaisesRegex(SystemExit, "Nothing"):
                reset(False, answer)
        self.assertTrue(path.exists() and old.exists())
        reset(False, "y")
        self.assertEqual(list(self.directory.iterdir()), [kept])
        reset()  # Nothing there

        path.write_bytes(b"broken" * 1000)
        reset()
        self.assertFalse(path.exists())
        new = database.Database(path)
        self.addCleanup(new.close)
        self.assertEqual(new.events(10), [])

    def test_version(self):
        self.database.connection.execute("PRAGMA user_version = 99")
        with self.assertRaises(ValueError):
            database.Database(self.directory / "vasama.db")

    def test_documentation(self):
        """All the tables are described in the beginning of the module."""
        tables = self.database.connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        described = re.findall(r"^([a-z]+(?:, [a-z]+)*)  ", database.__doc__, re.M)
        self.assertEqual(sorted(n for d in described for n in d.split(", ")), sorted(n for n, in tables))

    def test_speeds(self):
        def add(time, seconds, rate, send=True, uuid="1", problem=""):
            ends = [{"device": "0-1", "uuid": uuid, "send": send, "receive": True}]
            self.database.add_change(time, "a", "", "done",
                                     {"operation": "test-data", "step": "run", "seconds": seconds, "ends": ends},
                                     "", [], [{"device": "0-1", "rate": rate, "problem": problem}])
        add(100, 10, 10)
        add(120, 10, 20)
        add(125.2, 5, 50)  # The same test
        add(150, 10, 7, send=False)
        add(170, 10, 8, uuid="2")
        add(190, 10, 9, problem="closed")
        self.assertEqual(self.database.speeds("a", "0-1", "1", True), [
            {"time": 125.2, "rate": 30, "seconds": 15}, {"time": 100, "rate": 10, "seconds": 10}])
        self.assertEqual(len(self.database.speeds("a", "0-1", "1", True, 1)), 1)
        self.assertEqual([r["rate"] for r in self.database.speeds("a", "0-1", "1", False)], [7])
        self.assertEqual(self.database.speeds("b", "0-1", "1", True), [])

    def test_latencies(self):
        latency = {"count": 5, "typical": 20.5, "slow": 30, "worst": 40, "pause": 80}
        for i, (host, device, uuid, value) in enumerate((
                ("a", "0-1", "1", latency), ("a", "0-1", "1", None), ("a", "0-1", "2", latency),
                ("b", "0-1", "1", latency), ("a", "0-1", "1", {**latency, "typical": 21}))):
            self.database.add_change(i, host, "me", "done", {"ends": [{"device": device, "uuid": uuid}]}, "", [],
                                     [{"device": device, "latency": value}])
        self.assertEqual([(r["time"], r["typical"]) for r in self.database.latencies("a", "0-1", "1")],
                         [(4, 21), (0, 20.5)])

    def test_upgrade(self):
        self.database.add_events(1, "a", [("added", "x", "")])
        drop = ["DROP TABLE states; DROP TABLE topologies;", "DROP TABLE traces;", "DROP TABLE reads;"]
        index = "DROP INDEX events_host;"
        runs = index + "DROP TABLE runs;"
        data = runs + "ALTER TABLE changes DROP COLUMN data;"
        for old in (data + "".join(drop) + "PRAGMA user_version = 1",
                    data + "".join(drop[:2]) + "PRAGMA user_version = 2",
                    data + drop[0] + "PRAGMA user_version = 3", data + "DROP TABLE states; PRAGMA user_version = 4",
                    runs + "DROP TABLE states; PRAGMA user_version = 5",
                    runs + "PRAGMA user_version = 6", index + "PRAGMA user_version = 7", ""):
            self.database.changes()  # Finds out what the other one changed
            self.database.connection.executescript(old)
            other = database.Database(self.directory / "vasama.db")
            self.addCleanup(other.close)
            self.assertEqual(len(other.events(10)), 1)
            self.assertEqual(other.find_read(1), None)
            self.assertEqual(other.find_trace(1), None)
            self.assertEqual(other.find_topologies(1), {})

    def test_crash(self):
        def message(seq, time, timestamp, text):
            return {"seq": seq, "time": time, "timestamp": timestamp, "level": 4, "text": text}

        day = database.CRASH_TIME
        self.database.add_log("a", "old", [message(0, 100, 5.000001, "same")])
        self.database.add_log("b", "other", [message(0, 3 * day, 5.000001, "same")])
        self.database.add_log("a", "new", [message(0, 3 * day, 5.000001, "same")])
        crash = [message(0, 3 * day, 4, "not sent"), message(1, 3 * day + 1, 5.000001, "same"),
                 message(2, 3 * day + 2, 6, "panic")]
        # The first boot is too old and the other one is from another host.
        self.assertEqual([m["text"] for m in self.database.add_crash("a", crash)], ["not sent", "panic"])
        self.assertEqual(self.database.next_message("a", "new"), 3)
        self.assertEqual(self.database.add_crash("a", crash), [])
        # Nothing from this one was sent before.
        self.assertEqual(len(self.database.add_crash("c", crash)), 3)
        self.assertEqual(self.database.next_message("c", f"crash-{3 * day - 4}"), 3)

    def test_warnings_after(self):
        for boot, first in (("1", 0), ("2", 0), ("1", 2)):
            self.database.add_log("a", boot, [
                {"seq": first + i, "time": i, "timestamp": i, "level": 4 + i, "text": f"{boot}-{first + i}"}
                for i in range(2)])
        self.assertEqual([m["text"] for m in self.database.warnings_after(0)["a"]], ["1-0", "1-2", "2-0"])
        self.assertEqual([m["text"] for m in self.database.warnings_after(2)["a"]], ["1-2", "2-0"])
        self.assertEqual(self.database.warnings_after(self.database.last_message()), {})

    def test_old_reads_are_removed(self):
        place = {"host": "a", "device": "0-0", "uuid": "1", "adapter": 0, "space": "config",
                 "retimer": None}
        with unittest.mock.patch.object(database, "MAX_READS", 2):
            for i in range(4):
                self.database.add_read(i, place, [i])
        self.assertEqual([r["time"] for r in self.database.reads(place)], [3, 2])
        self.assertEqual(self.database.find_read(4)["registers"], [3])

    def test_topologies(self):
        self.assertEqual(self.database.first_topology(), None)
        self.assertEqual(self.database.last_topology("a"), None)
        for when, name, value in ((10.04, "a", 1), (20, "b", 2), (30, "a", 3)):
            number = self.database.save_topology(when, name, {"value": value})
        self.assertEqual(self.database.save_topology(40, "a", {"value": 4}, number), number)
        self.assertEqual(self.database.last_topology("a"), (number, {"value": 4}))
        self.assertEqual(self.database.first_topology(), 10)
        for when, values in ((9, {}), (10, {"a": 1}), (25, {"a": 1, "b": 2}), (30, {"a": 4, "b": 2})):
            found = self.database.find_topologies(when)
            self.assertEqual({k: v["value"] for k, v in found.items()}, values)
        with unittest.mock.patch.object(database, "MAX_TOPOLOGIES", 1):
            self.database.save_topology(50, "a", {"value": 5})
        self.assertEqual(self.database.find_topologies(45), {"b": {"value": 2}})

    def test_state_after_buses_changed(self):
        def add(time, usb, boot="x", **values):
            return self.database.save_topology(time, "a", {
                **host(), "time": time, "buses": {"boot": boot, "pci": [], "usb": usb}, **values})

        number = self.database.add_state(101, "a", add(100, []), "change", b"{}")
        add(106, ["hub"])
        add(110, ["hub", "disk"])
        for time in 105, 107, 200:
            with self.subTest(time=time):
                self.assertEqual(self.database.state_at("a", time)["id"], number)
        self.assertIsNone(self.database.next_topology("a", 101))

        # Same devices again but there was something else in between.
        add(300, [], nodes=[])
        add(400, ["hub", "disk"])
        self.assertEqual(self.database.state_at("a", 299)["id"], number)
        self.assertIsNone(self.database.state_at("a", 350))
        self.assertIsNone(self.database.state_at("a", 450))
        self.assertEqual(self.database.next_topology("a", 101), 300)

        # The registers can be different after a boot.
        number = self.database.add_state(401, "a", self.database.last_topology("a")[0], "change", b"{}")
        add(500, ["hub", "disk"], boot="y")
        self.assertEqual(self.database.state_at("a", 499)["id"], number)
        self.assertIsNone(self.database.state_at("a", 550))

    def test_peers(self):
        (router,) = host()["nodes"]
        peer = {**router, "id": "0-1", "kind": "xdomain", "route": 1, "uuid": "other"}
        self.database.save_topology(5, "a", host(nodes=[router, peer]))
        self.assertEqual(self.database.peers(), {})  # It is not known what that is
        self.database.save_topology(6, "b", host("other"))
        self.assertEqual(self.database.peers(), {(5, "a", "0-1"): "b"})

    def test_events_text(self):
        for i, what in enumerate(("Dock (0-1)", "Dock_2 (0-3)", "100% (0-5)")):
            self.database.add_events(i, "alpha", [("added", what, "20 Gb/s x2"), ("removed", what, "")])

        def times(text, **values):
            return [e["time"] for e in self.database.events(9, text=text, **values)]
        self.assertEqual(times("dock added"), [1, 0])
        self.assertEqual(times("ALPHA gb/s"), [2, 1, 0])
        self.assertEqual((times("k_"), times("0%"), times("\\"), times("nothing")), ([1, 1], [2, 2], [], []))
        self.assertEqual(times("dock added", before=(1, 0)), [0])
        self.assertEqual([e["time"] for e in self.database.events_around(0.5, 4, text="dock added")], [1, 0])

    def test_events_around(self):
        for i in range(10):
            self.database.add_events(i, "a", [("added" if i % 2 else "removed", "Agent", "")])
        self.assertEqual([e["time"] for e in self.database.events_around(5, 4)], [7, 6, 5, 4])

        def times(**values):
            return [e["time"] for e in self.database.events(2, **values)]
        last = self.database.events(1)[0]
        self.assertEqual(times(before=(last["time"], last["id"])), [last["time"] - 1, last["time"] - 2])
        first = self.database.events_around(5, 2)[1]
        self.assertEqual(times(newer=(first["time"], first["id"])), [7, 6])
        self.assertEqual(times(show="problems"), [])
        self.database.add_events(6.5, "a", [("error", "Kernel", "x"), ("done", "Reset", "")])
        self.assertEqual(times(show="problems"), [6.5])
        self.assertEqual([e["action"] for e in self.database.events(9, "changes", (6.6, 0), (6, 1000))], ["error"])
        self.assertEqual(self.database.offline_since("a", 4.5), 4)
        self.assertEqual(self.database.offline_since("a", 5), None)
        # The switch can be used when the host is not there.
        self.database.add_events(4.1, "a", [("requested", "Connect", ""), ("done", "Connect", ""), ("failed", "Connect", "")])
        self.assertEqual(self.database.offline_since("a", 4.5), 4)
        self.assertEqual(self.database.offline_since("b", 4.5), None)
        self.database.add_events(4.2, "a", [("removed", "Hub", "")])
        self.assertEqual(self.database.offline_since("a", 4.5), None)

    def test_clock_goes_backwards(self):
        for when, value in ((100, 1), (60, 2)):
            number = self.database.save_topology(when, "a", {"value": value})
            self.database.add_state(when, "a", number, "change", b"{}")
        with unittest.mock.patch("vasama.history.is_same_state", lambda a, b: a == b):
            for when, value in ((70, 2), (110, 2)):
                self.assertEqual(self.database.find_topologies(when), {"a": {"value": value}})
                self.assertEqual(self.database.state_at("a", when)["time"], 60)
            self.assertIsNone(self.database.next_topology("a", 70))  # That was before this one
            # The clock was wrong only for a while. This must not hide the earlier ones.
            for when, value in ((200, 3), (300, 4), (5, 5), (400, 6)):
                number = self.database.save_topology(when, "a", {"value": value})
                self.database.add_state(when, "a", number, "change", b"{}")
            for when, value, state in ((250, 3, 200), (350, 4, 300), (450, 6, 400)):
                self.assertEqual(self.database.find_topologies(when), {"a": {"value": value}})
                self.assertEqual(self.database.state_at("a", when)["time"], state)

    def test_removed_trace(self):
        """The ID is not used again, and the removed ones do not count."""
        add = lambda: self.database.add_trace(1, "a", {"entries": [], "raw": ""})
        with unittest.mock.patch.object(database, "MAX_TRACES", 2):
            kept, removed = add(), add()
            for _ in range(5):
                self.database.remove_trace(removed)
                self.assertGreater(number := add(), removed)
                removed = number
            self.assertEqual([t["id"] for t in self.database.traces("a")], [removed, kept])
            last = add()
            self.assertEqual([t["id"] for t in self.database.traces("a")], [last, removed])

    def test_traces_around(self):
        for i in range(10):
            self.database.add_trace(i, "a", {"entries": [], "raw": ""})
        self.database.add_trace(5, "b", {"entries": [], "raw": ""})
        with unittest.mock.patch.object(database, "SHOWN_TRACES", 4):
            self.assertEqual([t["time"] for t in self.database.traces("a")], [9, 8, 7, 6])
            self.assertEqual([t["time"] for t in self.database.traces("a", 4)], [5, 4, 3, 2])
            self.assertEqual([t["time"] for t in self.database.traces("a", 20)], [9, 8])

    def test_log(self):
        self.assertEqual(self.database.add_log("a", "boot1", []), 0)
        self.assertEqual(self.database.add_log("a", "boot1", [message(3), message(7)]), 8)
        # The same ones again.
        self.assertEqual(self.database.add_log("a", "boot1", [message(7), message(9)]), 10)
        self.assertEqual(self.database.add_log("a", "boot2", []), 0)
        self.database.add_log("b", "boot1", [message(5, "100% wrong", 3)])
        self.assertEqual(self.seqs(), [3, 5, 7, 9])
        self.assertEqual(self.seqs(hosts=["a"]), [3, 7, 9])
        self.assertEqual(self.seqs(hosts=["a", "b", "c"]), [3, 5, 7, 9])
        self.assertEqual(self.seqs(text="NEW DEVICE"), [3, 7, 9])
        self.assertEqual(self.seqs(text="0%"), [5])
        self.assertEqual(self.seqs(text="t_u"), [])
        self.assertEqual(self.seqs(level=4), [5])
        self.assertEqual(self.seqs(newer=(1005, 0), count=2), [5, 7])
        self.assertEqual(self.seqs(count=2), [7, 9])
        found, last = self.database.find_log(count=2)
        self.assertEqual(self.seqs(before=(found[0]["time"], found[0]["id"])), [3, 5])
        self.assertEqual(self.seqs(newer=(found[0]["time"], found[0]["id"])), [9])
        self.assertEqual(self.seqs(after=last), [])
        self.database.add_log("a", "boot2", [message(1)])
        self.assertEqual(self.seqs(after=last), [1])

    def test_prune(self):
        with (unittest.mock.patch.object(database, "MAX_LOG", 10),
              unittest.mock.patch.object(database, "PRUNE", 5)):
            for i in range(0, 50, 5):
                self.database.add_log("a", "boot", [message(i + j) for j in range(5)])
        self.assertEqual(self.seqs(), list(range(40, 50)))


class KernelLog(unittest.TestCase):
    def test_record(self):
        for record, expected in (
            (b"6,10,1500000,-;thunderbolt 0-1: new device found\n SUBSYSTEM=thunderbolt\n",
             (10, 1.5, 6, "thunderbolt 0-1: new device found")),
            (b"4,11,1500000,-;something\\xc3\\xa4 failed", (11, 1.5, 4, "something\u00e4 failed")),
            (b"6,12,1500000,-;eth0: link up", None),
            (b"6,14,1500000,-;pci 0000:02:01.0: enabling", (14, 1.5, 6, "pci 0000:02:01.0: enabling")),
            (b"6,15,1500000,-;pci_bus 0000:02: resource 0", (15, 1.5, 6, "pci_bus 0000:02: resource 0")),
            (b"6,16,1500000,-;igc 0000:03:00.0 eth0: pci 0000:03", None),
            (b"30,13,1500000,-;thunderbolt from user space", None),
            (b"garbage", None),
        ):
            found = kernellog.parse_record(record, everything=False)
            self.assertEqual(found and tuple(found[k] for k in ("seq", "timestamp", "level", "text")),
                             expected)
        self.assertIsNotNone(kernellog.parse_record(b"6,12,1500000,-;eth0: link up"))

    def test_saved_crashes(self):
        with tempfile.TemporaryDirectory() as directory:
            def save(name, when, text):
                path = pathlib.Path(directory) / name
                path.write_text(text)
                os.utime(path, (when, when))

            self.assertEqual(kernellog.saved_crashes(directory, 9000), [])
            save("dmesg-efi_pstore-1", 5000, "Panic#1 Part1\n<1>[  101.500000][   T12] BUG: foo\n"
                 "<6>[  101.600000] eth0: link up\n<0>[  102.000000] Kernel panic - not syncing: foo\n")
            save("dmesg-efi_pstore-2", 5000, "Panic#1 Part2\n<6>[   90.000000] thunderbolt 0-1: x\n"
                 "<30>[   91.000000] thunderbolt from user space\n")
            # The same crash is saved again right after.
            save("dmesg-efi_pstore-6", 5000, "Oops#1 Part1\n<1>[  101.500000][   T12] BUG: foo\n")
            save("dmesg-efi_pstore-7", 5001, "Panic#2 Part1\n<0>[  102.000000] Kernel panic - not syncing: foo\n"
                 "<4>[  102.500000] foo\n")
            # This is from another boot.
            save("dmesg-efi_pstore-8", 6000, "Oops#1 Part1\n<1>[  50.000000] BUG: foo\n")
            save("dmesg-efi_pstore-3.enc.z", 5000, "x")
            save("console-efi_pstore-4", 5000, "<0>[    1.000000] BUG: x\n")
            # This is from the current boot.
            save("dmesg-efi_pstore-5", 9500, "Oops#1 Part1\n<1>[  500.000000] BUG: bar\n")
            self.assertEqual(kernellog.saved_crashes(directory, 9000), [[
                {"timestamp": 90, "time": 4988, "level": 6, "text": "thunderbolt 0-1: x"},
                {"timestamp": 101.5, "time": 4999.5, "level": 1, "text": "BUG: foo"},
                {"timestamp": 102, "time": 5000, "level": 0, "text": "Kernel panic - not syncing: foo"},
                {"timestamp": 102.5, "time": 5001, "level": 4, "text": "foo"},
            ], [
                {"timestamp": 50, "time": 6000, "level": 1, "text": "BUG: foo"},
            ]])
            self.assertEqual(kernellog.saved_crashes(f"{directory}/x"), [])

    def test_clock_offset(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "debug"
            self.assertEqual(kernellog.clock_offset(path), 0)
            path.write_text("Sched Debug Version: v0.11\nktime     : 1000.5\n"
                            "sched_clk   : 9.0\ncpu_clk    : 2800.5\n")
            self.assertEqual(kernellog.clock_offset(path), 1.8)

    def test_clock_after_sleep(self):
        with tempfile.TemporaryDirectory() as directory:
            path, boot = pathlib.Path(directory) / "kmsg", pathlib.Path(directory) / "boot"
            boot.write_text("x")
            path.write_text("")
            log = kernellog.KernelLog(path=path, boot_id=boot)
            self.addCleanup(os.close, log.fd)

            def read(real, monotonic, slept, offset, timestamp):
                record = b"4,1,%d,-;x" % (timestamp * 1e6)
                with (unittest.mock.patch.object(kernellog, "clock_offset", return_value=offset),
                      unittest.mock.patch.object(kernellog.os, "read", side_effect=[record, BlockingIOError]),
                      unittest.mock.patch.multiple(
                          kernellog.time, time=lambda: real, monotonic=lambda: monotonic,
                          clock_gettime=lambda clock: monotonic + slept)):
                    return log.read()[0]["time"]

            self.assertEqual(read(1000, 100, 0, 2, 102), 1000)
            # The host slept 20 s, and the clock of the log was running.
            self.assertEqual(read(1021, 101, 20, 22, 123), 1021)
            # Or it was not.
            self.assertEqual(read(1042, 102, 40, 22, 124), 1042)

    def test_state(self):
        state = types.SimpleNamespace(boot_time=100, dmesg=lambda: [
            types.SimpleNamespace(timestamp=1.25, level=None, text="x")])
        self.assertEqual(kernellog.from_state(state), [
            {"seq": 0, "time": 101.25, "timestamp": 1.25, "level": None, "text": "x"}])
        state.dmesg = lambda: None
        self.assertEqual(kernellog.from_state(state), [])


class LogLoop(unittest.TestCase):
    """The agent sends to a collector that is not always there."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = collector.Store(directory.name)
        self.collector = collector.Collector(self.store)
        self.addCleanup(self.collector.database.close)
        self.store.write(self.store.agents, {"id": {"name": "a"}})
        self.collector.refresh()

    def run_loop(self, batches, failures=(), live=False):
        failures = list(failures)
        requests = []

        def request(path, body):
            requests.append(json.loads(body))
            if failures:
                failure = failures.pop(0)
                if isinstance(failure, Exception):
                    raise failure
                if failure:
                    return failure, b""
            return 200, json.dumps({"next": self.collector.add_log("id", json.loads(body))}).encode()

        read_end, write_end = os.pipe()
        def write():
            with os.fdopen(write_end, "wb") as f:
                for messages in batches:
                    f.write(json.dumps({"boot": "boot", "messages": messages}).encode() + b"\n")

        # The pipe does not have room for all of them.
        writer = threading.Thread(target=write)
        writer.start()
        self.addCleanup(writer.join)
        with (unittest.mock.patch.object(agent.time, "sleep"),
              contextlib.suppress(OSError)):
            agent.log_loop(types.SimpleNamespace(request=request), read_end, live)
        return requests

    def stored(self):
        return [int(m["timestamp"]) for m in self.collector.database.find_log()[0]]

    def test_continue(self):
        self.collector.database.add_log("a", "boot", [message(0), message(1)])
        requests = self.run_loop([[message(i) for i in range(5)]])
        self.assertEqual([[m["seq"] for m in r["messages"]] for r in requests], [[], [2, 3, 4]])
        self.assertEqual(self.stored(), [0, 1, 2, 3, 4])

    def test_failures(self):
        self.run_loop([[message(0), message(1)], [message(2)]],
                      [OSError("down"), None, 403, None, OSError("down")])
        self.assertEqual(self.stored(), [0, 1, 2])

    def test_many(self):
        count = 2 * agent.LOG_BATCH + 10
        requests = self.run_loop([[message(i) for i in range(100)]] + [[message(i) for i in range(100, count)]])
        self.assertLessEqual(max(len(r["messages"]) for r in requests), collector.MAX_MESSAGES)
        self.assertEqual(self.collector.database.add_log("a", "boot", []), count)

    def test_network_does_not_block(self):
        """The other end of the pipe must be able to write even if nothing can be sent."""
        blocked = threading.Event()
        self.addCleanup(blocked.set)
        read_end, write_end = os.pipe()
        client = types.SimpleNamespace(request=lambda *a: blocked.wait(20) and (404, b""))
        threading.Thread(target=agent.log_loop, args=(client, read_end), daemon=True).start()

        def write():
            with os.fdopen(write_end, "wb") as f:
                for i in range(20):
                    messages = [message(i * 500 + j) for j in range(500)]
                    f.write(json.dumps({"boot": "boot", "messages": messages}).encode() + b"\n")

        writer = threading.Thread(target=write, daemon=True)
        writer.start()
        writer.join(5)
        self.assertFalse(writer.is_alive())

    def test_clock(self):
        with unittest.mock.patch.object(agent.time, "time", return_value=500.0):
            self.run_loop([[message(0, time=499.0)]], live=False)
        self.assertEqual(self.collector.database.find_log()[0][0]["time"], 499.0)
        with unittest.mock.patch.object(collector.time, "time", return_value=2000.0):
            self.collector.add_log("id", {"boot": "x", "now": 500.0, "messages": [message(0, time=499.0)]})
        self.assertEqual(self.collector.database.find_log()[0][-1]["time"], 1999.0)

    def test_clock_delay(self):
        """How long it takes to get here must not move the messages."""
        def add(seq, now, delay):
            with unittest.mock.patch.object(collector.time, "time", return_value=now + 1000 + delay):
                self.collector.add_log("id", {"boot": "x", "now": now, "messages": [message(seq, time=now)]})
            newest = max(self.collector.database.find_log()[0], key=lambda m: m["id"])
            return round(newest["time"] - now, 3)

        self.assertEqual(add(0, 500.0, 0.001), 1000.001)
        self.assertEqual(add(1, 501.0, 0.02), 1000.001)
        self.assertEqual(add(2, 502.0, 0), 1000)
        # The same is used for the packets.
        self.assertEqual(self.collector.clock_offset("id", 1000.3), 1000)
        self.assertEqual(self.collector.clock_offset("other", 7), 7)
        # The clock was set, to either direction.
        self.assertEqual(add(3, 400.0, 60), 1060)
        self.assertEqual(add(4, 600.0, -5), 995)
        # The old ones are forgotten.
        for _ in range(collector.CLOCK_COUNT):
            self.collector.clock_offset("id", 995.1)
        self.assertEqual(self.collector.clock_offset("id", 995.2), 995.1)

    def test_invalid(self):
        good = {"boot": "x", "now": 1.0, "messages": [message(1)]}
        for bad in ({**good, "boot": "a b"}, {**good, "now": float("nan")}, {**good, "extra": 1},
                    {**good, "messages": [message(-1)]}, {**good, "messages": [message(1 << 63)]},
                    {**good, "messages": [message(1, level=9)]},
                    {**good, "messages": [message(1, text="x" * 3000)]},
                    {**good, "messages": [message(i) for i in range(501)]}):
            with self.assertRaises(ValueError):
                self.collector.add_log("id", bad)
        self.assertEqual(self.stored(), [])
