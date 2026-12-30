# SPDX-License-Identifier: MIT
"""Counting packets of the tunnels."""

import io
import json
import pathlib
import socket
import tempfile
import types
import unittest
import unittest.mock

from vasama import agent, changes, counters, lab


class Tune:
    """Works like tbtools.tune, that is not always there."""

    def __init__(self, broken=None):
        self.active = []
        self.broken = broken

    def counters(self, *, domain):
        if domain == self.broken:
            raise OSError("failed to load the BPF program")
        self.active.append(domain)
        return types.SimpleNamespace(close=lambda: self.active.remove(domain))


def patch(tune, domains=(0,)):
    devices = [types.SimpleNamespace(domain=d) for d in domains]
    tools = types.SimpleNamespace(find_devices=lambda: devices, **({"tune": tune} if tune else {}))
    return unittest.mock.patch.dict("sys.modules", tbtools=tools)


class Counters(unittest.TestCase):
    def test_check(self):
        changes.check({"operation": "count-packets", "enabled": True})
        for command in ({"operation": "count-packets"}, {"operation": "count-packets", "enabled": 1}):
            with self.assertRaises(ValueError):
                changes.check(command)

    def test_domains(self):
        tune = Tune()
        with patch(tune, (0, 5)):
            active = counters.start()
        self.assertEqual(tune.active, [0, 1, 2, 3, 4, 5])
        counters.stop(active)
        self.assertEqual((tune.active, active), ([], []))

    def test_fails(self):
        tune = Tune(broken=2)
        with patch(tune), self.assertRaises(OSError):
            counters.start()
        self.assertEqual(tune.active, [])

    def test_supported(self):
        with tempfile.TemporaryDirectory() as directory:
            btf = pathlib.Path(directory)
            with patch(Tune()), unittest.mock.patch.multiple(counters, BUS=btf, BTF=btf):
                self.assertFalse(counters.is_supported())
                (btf / "vmlinux").write_bytes(b"x\0other\0")
                self.assertFalse(counters.is_supported())
                (btf / "thunderbolt").write_bytes(b"x\0counter_preference\0y")
                self.assertTrue(counters.is_supported())
                with patch(None):
                    self.assertFalse(counters.is_supported())
                    with self.assertRaises(ValueError):
                        counters.start()

    def test_clear(self):
        """Each adapter that counts is cleared once."""
        cleared = []

        def hop(number, in_hop, enabled):
            registers = [types.SimpleNamespace(name="PATH_CS_1", offset=in_hop * 2 + 1, fields=lambda: {"Counter Enable": enabled})]
            return types.SimpleNamespace(
                in_hop=in_hop, device=types.SimpleNamespace(kernel_name="0-0"), in_adapter=types.SimpleNamespace(
                    number=number, path_registers=registers, clear_counters=lambda: cleared.append(number)))

        def tools(*hops):
            tunnel = types.SimpleNamespace(paths=[types.SimpleNamespace(hops=hops)])
            return unittest.mock.patch.dict("sys.modules", tbtools=types.SimpleNamespace(find_tunnels=lambda: [tunnel]))

        with tools(hop(1, 8, 1), hop(1, 9, 1), hop(2, 8, 0), hop(3, 8, 1)):
            self.assertEqual(changes.run({"operation": "clear-counters"}), [])
        self.assertEqual(cleared, [1, 3])
        with tools(hop(2, 8, 0)), self.assertRaises(ValueError):
            counters.clear()

    def test_agent(self):
        """It is on until it is stopped, and the host tells about it."""
        output, tune = io.BytesIO(), Tune()
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with ours, theirs, patch(tune), unittest.mock.patch("os.fork", side_effect=AssertionError):
            reader = agent.Reader(output, "", ours, allow_changes=True)
            reader.send({"time": 1, "nodes": []})

            def ask(enabled):
                command = {"operation": "count-packets", "enabled": enabled}
                theirs.send(json.dumps({"id": "1", "command": command}).encode())
                reader.start_change()
                result = json.loads(agent.receive_answer(theirs, {"id": "1"}))
                self.assertTrue(lab.matches(result, changes.RESULT))
                return result["done"], len(tune.active), b'"counting": true' in output.getvalue().splitlines()[-1]

            self.assertEqual([ask(e) for e in (True, True, False, False)],
                             [(True, 4, True)] * 2 + [(True, 0, False)] * 2)
            tune.broken = 1
            self.assertEqual(ask(True), (False, 0, False))
            tune.broken, reader.allow_changes = None, False
            self.assertEqual(ask(True), (False, 0, False))


if __name__ == "__main__":
    unittest.main()
