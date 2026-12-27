"""Checks what can be changed and how."""

import sys
import types
import unittest
import unittest.mock

from vasama import agent, changes

UUID = "a1b2c3d4-0000-4000-8000-000000000001"
RESET = {"operation": "reset-port", "device": "0-1", "uuid": UUID, "adapter": 3}
AUTHORIZE = {"operation": "authorize", "device": "0-1", "uuid": UUID, "authorized": True}


class Adapter:
    def __init__(self, is_lane0=True, is_upstream=False, errors=0):
        self.is_lane0, self.is_upstream, self.errors = is_lane0, is_upstream, errors
        self.writes = []

    def write(self, register, value):
        if value["DPR"] == 0 and self.errors:
            self.errors -= 1
            raise OSError("timeout")
        self.writes.append((register, value["DPR"]))


class Device:
    is_router = True

    def __init__(self, adapter=None, route=1, works=True):
        self.unique_id, self.route, self.works = UUID, route, works
        self.authorized = False
        self.adapters = {3: adapter}

    def adapter(self, number):
        return self.adapters[number]

    def authorize(self, authorized):
        if self.works:
            self.authorized = authorized


MARGINING = {**RESET, "operation": "margining", "retimer": None, "test": "voltage"}


class Margining:
    """Port that has two lanes and margins of both are always in the results."""

    def __init__(self, hardware=True, all_lanes=False, time=None):
        self.caps = {"hardware": hardware, "all_lanes": all_lanes, "time": time}
        self.runs = []

    def run(self):
        self.runs.append((self.mode, self.test, self.lanes))
        return types.SimpleNamespace(margins=[
            types.SimpleNamespace(lane=lane, margin="minimum", eye=None, value=90.0 + lane, unit="mV",
                                  exceeds=False)
            for lane in (0, 1)
        ])


def margining_device(margining, states=("CL0", "CL0")):
    device = Device()
    for i, state in enumerate(states):
        device.adapters[3 + i] = types.SimpleNamespace(
            is_lane0=i == 0, is_lane1=i == 1, state=state, margining=lambda retimer: margining)
    return device


class Changes(unittest.TestCase):
    def setUp(self):
        patch = unittest.mock.patch.object(changes.time, "sleep")
        self.sleep = patch.start()
        self.addCleanup(patch.stop)

    def run_change(self, command, device):
        found = []
        module = types.SimpleNamespace(find_device=lambda *a: found.append(a) or device)
        with unittest.mock.patch.dict(sys.modules, tbtools=module):
            self.result = changes.run(command)
        return found

    def test_check(self):
        changes.check(RESET)
        changes.check(AUTHORIZE)
        for command in (
            None, [], "reset-port", {}, {"operation": []}, {**RESET, "operation": "write"},
            {**RESET, "extra": 1}, {**RESET, "adapter": "3"}, {**RESET, "adapter": 0},
            {**RESET, "adapter": 64}, {**RESET, "adapter": True}, {**RESET, "device": "0-1/../.."},
            {**RESET, "device": "0-1\n"}, {**RESET, "uuid": ""}, {**AUTHORIZE, "authorized": 1},
            {**AUTHORIZE, "adapter": 1},
        ):
            with self.assertRaises(ValueError, msg=command):
                changes.check(command)

    def test_reset(self):
        adapter = Adapter()
        found = self.run_change({**RESET, "device": "1-30501"}, Device(adapter))
        self.assertEqual(found, [(0x30501, 1)])
        self.assertEqual(adapter.writes, [("PORT_CS_19", 1), ("PORT_CS_19", 0)])

    def test_reset_is_released(self):
        adapter = Adapter(errors=2)
        self.run_change(RESET, Device(adapter))
        self.assertEqual(adapter.writes[-1], ("PORT_CS_19", 0))
        adapter = Adapter()
        self.sleep.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.run_change(RESET, Device(adapter))
        self.assertEqual(adapter.writes[-1], ("PORT_CS_19", 0))

    def test_reset_refused(self):
        for adapter in (Adapter(is_lane0=False), Adapter(is_upstream=True)):
            with self.assertRaises(ValueError):
                self.run_change(RESET, Device(adapter))
            self.assertEqual(adapter.writes, [])

    def test_other_device(self):
        for command in (RESET, AUTHORIZE):
            adapter = Adapter()
            device = Device(adapter)
            for found in (None, device):
                with self.assertRaises(ValueError):
                    self.run_change({**command, "uuid": "other"}, found)
            self.assertEqual(adapter.writes, [])
            self.assertFalse(device.authorized)

    def test_authorize(self):
        device = Device()
        self.run_change(AUTHORIZE, device)
        self.assertTrue(device.authorized)
        self.run_change({**AUTHORIZE, "authorized": False}, device)
        self.assertFalse(device.authorized)
        for device in (Device(works=False), Device(route=0)):
            with self.assertRaises(ValueError):
                self.run_change(AUTHORIZE, device)

    def test_margining(self):
        for margining, states, lanes in (
            (Margining(), ("CL0", "CL1"), ["0", "1"]), (Margining(), ("CL0", "CLd"), ["0"]),
            (Margining(all_lanes=True), ("CL0", "CL0"), ["all"]),
        ):
            self.run_change(MARGINING, margining_device(margining, states))
            self.assertEqual(margining.runs, [("hardware", "voltage", lane) for lane in lanes])
            self.assertEqual([m["lane"] for m in self.result], [0] if lanes == ["0"] else [0, 1])

    def test_margining_refused(self):
        time = {**MARGINING, "test": "time"}
        for command, margining, state in (
            (MARGINING, Margining(hardware=False), "CL0"), (MARGINING, Margining(), "CLd"),
            (time, Margining(), "CL0"), (time, Margining(time={"destructive": True}), "CL0"),
            ({**MARGINING, "test": "other"}, Margining(), "CL0"),
            ({**MARGINING, "retimer": 0}, Margining(), "CL0"),
        ):
            with self.assertRaises(ValueError):
                self.run_change(command, margining_device(margining, (state, "CL0")))
            self.assertEqual(margining.runs, [])

    def test_result(self):
        for data in (b"{", b"[]", b'{"id": 1, "command": {}}', b'{"id": "1", "command": {}}'):
            self.assertFalse(agent.make_change(data)["done"])


if __name__ == "__main__":
    unittest.main()
