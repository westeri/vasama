# SPDX-License-Identifier: MIT
"""Checks what can be changed and how."""

import sys
import types
import unittest
import unittest.mock

from vasama import agent, changes, lab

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


class Lanes:
    """USB4 port that checks that the lanes are changed in the way the specification says."""

    def __init__(self, target=12, disabled=(0, 0), up=True, peer=3, supported=12, upstream=False):
        self.target, self.disabled = [target, target], list(disabled)
        self.up, self.peer, self.supported = up, peer, supported
        self.reset, self.resets, self.fail = False, 0, None
        self.adapters = [types.SimpleNamespace(
            is_lane0=not i, is_lane1=bool(i), is_upstream=upstream,
            write=lambda *a, i=i: self.write(i, *a), register=lambda *a, i=i, **k: self.register(i, *a))
            for i in (0, 1)]

    def write(self, lane, register, value):
        if self.fail == (register, value):
            raise OSError("timeout")
        if register == "PORT_CS_19":
            assert not lane
            if self.reset and not value["DPR"]:
                self.resets += 1
            self.reset = bool(value["DPR"])
        elif "LD" in value:
            if value["LD"]:
                assert self.reset, "the lane is in use"
                assert lane or self.disabled[1], "lane 1 must be disabled first"
            else:
                assert not lane or not self.disabled[0], "lane 0 must be enabled first"
            self.disabled[lane] = value["LD"]
        else:
            assert not self.reset
            self.target[lane] = value["Target Link Speed"]

    def register(self, lane, name):
        if name == "LANE_ADP_CS_0":
            return types.SimpleNamespace(fields=lambda: {"Supported Link Speeds": self.supported})
        speed = min(self.peer, {8: 2, 12: 3, 14: 4}[self.target[0]])
        up = self.up and not self.reset and not self.disabled[lane]
        return types.SimpleNamespace(fields=lambda: {
            "Lane Disable": self.disabled[lane], "Adapter State": 2 if up else 7,
            "Target Link Speed": self.target[lane], "Current Link Speed": {2: 8, 3: 4, 4: 2}[speed]})

    def device(self):
        device = Device()
        device.adapters = dict(zip((3, 4), self.adapters))
        return device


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


RETRAIN = {**RESET, "operation": "retrain", "speed": 2}
LANES = {**RESET, "operation": "set-lanes", "lanes": 1}
MARGINING = {**RESET, "operation": "margining", "retimer": None, "test": "voltage"}


class Margining:
    """Port that has two lanes and margins of both are always in the results."""

    def __init__(self, hardware=True, all_lanes=False, time=None):
        self.caps = {"hardware": hardware, "all_lanes": all_lanes, "time": time,
                     "voltage_steps": 50, "max_voltage_offset": 100.0, "ber_level_contour": [11, 12]}
        self.ber_level_contour = None
        self.runs = []

    def run(self):
        self.runs.append((self.mode, self.test, self.lanes))
        return types.SimpleNamespace(margins=[
            types.SimpleNamespace(lane=lane, margin="minimum", eye=None, value=90.0 + lane, unit="mV",
                                  exceeds=False)
            for lane in (0, 1)
        ])


class SoftwareMargining:
    """Counts errors if the offset is over the limit of the lane and side."""

    def __init__(self, limits, glitches=0, sides=True, error=None):
        self.caps = {
            "hardware": False, "all_lanes": True, "extended_error_counter": False,
            "voltage_steps": 100, "max_voltage_offset": 200,
            "time": {"destructive": False, "steps": 10, "max_offset": 0.5},
        }
        self.limits = limits
        self.glitches = glitches
        self.margin = "low" if sides else None
        self.eye = None
        self.error_counter = None
        self.error = error
        self.runs = 0
        self.stopped = False

    def run(self):
        self.runs += 1
        if self.error_counter:
            self.stopped = self.error_counter == "stop"
            return None
        if self.error and self.runs > 5:
            raise self.error
        lane = int(self.lanes)
        failed = self.voltage_time_offset > self.limits[lane, self.margin]
        if not failed and self.glitches:
            self.glitches -= 1
            failed = True
        errors = [None, None, None]
        errors[lane] = 15 if failed else 0
        return types.SimpleNamespace(margins=[], errors=errors)


def margining_device(margining, states=("CL0", "CL0")):
    device = Device()
    for i, state in enumerate(states):
        device.adapters[3 + i] = types.SimpleNamespace(
            is_lane0=i == 0, is_lane1=i == 1, state=state, margining=lambda retimer: margining,
            register=lambda name, cached: types.SimpleNamespace(
                fields=lambda: {"Current Link Speed": 4}))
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
            {**AUTHORIZE, "adapter": 1}, {**RETRAIN, "speed": 1}, {**RETRAIN, "speed": 5},
            {**RETRAIN, "speed": True}, {**LANES, "lanes": 3}, {**LANES, "lanes": -1},
            {**LANES, "lanes": False}, {**LANES, "speed": 2},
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

    def test_retrain(self):
        for speed, target in ((2, 8), (3, 12)):
            port = Lanes()
            self.run_change({**RETRAIN, "speed": speed}, port.device())
            self.assertEqual((port.target, port.resets, port.reset), ([target] * 2, 1, False))
        # Nothing is connected.
        port = Lanes(up=False)
        self.run_change(RETRAIN, port.device())
        self.assertEqual((port.target, port.resets), ([8, 8], 1))

    def test_retrain_slower(self):
        port = Lanes(target=8, supported=14, peer=3)
        with self.assertRaisesRegex(ValueError, "Gen 3 now"):
            self.run_change({**RETRAIN, "speed": 4}, port.device())
        self.assertEqual((port.target, port.resets), ([14, 14], 1))

    def test_retrain_slower_peer(self):
        # The target is higher than what the other end supports.
        port = Lanes(target=14, supported=14, peer=3)
        self.run_change({**RETRAIN, "speed": 4}, port.device())
        self.assertEqual((port.target, port.resets), ([14, 14], 1))
        # It gets slower than it was.
        port = Lanes(target=14, supported=14, peer=4)
        self.sleep.side_effect = lambda _: setattr(port, "peer", 3)
        with self.assertRaisesRegex(ValueError, "Gen 3 now"):
            self.run_change({**RETRAIN, "speed": 4}, port.device())

    def test_retrain_refused(self):
        for port, speed in ((Lanes(), 4), (Lanes(upstream=True), 2), (Lanes(disabled=(1, 1)), 2),
                            (Lanes(supported=14, disabled=(0, 1)), 4)):
            with self.assertRaises(ValueError):
                self.run_change({**RETRAIN, "speed": speed}, port.device())
            self.assertEqual((port.target, port.resets), ([12, 12], 0))

    def test_lanes(self):
        disabled = {0: [1, 1], 1: [0, 1], 2: [0, 0]}
        for before in disabled:
            for after in disabled:
                port = Lanes(disabled=disabled[before])
                self.run_change({**LANES, "lanes": after}, port.device())
                self.assertEqual((port.disabled, port.resets, port.reset),
                                 (disabled[after], int(before != after), False))
        port = Lanes(target=14, supported=14)
        self.run_change(LANES, port.device())
        self.assertEqual(port.target, [12, 12])

    def test_lanes_fail(self):
        port = Lanes(upstream=True)
        with self.assertRaises(ValueError):
            self.run_change(LANES, port.device())
        self.assertEqual(port.resets, 0)
        port = Lanes()
        port.fail = ("LANE_ADP_CS_1", {"LD": 1})
        with self.assertRaises(OSError):
            self.run_change(LANES, port.device())
        self.assertEqual((port.resets, port.reset), (1, False))

    def test_link_does_not_come_up(self):
        port = Lanes()

        def sleep(_):
            port.up = False
        self.sleep.side_effect = sleep
        with (unittest.mock.patch.object(changes, "LINK_TIME", 0.05),
              self.assertRaisesRegex(ValueError, "did not come up")):
            self.run_change(RETRAIN, port.device())
        self.assertFalse(port.reset)

    def test_other_device(self):
        for command in (RESET, AUTHORIZE, RETRAIN, LANES):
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
            (Margining(all_lanes=True), ("CL0", "CL0"), ["all"]), (Margining(all_lanes=True), ("CL0", "CLd"), ["all"]),
        ):
            self.run_change(MARGINING, margining_device(margining, states))
            self.assertEqual(margining.runs, [("hardware", "voltage", lane) for lane in lanes])
            self.assertEqual([m["lane"] for m in self.result], [0, 1] if states[1] != "CLd" else [0])
            self.assertTrue(lab.matches(self.result, [changes.MARGIN]))
            self.assertEqual([(m["limit"], m["speed"], m["ber"]) for m in self.result],
                             [(100, 3, None)] * len(self.result))

    def test_margining_returns_request(self):
        # These are from a real retimer.
        def result(right, left, limit, steps, sides):
            return types.SimpleNamespace(margins=[
                types.SimpleNamespace(lane=1, margin=side, eye=None, value=value * limit / steps,
                                      unit="mV", exceeds=False)
                for side, value in zip(sides, (right, left))])

        for test, bad, good, limit, steps, sides in (
            ("time", (0x69, 0x01), (0x17, 0x1c), 0.5, 31, ("right", "left")),
            ("voltage", (0x61, 0x01), (0x54, 0x4e), 200.0, 116, ("high", "low")),
        ):
            margining = Margining()
            margining.test, margining.ber_level_contour = test, 11
            bad, good = (result(*r, limit, steps, sides) for r in (bad, good))
            with unittest.mock.patch.object(margining, "run", side_effect=[bad, bad, good]):
                self.assertEqual(changes.run_hardware(margining, "1", steps, limit), good.margins)
            with unittest.mock.patch.object(margining, "run", return_value=bad) as run:
                with self.assertRaisesRegex(ValueError, "not real"):
                    changes.run_hardware(margining, "1", steps, limit)
                self.assertEqual(run.call_count, changes.HARDWARE_TRIES)

    def test_margining_error_ratio(self):
        margining = Margining()
        for level, found in ((None, None), (12, 1e-6), (11, 3e-7), (0, 1e-12)):
            margining.ber_level_contour = level
            self.assertEqual(changes.error_ratio(margining), found)
        margining.ber_level_contour, margining.caps["ber_level_contour"] = None, [12, 12]
        self.assertEqual(changes.error_ratio(margining), 1e-6)
        margining.caps["ber_level_contour"] = None
        self.assertIsNone(changes.error_ratio(margining))

    def test_software_margining(self):
        limits = {(0, "low"): 0, (0, "high"): 37, (1, "low"): 99, (1, "high"): 100}
        for glitches in (0, 2):
            margining = SoftwareMargining(limits, glitches)
            self.run_change(MARGINING, margining_device(margining))
            self.assertEqual(
                [(m["lane"], m["margin"], m["value"], m["unit"], m["exceeds"]) for m in self.result],
                [(0, "low", 0, "mV", False), (0, "high", 74, "mV", False),
                 (1, "low", 198, "mV", False), (1, "high", 200, "mV", True)])
            self.assertTrue(lab.matches(self.result, [changes.MARGIN]))
            self.assertLess(margining.runs, 80)

        margining = SoftwareMargining({(0, None): 4}, sides=False)
        self.run_change(MARGINING, margining_device(margining, ("CL0", "CLd")))
        self.assertEqual([(m["margin"], m["value"]) for m in self.result], [("minimum", 8)])

        margining = SoftwareMargining({(0, "left"): 4, (0, "right"): 6})
        self.run_change({**MARGINING, "test": "time"}, margining_device(margining, ("CL0", "CLd")))
        self.assertEqual([(m["margin"], m["value"], m["unit"]) for m in self.result],
                         [("left", 0.2, "UI"), ("right", 0.3, "UI")])
        self.assertEqual([(m["limit"], m["speed"], m["ber"]) for m in self.result], [(0.5, 3, None)] * 2)

    def test_software_margining_fails(self):
        limits = {(0, "low"): 50, (0, "high"): 50}
        for margining, error in (
            (SoftwareMargining({(0, "low"): -1}), ValueError),
            (SoftwareMargining(limits, error=OSError("timeout")), OSError),
        ):
            with self.assertRaises(error):
                self.run_change(MARGINING, margining_device(margining, ("CL0", "CLd")))
            self.assertTrue(margining.stopped)

        margining = SoftwareMargining(limits)
        margining.caps["extended_error_counter"] = True
        with self.assertRaisesRegex(ValueError, "extended"):
            self.run_change(MARGINING, margining_device(margining, ("CL0", "CLd")))
        self.assertEqual(margining.runs, 0)

        margining = SoftwareMargining(limits)
        with (unittest.mock.patch.object(changes, "SOFTWARE_TIME", -1),
              self.assertRaisesRegex(ValueError, "too long")):
            self.run_change(MARGINING, margining_device(margining, ("CL0", "CLd")))
        self.assertTrue(margining.stopped)

    def test_margining_refused(self):
        time = {**MARGINING, "test": "time"}
        for command, margining, state in (
            (MARGINING, Margining(), "CLd"),
            (time, Margining(), "CL0"), (time, Margining(time={"destructive": True}), "CL0"),
            ({**MARGINING, "test": "other"}, Margining(), "CL0"),
            ({**MARGINING, "retimer": 0}, Margining(), "CL0"),
        ):
            with self.assertRaises(ValueError):
                self.run_change(command, margining_device(margining, (state, "CL0")))
            self.assertEqual(margining.runs, [])

    def test_result(self):
        for data in (b"{", b"[]", b'{"id": 1, "command": {}}', b'{"id": "1", "command": {}}'):
            self.assertFalse(agent.make_change(agent.parse_request(data))["done"])


if __name__ == "__main__":
    unittest.main()
