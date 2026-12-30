# SPDX-License-Identifier: MIT
"""Tests of the rules in vasama/spec. Everything is right in the made up routers, until one register is changed.

There must be a case for each rule in CASES. Run this file alone with python3 -m unittest tests.test_spec.
"""

import copy
import json
import unittest

import tbtools

from vasama import checks, spec
from vasama.spec.base import adapter_kind

from .test_topology import device

# Name of the register: capability, and offset in it.
REGISTERS = {
    **{f"ROUTER_CS_{i}": (0, i) for i in range(7)}, "TMU_RTR_CS_0": (3, 0),
    **{f"ADP_CS_{i}": (0, i) for i in range(9)}, "TMU_ADP_CS_0": (3, 0),
    "LANE_ADP_CS_0": (1, 0), "LANE_ADP_CS_1": (1, 1), "PORT_CS_0": (6, 0), "PORT_CS_18": (6, 18),
    "PROTOCOL_CS_0": (4, 0), "DP_LOCAL_CAP": (4, 4),
}
OFFSETS = {0: 0, 3: 0x20, 1: 0x40, 4: 0x40, 6: 0x60}

LANE, HOST_INTERFACE = 0x000001, 0x000002
PCIE_DOWN, PCIE_UP, DP_IN, DP_OUT = 0x100101, 0x100102, 0x0e0101, 0x0e0102
USB3_DOWN, USB3_UP = 0x200101, 0x200102

HOST, HUB = 0, 1
CL0 = 2 << 26
LINK = CL0 | 2 << 20 | 4 << 16 | 3 << 4 | 0xc
FLOW_CONTROL, SHARED = 1 << 24, 1 << 26


def adapter(number, kind, **values):
    return {
        "ADP_CS_0": 0, "ADP_CS_1": 1 << 19 | 4 << 8, "ADP_CS_2": 1 << 24 | kind,
        "ADP_CS_3": number << 20, "ADP_CS_4": 0, "ADP_CS_5": 9 << 11 | 9, "ADP_CS_6": 0,
        "ADP_CS_7": 0, "ADP_CS_8": 0, "paths": {}, **values,
    }


def lane(number, **values):
    """Gen 3 link that has two lanes."""
    return adapter(number, LANE, TMU_ADP_CS_0=0x300, LANE_ADP_CS_0=0x1c << 24 | 0x3e << 16 | 0x100,
                   **{"LANE_ADP_CS_1": LINK, "ADP_CS_4": 100 << 20 | 10, "ADP_CS_5": 19 << 11 | 19, **values})


def lane0(number, **values):
    # CL1 is enabled.
    return lane(number, PORT_CS_0=0x600, LANE_ADP_CS_1=LINK | 1 << 11, PORT_CS_18=1 << 13 | 1 << 12 | 1 << 8 | 0x10, **values)


def protocol(number, kind, **values):
    return adapter(number, kind, PROTOCOL_CS_0=0x400, **values)


def path(output, hop, credits=0, control=0):
    return 1 << 31 | credits << 17 | output << 11 | hop, control | 3 << 8 | 1


def control_path():
    return path(0, 0, 2, FLOW_CONTROL)


def routers():
    """Host router and a hub that is in the second port of it."""
    dp = 1 << 28 | 1 << 26 | 2 << 12 | 3 << 8 | 3 << 4 | 5
    host = {
        "ROUTER_CS_0": 0x12348087, "ROUTER_CS_1": 8 << 14 | 5 << 8, "ROUTER_CS_2": 0,
        "ROUTER_CS_3": 1 << 31, "ROUTER_CS_4": 0x40 << 24 | 0x2000, "ROUTER_CS_5": 0,
        "ROUTER_CS_6": 1 << 24, "TMU_RTR_CS_0": 0x300,
    }
    hub = {
        **host, "ROUTER_CS_1": 1 << 20 | 9 << 14 | 1 << 8, "ROUTER_CS_2": 3,
        "ROUTER_CS_5": 1 << 31, "ROUTER_CS_6": 1 << 25 | 1 << 24,
    }
    return [
        (0, host, {
            1: lane0(1, paths={0: control_path()}), 2: lane(2),
            3: lane0(3, paths={0: control_path(), 8: path(7, 8, 20, FLOW_CONTROL)}), 4: lane(4),
            5: adapter(5, HOST_INTERFACE, paths={0: control_path()}),
            6: protocol(6, DP_IN, DP_LOCAL_CAP=dp), 7: protocol(7, USB3_DOWN, paths={8: path(3, 8)}),
            8: protocol(8, USB3_DOWN),
        }),
        (3, hub, {
            1: lane0(1, paths={0: control_path(), 8: path(7, 8, 20, FLOW_CONTROL)}), 2: lane(2),
            3: lane0(3), 4: lane(4),
            5: protocol(5, PCIE_UP), 6: protocol(6, PCIE_DOWN), 7: protocol(7, USB3_UP, paths={8: path(1, 8)}),
            8: protocol(8, USB3_DOWN), 9: protocol(9, DP_OUT, ADP_CS_4=1 << 30, DP_LOCAL_CAP=dp),
        }),
    ]


def raw(values):
    found = []
    for name, value in values.items():
        if name in REGISTERS:
            capability, offset = REGISTERS[name]
            found.append({"offset": OFFSETS[capability] + offset, "relative_offset": offset,
                          "cap_id": capability, "value": value})
    return sorted(found, key=lambda r: r["offset"])


def raw_paths(paths):
    return [{"offset": hop * 2 + i, "relative_offset": i, "cap_id": 0, "value": value}
            for hop, values in sorted(paths.items()) for i, value in enumerate(values)]


def report(created, major=2, settled=True):
    devices = [
        device(f"0-{route:x}", "device", route, generation=4 if major else 3,
               usb4_version={"major": major, "minor": 0} if major else None, registers=raw(registers),
               adapters=[{"adapter": number, "registers": raw(values) or None,
                          "paths": raw_paths(values["paths"]) or None}
                         for number, values in adapters.items()])
        for route, registers, adapters in created
    ]
    return checks.from_state("host", tbtools.State.parse(json.dumps({
        "format": 1, "tbtools": "0.8.0", "kernel": "7.4.0", "time": 1, "boot_time": 0,
        "errors": [], "devices": devices})), settled=settled)


def findings(created, major=2):
    return [f for f in report(created, major)["findings"] if (f["reference"] or "").startswith("USB4 spec, section")
            and "TBT3-Compatible mode," not in f["message"]]


def bits(high, low, value):
    """Changes the field."""
    return lambda old: old & ~((1 << high + 1) - (1 << low)) | value << low


def set_path(hop, *values):
    return lambda paths: {**paths, hop: path(*values)}


def weight_0(paths):
    return {**paths, 8: (paths[8][0], paths[8][1] & ~0xf)}


def disabled(paths):
    return {**paths, 8: (paths[8][0] & ~(1 << 31), paths[8][1])}


REMOVED = object()

# Name of the rule, router, adapter, register, what is changed, and part of the message.
CASES = [
    ("router_capabilities", HOST, None, "TMU_RTR_CS_0", REMOVED, "TMU is not the first capability"),
    ("max_adapter", HOST, None, "ROUTER_CS_1", bits(19, 14, 9), "is 9 but the last adapter is 8"),
    ("topology_id", HUB, None, "ROUTER_CS_1", bits(22, 20, 2), "is 2 but it should be 1"),
    ("topology_id", HUB, None, "ROUTER_CS_2", bits(7, 0, 5), "is 5 but it should be 3"),
    ("topology_id", HUB, None, "ROUTER_CS_3", bits(23, 0, 1), "is 100000003 but it should be 3"),
    ("usb4_version", HUB, None, "ROUTER_CS_4", bits(31, 24, 0x30), "is 0x30"),
    ("router_ready", HUB, None, "ROUTER_CS_6", bits(24, 24, 0), "Router Ready is not set"),
    ("configuration_ready", HUB, None, "ROUTER_CS_6", bits(25, 25, 0), "Configuration Ready is not"),
    ("configuration_ready", HOST, None, "ROUTER_CS_6", bits(25, 25, 1), "this is a host router"),
    ("host_wakes", HOST, None, "ROUTER_CS_5", bits(3, 3, 1), "Enable Wake on DP is set"),
    ("time_sync", HUB, None, "TMU_RTR_CS_0", bits(29, 29, 1), "but it is required"),
    ("upstream_adapters", HUB, None, "ROUTER_CS_1", bits(13, 8, 3), "is 3 but the first lane adapter is 1"),
    ("usb3_adapters", HOST, 8, "ADP_CS_2", bits(23, 0, PCIE_DOWN), "USB3 Gen X Down adapters is 1"),
    ("dp_adapters", HOST, 6, "ADP_CS_2", bits(23, 0, PCIE_DOWN), "DisplayPort IN adapters is 0"),
    ("dp_adapters", HUB, 9, "ADP_CS_2", bits(23, 0, USB3_DOWN), "DisplayPort OUT adapters is 0"),
    ("pcie_adapters", HUB, 6, "ADP_CS_2", bits(23, 0, USB3_DOWN), "PCIe Down adapters is 0"),
    ("adapter_capabilities", HOST, 2, "TMU_ADP_CS_0", REMOVED, "Lane adapter does not have the TMU"),
    ("adapter_capabilities", HUB, 5, "PROTOCOL_CS_0", REMOVED, "PCIe Up adapter does not have the protocol"),
    ("adapter_type", HUB, 6, "ADP_CS_2", bits(15, 8, 2), "version 0x2"),
    ("adapter_number", HUB, 6, "ADP_CS_3", bits(25, 20, 7), "is 7 but this is adapter 6"),
    ("counters", HUB, 3, "ADP_CS_1", bits(18, 8, 0), "Max Counter Sets is 0"),
    ("counters", HUB, 3, "ADP_CS_1", bits(22, 22, 1), "Locking of the bytes counter"),
    ("protocol_adapter_errors", HUB, 6, "ADP_CS_4", bits(31, 31, 1), "Lock is not 0"),
    ("protocol_adapter_errors", HUB, 6, "ADP_CS_8", bits(31, 0, 1), "ECC Errors is not 0"),
    ("dp_capabilities", HOST, 6, "DP_LOCAL_CAP", bits(3, 0, 4), "is 4 but it should be 5"),
    ("dp_capabilities", HOST, 6, "DP_LOCAL_CAP", bits(14, 12, 3), "Maximal Lane Count in DP_LOCAL_CAP is 3"),
    ("dp_capabilities", HOST, 6, "DP_LOCAL_CAP", bits(27, 27, 1), "LTTPR Not Supported is set"),
    ("dp_capabilities", HOST, 6, "DP_LOCAL_CAP", bits(28, 28, 0), "DP IN BW Allocation Mode Support is not"),
    ("dp_capabilities", HUB, 9, "DP_LOCAL_CAP", bits(26, 26, 0), "Secondary Split Capability is not"),
    ("lanes_support_same", HUB, 4, "LANE_ADP_CS_0", bits(17, 17, 0), "0xe in lane 0 but 0xc in lane 1"),
    ("lanes_have_same_target", HUB, 4, "LANE_ADP_CS_1", bits(5, 4, 1), "0x3 in lane 0 but 0x1 in lane 1"),
    ("lanes_run_the_same", HUB, 4, "LANE_ADP_CS_1", bits(25, 20, 1), "0x2 in lane 0 but 0x1 in lane 1"),
    ("supported_links", HUB, 3, "LANE_ADP_CS_0", bits(21, 21, 0), "Both link widths are not supported"),
    ("supported_links", HUB, 3, "LANE_ADP_CS_0", bits(19, 19, 0), "Gen 2 is not supported"),
    ("supported_links", HUB, 3, "LANE_ADP_CS_0", bits(18, 18, 0), "Gen 3 is not supported"),
    ("low_power_states", HUB, 3, "LANE_ADP_CS_0", bits(27, 27, 0), "CL1 is enabled"),
    ("port_status", HUB, 3, "PORT_CS_18", bits(13, 13, 0), "Router Detected is not set"),
    ("rs_fec", HUB, 3, "PORT_CS_18", bits(11, 11, 1), "RS-FEC Enabled (Gen 2) is set"),
    ("path_output", HOST, 7, "paths", set_path(8, 20, 8), "goes to adapter 20 that is not there"),
    ("path_output", HOST, 7, "paths", set_path(8, 3, 25), "goes to HopID 25 of adapter 3"),
    ("path_continues", HOST, 7, "paths", set_path(8, 3, 9), "goes to HopID 9 of adapter 1 in 0-3 but"),
    ("path_continues", HUB, 7, "paths", set_path(8, 1, 10), "goes to HopID 10 of adapter 3 in 0-0 but"),
    ("path_continues", HUB, 1, "paths", disabled, "goes to HopID 8 of adapter 1 in 0-3"),
    ("shared_output", HOST, 6, "paths", set_path(9, 3, 8), "go to the same HopID 8 of adapter 3"),
    ("path_scheduling", HOST, 7, "paths", weight_0, "Weight of the path with HopID 8 is 0"),
    ("path_counter", HOST, 7, "paths", set_path(8, 3, 8, 0, 1 << 23 | 4 << 12), "uses counter 4"),
    ("path_credits", HOST, 3, "paths", set_path(8, 7, 8, 0, FLOW_CONTROL), "but no credits"),
    ("path_shared_buffers", HOST, 3, "paths", set_path(8, 7, 8, 5, SHARED), "uses shared buffers"),
    ("port_buffers", HOST, 3, "paths", set_path(8, 7, 8, 89, FLOW_CONTROL), "have 101 buffers"),
    ("control_credits", HOST, 5, "paths", set_path(0, 0, 0, 1, FLOW_CONTROL), "Path 0 has 1 credits"),
]


def change(created, router, number, name, what):
    registers = created[router][1] if number is None else created[router][2][number]
    if what is REMOVED:
        del registers[name]
    else:
        registers[name] = what(registers[name])


class Rules(unittest.TestCase):
    maxDiff = None

    def test_healthy(self):
        for major in 2, None:
            with self.subTest(major=major):
                self.assertEqual(findings(routers(), major), [])

    def test_adapter_names(self):
        for name, kind in (
            ("USB 3 Down", "USB3 Gen X Down"), ("USB 3 Up", "USB3 Gen X Up"),
            ("USB 3 Gen T Down", "USB3 Gen T Down"), ("USB3 Gen X Up", "USB3 Gen X Up"),
            ("USB3 Gen T Up", "USB3 Gen T Up"), ("PCIe Down", "PCIe Down"), ("Lane 0", "Lane 0"),
        ):
            self.assertEqual(adapter_kind(name), kind)

    def test_broken(self):
        rules = {r.name: r for r in spec.RULES}
        for name, router, number, register, what, text in CASES:
            with self.subTest(rule=name, register=register, text=text):
                created = routers()
                change(created, router, number, register, what)
                found = [f for f in findings(created) if text in f["message"]]
                self.assertEqual(len(found), 1)
                self.assertEqual((found[0]["severity"], found[0]["reference"]),
                                 (rules[name].severity, rules[name].reference))
                # Where the path should continue is in the other router.
                at_other_end = name == "path_continues" and what is disabled
                self.assertEqual(found[0]["node"], "0-3" if router and not at_other_end else "0-0")

    def test_results(self):
        def results(*args):
            rules = report(*args)["rules"]
            self.assertEqual(rules["routers"], 2)
            return {r.name: (found["checked"], found["failed"])
                    for r, found in zip(spec.RULES, rules["rules"])}

        created = routers()
        found = results(created)
        self.assertEqual({failed for _, failed in found.values()}, {0})
        self.assertEqual(found["router_ready"], (2, 0))
        self.assertEqual(found["host_wakes"], (1, 0))
        self.assertEqual(found["dp_capabilities"], (2, 0))
        self.assertEqual(found["path_output"], (4, 0))
        # There are no such paths.
        self.assertEqual(found["path_shared_buffers"], (0, 0))
        for number in 6, 7:
            created[HUB][2][number]["ADP_CS_6"] = 1
        self.assertEqual(results(created)["protocol_adapter_errors"], (9, 2))
        found = results(routers(), None)
        self.assertEqual(found["router_ready"], (0, 0))
        self.assertEqual(found["max_adapter"], (2, 0))

    def test_titles(self):
        """The page shows these."""
        for r in spec.RULES:
            with self.subTest(rule=r.name):
                self.assertTrue(r.title)

    def test_all_are_tested(self):
        """Each rule has a case here, and there are no two with the same name."""
        names = [r.name for r in spec.RULES]
        self.assertEqual(sorted(names), sorted({c[0] for c in CASES}))

    def test_path_through_routers(self):
        """The second device is behind port 3 of the hub, and one path goes through all of them."""
        created = routers()
        _, registers, adapters = copy.deepcopy(created[HUB])
        registers.update(ROUTER_CS_1=2 << 20 | 9 << 14 | 1 << 8, ROUTER_CS_2=0x303)
        created.append((0x303, registers, adapters))
        host, hub, last = (c[2] for c in created)
        adapters[7]["paths"][8] = path(1, 9)
        hub[3]["paths"].update({0: control_path(), 9: path(1, 10, 20, FLOW_CONTROL)})
        host[3]["paths"][10] = path(5, 1, 20, FLOW_CONTROL)
        # The other direction.
        host[5]["paths"][1] = path(3, 11)
        hub[1]["paths"][11] = path(3, 8, 20, FLOW_CONTROL)
        self.assertEqual(findings(created), [])
        del host[3]["paths"][10]
        (f,) = findings(created)
        self.assertEqual((f["node"], f["adapter"], f["message"]), (
            "0-3", 3, "Path with HopID 9 goes to HopID 10 of adapter 3 in 0-0 but that is not enabled"))
        # Cannot tell if they were not read.
        host[3]["paths"].clear()
        self.assertEqual([f for f in findings(created) if "not enabled" in f["message"]], [])

    def test_not_settled(self):
        """The tunnels can change when the routers are read."""
        created = routers()
        created[HOST][2][7]["paths"].update({8: path(3, 9), 9: path(20, 8)})
        found = [f["message"] for f in report(created)["findings"]]
        self.assertTrue(any("in 0-3 but that is not enabled" in m for m in found))
        found = [f["message"] for f in report(created, settled=False)["findings"]]
        self.assertFalse(any("not enabled" in m for m in found))
        self.assertTrue(any("goes to adapter 20" in m for m in found))

    def test_path_to_other_host(self):
        created = routers()
        created[HOST][2][5]["paths"][1] = path(1, 9)
        self.assertEqual(findings(created), [])

    def test_low_power_states(self):
        created = routers()
        created[HUB][2][3]["LANE_ADP_CS_1"] |= 7 << 10
        self.assertEqual(findings(created), [])
        created[HUB][2][3]["LANE_ADP_CS_0"] &= ~(7 << 26)
        self.assertEqual([f["message"].split()[0] for f in findings(created)], ["CL0s", "CL1", "CL2"])

    def test_gen4(self):
        created = routers()
        for number in 3, 4:
            created[HUB][2][number]["LANE_ADP_CS_1"] = CL0 | 2 << 20 | 2 << 16 | 0xe
        port = created[HUB][2][3]
        port["PORT_CS_18"] = 1 << 13 | 1 << 8 | 0x10
        self.assertEqual(findings(created), [])
        port["PORT_CS_18"] = 1 << 13 | 1 << 9 | 0x10
        self.assertEqual(len(findings(created)), 2)

    def test_link_is_down(self):
        created = routers()
        created[HUB][2][3]["PORT_CS_18"] = 0
        for number in 3, 4:
            created[HUB][2][number]["LANE_ADP_CS_1"] = 7 << 26 | (number == 4) << 4
        self.assertEqual(findings(created), [])

    def test_no_monitor(self):
        created = routers()
        created[HUB][2][9].update(ADP_CS_4=0, DP_LOCAL_CAP=0)
        self.assertEqual(findings(created), [])

    def test_lane1_is_disabled(self):
        created = routers()
        created[HUB][2][4]["LANE_ADP_CS_1"] = 1 << 14 | 1 << 4
        self.assertEqual(findings(created), [])

    def test_no_host_interface(self):
        """The older host routers do not have the registers."""
        created = routers()
        adapters = created[HOST][2]
        adapters[5] = {"paths": {}}
        adapters[3]["paths"][8] = path(5, 1, 12, FLOW_CONTROL)
        self.assertEqual(findings(created, None), [])

    def test_shared_buffers(self):
        created = routers()
        port = created[HOST][2][3]
        port["ADP_CS_3"] |= 1 << 31
        port["ADP_CS_5"] |= 88 << 22
        port["paths"][8] = path(7, 8, 60, SHARED | FLOW_CONTROL)
        self.assertEqual(findings(created), [])
        port["ADP_CS_5"] += 1 << 22
        self.assertIn("have 101 buffers", findings(created)[0]["message"])

    def test_versions(self):
        """Some of the adapters are only in version 2."""
        created = routers()
        for _, registers, adapters in created:
            registers["ROUTER_CS_4"] = 0x20 << 24
            for values in adapters.values():
                if "DP_LOCAL_CAP" in values:
                    values["DP_LOCAL_CAP"] = 4
        self.assertEqual(findings(created, 1), [])
        created[HUB][2][9]["ADP_CS_2"] = 1 << 24 | 0x210102
        self.assertTrue(any("USB4 version 1" in f["message"] for f in findings(created, 1)))

    def test_many_adapters(self):
        created = routers()
        for number in 6, 7, 8:
            created[HUB][2][number]["ADP_CS_6"] = 1
        (f,) = findings(created)
        self.assertEqual(f["message"], "HEC Errors is not 0 in ADP_CS_6 but this is not a lane adapter,"
                                       " adapters 6, 7 and 8")
        self.assertEqual(f["adapter"], 6)

    def test_not_enumerated(self):
        created = routers()
        for name in "ROUTER_CS_2", "ROUTER_CS_3", "ROUTER_CS_5", "ROUTER_CS_6":
            created[HUB][1][name] = 0
        (f,) = findings(created)
        self.assertIn("not enumerated", f["message"])

    def test_no_registers(self):
        created = routers()
        for name in list(created[HUB][1]):
            if name != "ROUTER_CS_0":
                del created[HUB][1][name]
        for values in created[HUB][2].values():
            for name in list(values):
                if name not in ("paths", "ADP_CS_0", "ADP_CS_2"):
                    del values[name]
        self.assertEqual(findings(created), [])


if __name__ == "__main__":
    unittest.main()
