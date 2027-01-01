# SPDX-License-Identifier: MIT
"""Tests that use made up states so they do not need any hardware."""

import gzip
import json
import pathlib
import tempfile
import types
import unittest
import unittest.mock

import tbtools

from vasama import agent, lab, page, topology

HOST_UUID = "11111111-0000-0000-0000-000000000000"
PEER_UUID = "22222222-0000-0000-0000-000000000000"


def device(name, kind, route, **values):
    empty = dict.fromkeys(
        "vendor_name device_name unique_id authorized generation usb4_version nvm_version "
        "security iommu_dma_protection deauthorization link_mode rx_speed rx_lanes tx_speed "
        "tx_lanes service_key protocol_id protocol_version protocol_revision "
        "protocol_settings registers adapters drom".split()
    )
    return {
        **empty, "name": name, "type": f"thunderbolt_{kind}", "path": f"/sys/devices/{name}",
        "domain": 0, "route": route, "adapter": 0, "index": 0, "vendor": 0x8087, "device": 1,
        **values,
    }


def state(*devices):
    return tbtools.State.parse(json.dumps({
        "format": 1, "tbtools": "0.8.0", "kernel": "7.4.0", "time": 1, "boot_time": 0,
        "errors": [], "devices": devices,
    }))


def node(kind, uuid, route=0):
    return {"id": f"0-{route:x}", "kind": kind, "uuid": uuid, "route": route, "domain": 0,
            "parent": "0-0" if route else None}


def two_hosts():
    """Two hosts that are connected to each other."""
    return [
        {"name": "a", "nodes": [node("router", HOST_UUID), node("xdomain", PEER_UUID, 1)]},
        {"name": "b", "nodes": [node("router", PEER_UUID), node("xdomain", HOST_UUID, 3)]},
    ]


class Topology(unittest.TestCase):
    def test_connections(self):
        hosts = two_hosts()
        self.assertEqual(
            lab.connections(hosts),
            [[{"host": "a", "node": "0-1"}, {"host": "b", "node": "0-3"}]],
        )
        self.assertEqual(hosts[0]["nodes"][1]["peer"], {"host": "b", "node": "0-0"})

    def test_one_side_only(self):
        # The other host does not see us, for example its state is older.
        hosts = two_hosts()
        hosts[1]["nodes"].pop()
        self.assertEqual(lab.connections(hosts), [[{"host": "a", "node": "0-1"}]])

        # Two cables are not one from the host to itself.
        hosts[0]["nodes"].append(node("xdomain", PEER_UUID, 3))
        self.assertEqual(lab.connections(hosts), [[{"host": "a", "node": "0-1"}], [{"host": "a", "node": "0-3"}]])

    def test_loop(self):
        hosts = two_hosts()[:1]
        hosts[0]["nodes"] = [node("router", HOST_UUID), node("xdomain", HOST_UUID, 1), node("xdomain", HOST_UUID, 3)]
        self.assertEqual(lab.connections(hosts), [[{"host": "a", "node": "0-1"}, {"host": "a", "node": "0-3"}]])

    def test_parent_is_missing(self):
        hosts = two_hosts()
        hosts[0]["nodes"][1]["parent"] = "0-701"
        self.assertEqual(lab.connections(hosts), [[{"host": "b", "node": "0-3"}]])

    def test_numbers(self):
        self.assertEqual(lab.loads(b'[1, 1.5, null]'), [1, 1.5, None])
        for text in ("NaN", "[-Infinity]", '{"a": 1e999}'):
            with self.assertRaises(ValueError):
                lab.loads(text)

    def test_unknown_peer(self):
        self.assertEqual(lab.connections(two_hosts()[:1]), [])

    def test_no_sensitive_data(self):
        combined = lab.combine([topology.host("a", state(device("0-0", "device", 0, unique_id=HOST_UUID)))])
        (router,) = combined["hosts"][0]["nodes"]
        self.assertEqual(router["uuid"], HOST_UUID)
        self.assertNotIn("key", router)
        self.assertNotIn("registers", router)

    def test_no_registers(self):
        # The tree does not need them.
        combined = lab.combine([topology.host("a", state(
            device("0-0", "device", 0),
            device("0-3", "device", 0x3),
            device("0-70503", "xdomain", 0x70503),
        ))])
        (host,) = combined["hosts"]
        self.assertEqual(
            [(n["id"], n["parent"], n["parent_adapter"]) for n in host["nodes"]],
            [("0-0", None, None), ("0-3", "0-0", 3), ("0-70503", "0-503", 7)],
        )
        self.assertTrue(host["errors"])
        page.render(combined)

    def test_quick(self):
        devices = state(
            device("0-0", "device", 0, unique_id=HOST_UUID),
            device("0-1", "device", 1, unique_id=PEER_UUID),
            device("0-3", "device", 3, unique_id="3"),
        ).find_devices()
        previous = topology.host("a", state(
            device("0-0", "device", 0, unique_id=HOST_UUID),
            device("0-1", "device", 1, unique_id=PEER_UUID),
            device("0-3", "device", 3, unique_id="4"),
        ))
        port = {"adapter": 1, "state": "CL0", "upstream": False, "route": 1, "speeds": [2, 3],
                "target_speed": 3, "lanes": 2, "credits": None, "cl_states": None,
                "margining": None, "margins": None}
        for n in previous["nodes"]:
            n["ports"] = [port]
        previous["tunnels"] = [
            {"kind": "PCI", "src": "0-0:9", "dst": dst, "route": route, "details": None, "paths": []}
            for dst, route in (("0-1:9", ["0-0", "0-1"]), ("0-3:9", ["0-0", "0-3"]))
        ]
        host = topology.quick_host(devices, previous)
        lab.check_host(host)
        self.assertFalse(host["complete"])
        # The last one was replaced with another device.
        self.assertEqual([n["ports"] for n in host["nodes"]], [[port], [port], []])
        self.assertEqual([t["dst"] for t in host["tunnels"]], ["0-1:9"])

    def test_removed_when_read(self):
        # The attributes of the last one were removed at the same time.
        devices = state(device("0-0", "device", 0), device("0-1", "device", 1)).find_devices()
        with tempfile.TemporaryDirectory() as directory:
            bus = pathlib.Path(directory)
            for name in ("0-0", "0-1"):
                (bus / "devices" / name).mkdir(parents=True)
            (bus / "devices/0-0/uevent").touch()
            with unittest.mock.patch.object(agent, "BUS", bus):
                self.assertEqual([d.kernel_name for d in agent.present(devices)], ["0-0"])

    def test_errors(self):
        values = {"ADP_CS_6": 1, "ADP_CS_7": 421, "ADP_CS_8": 0}

        def adapter(lane=None, registers=values):
            return types.SimpleNamespace(
                is_lane0=lane == 0, is_lane1=lane == 1,
                register=lambda name: types.SimpleNamespace(value=registers[name]))

        found = [topology.errors(a) for a in (adapter(0), adapter(1), adapter(), adapter(0, {}))]
        # The second lane can have anything in these.
        self.assertEqual(found, [{"hec": 1, "hopid": 421, "ecc": 0}, None,
                                 {"hec": None, "hopid": 421, "ecc": None}, None])
        self.assertTrue(lab.matches(found, [(lab.ERRORS, type(None))]))

    def test_tunnel_events(self):
        def event(what, details):
            return types.SimpleNamespace(tunnel_event=what, tunnel_details=details,
                                         device=types.SimpleNamespace(domain=0))

        nodes = [
            {"id": name, "kind": kind, "parent": parent, "parent_adapter": adapter, "adapters": [
                {"adapter": 9, "kind": "PCIe Down", "state": "Disabled", "plugged": None},
                {"adapter": 12, "kind": "USB3 Gen X Down", "state": "U0", "plugged": None},
                {"adapter": 11, "kind": "DisplayPort OUT", "state": "Disabled", "plugged": False}]}
            for name, kind, parent, adapter in (
                ("0-0", "router", None, None), ("0-1", "router", "0-0", 1),
                ("0-3", "router", "0-0", 3), ("0-501", "router", "0-1", 5),
                ("0-701", "xdomain", "0-1", 7))
        ]
        host = topology.update_tunnels({"nodes": nodes, "tunnels": []}, [
            event("activated", "1:9 <-> 501:9 (PCI)"), event("activated", "0:12 <-> 1:20 (USB3)"),
            event("activated", "0:7 <-> 1:7 (DMA)"), event("activated", "3:5 <-> 501:11 (DP)"),
            event("activated", "3:5 <-> 501:11 (DP)"), event("low bandwidth", "(DP)"),
            event("activated", "5:9 <-> 501:9 (PCI)"), event(None, None),
        ])
        self.assertTrue(lab.matches(host["tunnels"], [lab.TUNNEL]))
        self.assertEqual([(t["kind"], t["src"], t["dst"], t["route"]) for t in host["tunnels"]], [
            ("PCIe", "0-1:9", "0-501:9", ["0-1", "0-501"]),
            ("USB3 Gen X", "0-0:12", "0-1:20", ["0-0", "0-1"]),
            ("DMA", "0-0:7", "0-1:7", ["0-0", "0-1", "0-701"]),
            ("DisplayPort", "0-3:5", "0-501:11", ["0-3", "0-0", "0-1", "0-501"]),
        ])
        states = {n["id"]: [a["state"] for a in n["adapters"]] for n in host["nodes"]}
        self.assertEqual((states["0-1"], states["0-3"]), (["Enabled", "U0", "Disabled"], ["Disabled", "U0", "Disabled"]))
        self.assertEqual([n["adapters"][2]["plugged"] for n in host["nodes"]],
                         [False, False, False, True, False])
        host = topology.update_tunnels(host, [event("deactivated", "1:9 <-> 501:9 (PCI)")])
        self.assertEqual([t["kind"] for t in host["tunnels"]], ["USB3 Gen X", "DMA", "DisplayPort"])
        self.assertEqual(host["nodes"][1]["adapters"][0]["state"], "Disabled")
        self.assertEqual(nodes[1]["adapters"][0]["state"], "Disabled")

    def test_firmware_cm(self):
        router = device("0-0", "device", 0, unique_id=HOST_UUID)
        for security, deauthorization, expected in (
            ("user", 1, False), ("user", 0, True), ("none", 0, True), ("secure", 0, True),
            ("nopcie", 0, None), ("user", None, None),
        ):
            domain = types.SimpleNamespace(
                kind="domain", domain=0, security_level=security,
                deauthorization=None if deauthorization is None else bool(deauthorization))
            nodes = [topology.node(d) for d in state(router).find_devices()]
            topology.add_firmware(nodes, [domain])
            self.assertEqual([n["firmware_cm"] for n in nodes], [expected], (security, deauthorization))
        # The domain is not there.
        (node,) = topology.host("a", state(router))["nodes"]
        self.assertIsNone(node["firmware_cm"])

    def test_adapters(self):
        def adapter(number, kind, state, names=None, **values):
            def register(name):
                values = (names or {})[name]
                return types.SimpleNamespace(value_name=values.get, fields=lambda: values)
            flags = dict.fromkeys(("is_lane0", "is_lane1", "is_protocol", "is_upstream"), False)
            return types.SimpleNamespace(number=number, kind=kind, state=state, register=register,
                                         **{**flags, **values})

        ltssm = {"ADP_PCIE_CS_0": {"LTSSM": "L1 state"}}
        router = types.SimpleNamespace(adapters=[
            adapter(1, "Lane", "CL0", is_lane0=True, is_upstream=True),
            adapter(2, "Lane", "CLd", is_lane1=True),
            adapter(3, "Inactive", "Unknown"),
            adapter(4, "PCIe Down", "Enabled", ltssm, is_protocol=True),
            adapter(5, "PCIe Down", "Disabled", ltssm, is_protocol=True),
            adapter(6, "USB 3 Down", "Enabled", is_protocol=True),
            adapter(7, "DisplayPort OUT", "Disabled", {"ADP_CS_4": {"Plugged": 1}}, is_protocol=True),
            adapter(8, "DisplayPort OUT", "Disabled", {"ADP_CS_4": {"Plugged": 0}}, is_protocol=True),
            adapter(9, "DisplayPort IN", "Disabled", {"ADP_CS_4": {"Plugged": 0}}, is_protocol=True),
            adapter(10, "DisplayPort OUT", "Disabled", is_protocol=True),
        ])
        self.assertEqual([tuple(a.values())[:4] for a in topology.adapters(router)], [
            (1, "Lane 0 (upstream)", "CL0", None), (2, "Lane 1", "CLd", None), (3, None, None, None),
            (4, "PCIe Down", "L1", None), (5, "PCIe Down", "Disabled", None),
            (6, "USB 3 Down", "Enabled", None), (7, "DisplayPort OUT", "Disabled", True),
            (8, "DisplayPort OUT", "Disabled", False), (9, "DisplayPort IN", "Disabled", None),
            (10, "DisplayPort OUT", "Disabled", None),
        ])

    def test_tmu_mode(self):
        def source(**registers):
            def register(name):
                return types.SimpleNamespace(fields=lambda: registers[name])
            return types.SimpleNamespace(register=register, is_lane0=True, is_upstream=True)

        def mode(rate, uni=0, parent=16, **registers):
            router = source(TMU_RTR_CS_3={"TSPacketInterval": rate})
            router.adapters = [source(TMU_ADP_CS_3={"EnableUniDirectionalMode": uni}, **registers)]
            return topology.tmu_mode(router, source(TMU_RTR_CS_3={"TSPacketInterval": parent}))

        self.assertEqual(mode(16), "Bi-directional, HiFi")
        self.assertEqual(mode(0), "Off")
        # Rate of the router itself is not used in this mode.
        self.assertEqual(mode(0, uni=1), "Uni-directional, HiFi")
        self.assertEqual(mode(0, uni=1, parent=1000), "Uni-directional, LowRes")
        self.assertEqual(mode(0, uni=1, parent=5), "Uni-directional")
        self.assertEqual(mode(16, uni=1, parent=0), "Off")
        for enabled, expected in (1, "Enhanced uni-directional, MedRes"), (0, "Bi-directional, HiFi"):
            self.assertEqual(mode(16, TMU_ADP_CS_8={"Enable Enhanced Uni-Directional Mode": enabled}), expected)
        router = source()
        router.adapters = [source()]
        self.assertIsNone(topology.tmu_mode(router, source()))
        self.assertIsNone(topology.tmu_mode(router, None), "host router")

    def test_lanes(self):
        def router(disabled, names=("LANE_ADP_CS_0", "LANE_ADP_CS_1")):
            def register(lane, name):
                if name not in names:
                    raise KeyError(name)
                values = {"Supported Link Speeds": 14, "Target Link Speed": 12,
                          "Lane Disable": disabled[lane], "CL0s Support": 1, "CL1 Support": 1,
                          "CL2 Support": 0, "CL0s Enable": 1, "CL1 Enable": 0, "CL2 Enable": 0}
                return types.SimpleNamespace(fields=lambda: values)
            found = {i + 1: types.SimpleNamespace(
                number=i + 1, state="CL0", is_lane0=not i, is_lane1=bool(i), is_upstream=False,
                downstream_route=1, register=lambda name, i=i: register(i, name)) for i in (0, 1)}
            return types.SimpleNamespace(adapters=found.values(), adapter=found.get)

        for disabled, lanes in (((0, 0), 2), ((0, 1), 1), ((1, 1), 0)):
            port, = topology.ports(router(disabled))
            self.assertTrue(lab.matches(port, lab.PORT))
            self.assertEqual((port["speeds"], port["target_speed"], port["lanes"]), ([2, 3, 4], 3, lanes))
            self.assertEqual(port["cl_states"], {"supported": ["CL0s", "CL1"], "enabled": ["CL0s"]})
        port, = topology.ports(router((0, 0), names=()))
        self.assertTrue(lab.matches(port, lab.PORT))
        self.assertEqual((port["speeds"], port["lanes"]), ([], None))
        self.assertIsNone(port["credits"], "earlier tbtools")
        self.assertIsNone(port["margining"], "earlier tbtools")
        self.assertIsNone(port["cl_states"])

        for value in (True, False, None):
            found = router((0, 0))
            found.adapter(1).has_margining = value
            port, = topology.ports(found)
            self.assertIs(port["margining"], value)

    def test_margins(self):
        def adapter(caps=None, err=None):
            return types.SimpleNamespace(margining_caps=unittest.mock.Mock(return_value=caps, side_effect=err))

        for caps, found in ((None, []), ({"time": None}, ["voltage"]), ({"time": {"destructive": True}}, ["voltage"]),
                            ({"time": {"destructive": False}}, ["voltage", "time"])):
            self.assertEqual(topology.margins(adapter(caps), 1), found)
        self.assertIsNone(topology.margins(adapter(err=OSError())), "not in the saved state")
        self.assertIsNone(topology.margins(types.SimpleNamespace()), "earlier tbtools")

    def test_retimer_margins(self):
        """These are kept until everything is read again."""
        devices = state(device("0-0", "device", 0, unique_id=HOST_UUID),
                        device("0-0:1.1", "retimer", 0, adapter=1, index=1),
                        device("0-0:1.2", "retimer", 0, adapter=1, index=2))
        previous = topology.host("a", devices)
        retimers = previous["nodes"][0]["retimers"]
        self.assertEqual([r["margins"] for r in retimers], [None, None])
        retimers[0]["margins"] = ["voltage"]
        host = topology.quick_host(devices.find_devices(), previous)
        self.assertEqual(host["nodes"], previous["nodes"])

    def test_credits(self):
        def pool(name, used, total):
            return types.SimpleNamespace(name=name, used=used, total=total)

        def adapter(found):
            return types.SimpleNamespace(read_credits=lambda: found, paths=[1, 2])

        self.assertIsNone(topology.credits(adapter(None)))
        for pools, used in (
            ((pool("common", 12, 58), pool("DP", 0, 3), pool("PCIe", 0, 9)), 0),
            ((pool("common", 103, 158), pool("DP", 1, 2), pool("DMA", 0, 1)), 101),
            ((pool("common", 0, 0),), 0),
        ):
            shared = types.SimpleNamespace(credits=14)
            found = topology.credits(adapter(types.SimpleNamespace(pools=pools, shared=shared)))
            self.assertTrue(lab.matches(found, lab.CREDITS))
            self.assertEqual((lab.used_credits(found), found["shared"], found["paths"]), (used, 14, 2))
        found = topology.credits(adapter(types.SimpleNamespace(pools=[], shared=None)))
        self.assertEqual(found["shared"], 0)

    def test_packets(self):
        registers = [types.SimpleNamespace(value=v) for v in (1, 0, 0, 5, 2, 7)]
        adapter = types.SimpleNamespace(counter_registers=registers)
        self.assertEqual(topology.packets(adapter, 1), {"received": 2 << 32 | 5, "dropped": 7})
        self.assertEqual(topology.packets(adapter, 2), {})

    def test_buffers(self):
        def found(credits, flags, kind="lane0", hop=9):
            first = {"Path Credits Allocated": credits, "Valid": 1}
            second = {"Weight": 1, "Priority": 5, "Ingress Flow Control Flag": flags & 1,
                      "Ingress Shared Buffering Enable Flag": flags >> 1}
            registers = [types.SimpleNamespace(name=name, offset=offset, fields=lambda fields=fields: fields)
                         for name, offset, fields in (
                             ("PATH_CS_0", 16, {"Path Credits Allocated": 99}), (None, 17, {}),
                             ("PATH_CS_0", 18, first), ("PATH_CS_1", 19, second))]
            adapter = types.SimpleNamespace(path_registers=registers, is_lane0=kind == "lane0",
                                            is_lane1=kind == "lane1")
            values = topology.buffers(types.SimpleNamespace(in_adapter=adapter, in_hop=hop))
            return tuple(values[n] for n in ("credits", "flow_control", "priority", "weight"))

        self.assertEqual(found(20, 1), (20, "dedicated", 5, 1))
        self.assertEqual(found(14, 3), (14, "shared", 5, 1))
        self.assertEqual(found(0, 0, "lane1"), (0, "none", 5, 1))
        self.assertEqual(found(2, 1, "protocol"), (None, None, 5, 1))
        # One of the registers is not known, or there is nothing.
        self.assertEqual(found(20, 1, hop=8), (None,) * 4)
        self.assertEqual(found(20, 1, hop=30), (None,) * 4)

    def test_earlier_agent(self):
        """It does not tell about the credits of the paths."""
        def data(**values):
            hop = {"router": "0-0", "in_adapter": 7, "in_hop": 1, "out_adapter": 1, "out_hop": 9, **values}
            return {"name": "", "complete": True, "kernel": None, "time": 1, "errors": [], "nodes": [], "tunnels": [{
                "kind": "DMA", "src": "0-0:7", "dst": "0-0:1", "route": ["0-0"], "details": None,
                "paths": [{"name": "DMA TX", "hops": [hop]}]}]}

        known = {"credits": 14, "flow_control": "shared", "priority": 5, "weight": 1}
        for found, expected in (data(), dict.fromkeys(known)), (data(**known), known):
            lab.add_missing(found)
            self.assertTrue(lab.matches(found, lab.HOST))
            self.assertEqual({k: found["tunnels"][0]["paths"][0]["hops"][0][k] for k in known}, expected)
        for wrong in (None, [], {"tunnels": 1}, {"tunnels": [1, {}, {"paths": 1}, {"paths": [1, {"hops": [1]}]}]}):
            lab.add_missing(wrong)

    def test_compressed(self):
        contents = state(device("0-0", "device", 0)).to_json().encode()
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "state"
            for data in (contents, gzip.compress(contents)):
                path.write_bytes(data)
                self.assertEqual(topology.read_state(path).kernel, "7.4.0")

    def test_page_escapes_names(self):
        name = "</script><script>alert(1)</script>"
        combined = lab.combine([topology.host("a", state(device("0-0", "device", 0, device_name=name)))])
        self.assertNotIn(name, page.render(combined))
        self.assertIn("\\u003c/script>", page.render(combined))


if __name__ == "__main__":
    unittest.main()
