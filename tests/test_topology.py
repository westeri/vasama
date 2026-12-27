"""Tests that use made up states so they do not need any hardware."""

import gzip
import json
import pathlib
import tempfile
import unittest

import tbtools

from vasama import lab, page, topology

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
    return {"id": f"0-{route:x}", "kind": kind, "uuid": uuid, "route": route, "domain": 0}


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
        port = {"adapter": 1, "state": "CL0", "upstream": False, "route": 1}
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
