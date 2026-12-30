# SPDX-License-Identifier: MIT
import copy
import unittest

from vasama import expected

LINK = {"mode": "USB4", "rx_speed": 20, "rx_lanes": 2, "tx_speed": 20, "tx_lanes": 2}


def node(name, title, parent=None, adapter=None, kind="router"):
    domain, route = name.split("-")
    return {"id": name, "uuid": f"uuid of {title}", "kind": kind, "domain": int(domain), "route": int(route, 16),
            "name": title, "vendor_id": 1, "device_id": 1, "parent": parent, "parent_adapter": adapter,
            "link": LINK if parent else None}


def tunnel(kind, src, dst):
    return {"kind": kind, "src": src, "dst": dst}


class Expected(unittest.TestCase):
    def setUp(self):
        self.host = {
            "complete": True, "errors": [],
            "nodes": [node("0-0", "Host"), node("0-1", "Dock", "0-0", 1), node("0-301", "SSD", "0-1", 3),
                      node("0-3", "peer", "0-0", 3, "xdomain")],
            "tunnels": [tunnel("DisplayPort", "0-0:5", "0-1:13"), tunnel("PCIe", "0-1:9", "0-301:8"),
                        tunnel("USB3 Gen X", "0-0:16", "0-1:17"), tunnel("DMA", "0-0:7", "0-3:0")]}
        self.saved = expected.create(self.host, 1, "user")
        self.now = copy.deepcopy(self.host)

    def problems(self):
        return [(f["node"], f["adapter"], f["message"]) for f in expected.problems("alpha", self.saved, self.now)]

    def remove(self, *names):
        self.now["nodes"] = [n for n in self.now["nodes"] if n["id"] not in names]
        self.now["tunnels"] = [t for t in self.now["tunnels"]
                               if not {t["src"].split(":")[0], t["dst"].split(":")[0]} & set(names)]

    def test_same(self):
        self.assertEqual(self.problems(), [])
        self.assertEqual(expected.describe(self.saved), {"time": 1, "who": "user", "devices": 3, "tunnels": 3})

    def test_allowed(self):
        """More devices, another DP IN, another name of the tunnel and no DMA tunnels."""
        self.now["nodes"].append(node("0-501", "New", "0-1", 5))
        self.now["nodes"][0]["uuid"] = "other"
        self.now["tunnels"] = [tunnel("DisplayPort", "0-0:6", "0-1:13"), tunnel("PCIe", "0-1:9", "0-301:8"),
                               tunnel("USB 3", "0-0:16", "0-1:17"), tunnel("PCIe", "0-1:10", "0-501:8")]
        self.assertEqual(self.problems(), [])

    def test_missing(self):
        self.remove("0-301")
        self.assertEqual(self.problems(), [("0-1", 3, "SSD (0-301) is missing")])

    def test_many_missing(self):
        self.remove("0-1", "0-301", "0-3")
        self.assertEqual(self.problems(), [("0-0", 1, "Dock (0-1) and 1 device behind it are missing"),
                                           ("0-0", 3, "peer (0-3) is missing")])

    def test_no_controller(self):
        self.remove("0-0", "0-1", "0-301", "0-3")
        self.assertEqual(self.problems(), [("0-0", None, "Host (0-0) and 3 devices behind it are missing")])

    def test_other_device(self):
        self.now["nodes"][2] = node("0-301", "Disk", "0-1", 3)
        self.assertEqual(self.problems(), [("0-1", 3, "SSD (0-301) is missing, Disk (0-301) is there instead")])

    def test_other_port(self):
        self.remove("0-301")
        self.now["nodes"].append({**node("0-501", "SSD", "0-1", 5)})
        self.assertEqual(self.problems(), [("0-1", 3, "SSD (0-301) is missing, it is now 0-501")])

    def test_slower(self):
        self.now["nodes"][1]["link"] = {**LINK, "rx_lanes": 1, "tx_lanes": 1}
        self.assertEqual(self.problems(), [("0-0", 1, "link of Dock (0-1) is 20 Gb/s x1, expected 20 Gb/s x2")])
        # The same number of lanes, only the directions are different.
        self.now["nodes"][1]["link"] = {**LINK, "rx_lanes": 1, "tx_lanes": 3}
        self.assertEqual(self.problems(), [])

    def test_tunnels(self):
        del self.now["tunnels"][0]
        self.assertEqual(self.problems(), [("0-0", None, "DisplayPort tunnel from 0-0 to 0-1:13 is missing")])
        for values in {"complete": False}, {"errors": ["tunnels: failed"]}:
            with self.subTest(values):
                self.now.update({"complete": True, "errors": [], **values})
                self.assertEqual(self.problems(), [])


if __name__ == "__main__":
    unittest.main()
