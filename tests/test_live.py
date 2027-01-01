# SPDX-License-Identifier: MIT
"""Tests of the problems that are found from the topology."""

import unittest

from vasama import live


def node(name, route, parent=None, adapter=None, lanes=(2, 2)):
    link = {"mode": "usb4", "rx_speed": 20, "rx_lanes": lanes[0], "tx_speed": 20, "tx_lanes": lanes[1]}
    return {"id": name, "kind": "router", "domain": 0, "route": route, "vendor": None, "name": None, "uuid": None,
            "vendor_id": 1, "device_id": 1, "parent": parent, "parent_adapter": adapter, "link": link if parent else None}


def tunnel(kind, *route, details=None, **values):
    return {"kind": kind, "src": f"{route[0]}:5", "dst": f"{route[-1]}:11", "route": list(route), "details": details or values}


class Topology(unittest.TestCase):
    def problems(self, *tunnels, errors=(), lanes=(2, 2)):
        self.host = {"name": "alpha", "errors": list(errors), "tunnels": list(tunnels), "nodes": [
            node("0-0", 0), node("0-1", 1, "0-0", 1, lanes), node("0-701", 0x701, "0-1", 7)]}
        return [(f["node"], f["adapter"], f["message"]) for f in live.findings(self.host)]

    def test_allocated(self):
        much = "More bandwidth of the link is allocated than there is without the guard band"
        usb3 = tunnel("USB3 Gen X", "0-0", "0-1", allocated_down=18050, allocated_up=18000)
        display = tunnel("DisplayPort", "0-0", "0-1", "0-701", allocated=18000)
        self.assertEqual(self.problems(usb3, display), [])
        self.assertEqual(self.problems(usb3, display, display), [("0-0", 1, much)])
        # The GPU is in the device, and there is only one lane towards the host.
        plain = tunnel("DisplayPort", "0-1", "0-0", link_rate=8100, lanes=4)
        self.assertEqual(self.problems(plain), [])
        self.assertEqual(self.problems(plain, lanes=(3, 1)), [("0-0", 1, much)])
        self.assertEqual(self.problems(plain, lanes=(1, 3)), [])

    def test_requested(self):
        values = {"estimated": 20000, "allocated": 16000}
        self.assertEqual(self.problems(tunnel("DisplayPort", "0-0", "0-1", requested=20000, **values)), [])
        self.assertEqual(self.problems(tunnel("DisplayPort", "0-0", "0-1", requested=24000, **values)), [
            ("0-0", 5, "The graphics driver asks for more bandwidth for 0-1:11 than is available")])

    def test_not_known(self):
        for details in (None, "could not read", {"allocated": None}, {"estimated": 1, "requested": "2"}):
            with self.subTest(details=details):
                self.assertEqual(self.problems({**tunnel("DisplayPort", "0-0", "0-1"), "details": details}), [])

    def test_errors(self):
        self.assertEqual(self.problems(errors=["0-1: timed out", "tunnels: failed"]), [
            ("0-1", None, "Could not read: timed out"), ("0-0", None, "Could not read: tunnels: failed")])

    def test_changes(self):
        self.problems(tunnel("DisplayPort", "0-0", "0-1", allocated=40000))
        (bandwidth,) = live.events(self.host)
        other = ("Problem in something", "from the registers")
        self.assertEqual(live.changes([other], [], self.host), ([], []))
        self.assertEqual(live.changes([other], [bandwidth], self.host), ([], [("found", *bandwidth)]))
        self.assertEqual(live.changes([bandwidth], [bandwidth], self.host), ([], []))
        # The tunnels may not be there because they could not be read.
        self.problems(errors=["tunnels: failed"])
        self.assertEqual(live.changes([bandwidth], [], self.host), ([], []))
        self.problems()
        self.assertEqual(live.changes([other, bandwidth], [], self.host), ([("gone", *bandwidth)], []))
