# SPDX-License-Identifier: MIT
"""PCI and USB devices of the hosts."""

import io
import json
import pathlib
import tempfile
import unittest
import unittest.mock

from vasama import agent, buses, history, lab, names

from . import test_network
from .test_network import host
from .test_page import BUSES, pci, usb

class Read(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        for name in ("PCI", "USB"):
            (self.root / name).mkdir()
            patcher = unittest.mock.patch.object(buses, name, self.root / name)
            patcher.start()
            self.addCleanup(patcher.stop)

    def write(self, path, **values):
        for name, value in values.items():
            file = path / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(f"{value}\n")

    def add(self, bus, place, driver=None, supplier=None, **values):
        path = self.root / "devices" / place
        path.mkdir(parents=True, exist_ok=True)
        self.write(path, **values)
        if driver:
            (path / "driver").symlink_to(self.root / "drivers" / driver)
        if supplier:
            (path / f"supplier:pci:{supplier}").mkdir()
        (self.root / bus / path.name).symlink_to(path)
        return path

    def add_pci(self, place, number, **values):
        self.add("PCI", place, **{"class": f"{number:#08x}", "vendor": "0x8086", "device": "0x1234"}, **values)

    def read(self):
        found = buses.read()
        self.assertTrue(lab.matches(found, lab.BUSES))
        lab.check_buses(found)
        return found

    def test_pci(self):
        self.add_pci("pci0000:00/0000:00:0d.2", 0x0c0340, driver="thunderbolt")
        self.add_pci("pci0000:00/0000:00:02.0", 0x030000)
        # There can be other suppliers too.
        self.add_pci("pci0000:00/0000:00:1f.3", 0x040100, supplier="0000:00:02.0")
        self.add_pci("pci0000:00/0000:00:07.0", 0x060400, supplier="0000:00:0d.2")
        self.add_pci("pci0000:00/0000:00:07.0/0000:01:00.0", 0x010802)
        self.add_pci("pci0000:00/0000:00:1c.0", 0x060400)
        found = {d["id"]: d for d in self.read()["pci"]}
        self.assertEqual(list(found), ["0000:00:02.0", "0000:00:07.0", "0000:00:0d.2", "0000:00:1c.0", "0000:00:1f.3",
                                       "0000:01:00.0"])
        self.assertEqual({k: d["usb4"] for k, d in found.items() if d["usb4"]}, {"0000:00:07.0": "0000:00:0d.2"})
        self.assertEqual({k: d["parent"] for k, d in found.items() if d["parent"]}, {"0000:01:00.0": "0000:00:07.0"})
        self.assertEqual(found["0000:00:0d.2"]["driver"], "thunderbolt")

    def test_usb(self):
        def add(place, driver="hub", **values):
            path = self.add("USB", place, idVendor="0abc", idProduct="0001", **values)
            interface = path / f"{path.name}:1.0"
            interface.mkdir()
            if driver:
                (interface / "driver").symlink_to(self.root / "drivers" / driver)

        self.add_pci("pci0000:00/0000:00:0d.2", 0x0c0340)
        controller = "pci0000:00/0000:00:14.0"
        self.add_pci(controller, 0x0c0330)
        add(f"{controller}/usb2")
        add(f"{controller}/usb2/2-10", driver=None)
        add(f"{controller}/usb2/2-2", supplier="0000:00:0d.2", manufacturer="Maker  ", product="Hub", serial="secret")
        add(f"{controller}/usb2/2-2/2-2.1", driver="usbhid")
        (self.root / "USB/2-2:1.0").symlink_to(self.root / "devices" / controller / "usb2/2-2/2-2:1.0")
        found = self.read()
        self.assertEqual([(d["id"], d["parent"], d["drivers"]) for d in found["usb"]], [
            ("2-2", "usb2", ["hub"]), ("2-2.1", "2-2", ["usbhid"]), ("2-10", "usb2", []),
            ("usb2", "0000:00:14.0", ["hub"])])
        hub = found["usb"][0]
        self.assertEqual((hub["vendor"], hub["name"], hub["usb4"]), ("Maker", "Hub", "0000:00:0d.2"))
        self.assertNotIn("secret", json.dumps(found))

    def test_no_bus(self):
        for name in ("PCI", "USB"):
            (self.root / name).rmdir()
        self.assertEqual(self.read(), {**buses.read(), "pci": [], "usb": []})


class Data(unittest.TestCase):
    def test_check(self):
        lab.check_buses(BUSES)
        for wrong in ([usb("1-1", "1-1")], [usb("1-1", "1-2"), usb("1-2", "1-1")], [usb("1-1", "x"), usb("1-1", "x")]):
            with self.assertRaises(ValueError):
                lab.check_buses({**BUSES, "usb": wrong})

    def changes(self, old, new):
        return list(history.bus_changes({"buses": old}, {"buses": new}))

    def test_changes(self):
        less = {**BUSES, "pci": BUSES["pci"][:4], "usb": [BUSES["usb"][0], BUSES["usb"][3]]}
        expected = [("PCI bridge (0000:01:00.0)", "PCIe, 1 more behind it"), ("Maker Hub (1-1)", "USB, 1 more behind it")]
        self.assertEqual(self.changes(less, BUSES), [("added", *e) for e in expected])
        self.assertEqual(self.changes(BUSES, less), [("removed", *e) for e in expected])
        # USB devices behind a controller that came at the same time.
        self.assertEqual(self.changes({**BUSES, "pci": BUSES["pci"][:3], "usb": []}, {**BUSES, "pci": BUSES["pci"][:4]}),
                         [("added", "xHCI controller (0000:00:14.0)", "PCIe, 4 more behind it")])
        for old in (None, {**less, "boot": "y"}, BUSES):
            self.assertEqual(self.changes(old, BUSES), [])

    def test_names(self):
        self.assertEqual([names.class_name(c) for c in (0x0c0340, 0x010802, 0x01ff00, 0xff0000)],
                         ["USB4 host controller", "NVMe controller", "Storage controller", "Device of class ff0000"])
        self.assertEqual([names.usb_name(usb("1-1", "x", **v)) for v in (
            {}, {"name": "Maker Stick"}, {"vendor": None}, {"vendor": None, "name": None}, {"name": None}, {"root": True})],
            ["Maker Stick", "Maker Stick", "Stick", "0001:0002", "Maker", "USB root hub"])
        with tempfile.NamedTemporaryFile("w", suffix=".ids") as file:
            file.write("# Comment\n8086  Intel\n\t0001  Thing\n\t\t8086 0002  Other thing\nC 01  Storage\n\t08  NVMe\n")
            file.flush()
            names.pci_ids.cache_clear()
            self.addCleanup(names.pci_ids.cache_clear)
            with unittest.mock.patch.object(names, "FILES", ("/missing", file.name)):
                found = names.find([{"buses": BUSES}, {"buses": None}, {}])
        self.assertEqual(found["pci"], {"8086:0001": ("Intel", "Thing")})
        self.assertEqual(found["classes"][str(0x060400)], "PCI bridge")


class Send(unittest.TestCase):
    def test_reader(self):
        """These are sent when they have been the same for a while."""
        output = io.BytesIO()
        root = agent.Reader(output, "x")
        root.buses = BUSES
        root.send(host())
        more = {**BUSES, "usb": BUSES["usb"] + [usb("1-3", "usb1")]}
        most = {**more, "usb": more["usb"] + [usb("1-3.1", "1-3")]}
        with (unittest.mock.patch.object(buses, "read") as read,
              unittest.mock.patch.object(agent.time, "monotonic") as now):
            for now.return_value, read.return_value in (
                    (100, BUSES), (102, more), (105, more), (106, most), (107, most), (109, BUSES), (112, most)):
                root.update_buses()
        self.assertEqual([json.loads(line)["buses"] for line in output.getvalue().splitlines()], [BUSES, most])
        # Something else is sent with the same ones.
        root.send({**host(), "errors": ["x"]})
        self.assertEqual(json.loads(output.getvalue().splitlines()[-1])["buses"], most)


class Collector(unittest.TestCase):
    # The tests there would run again if this was inherited.
    setUp, connect, approve, get, send = (
        getattr(test_network.Network, name) for name in ("setUp", "connect", "approve", "get", "send"))

    def test_history(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        less = {**BUSES, "usb": BUSES["usb"][:1]}
        # The first one is from an earlier agent.
        for found in (host(), host(buses=less), host(buses=BUSES), host(buses={**BUSES, "boot": "y"})):
            self.assertEqual(self.client.post("/agent/state", json.dumps(found).encode()), 204)
        self.assertEqual(self.client.post("/agent/state", json.dumps(host(buses={})).encode()), 400)
        data = json.loads(self.get("/api/lab")[1])
        self.assertEqual(data["hosts"][0]["buses"]["boot"], "y")
        self.assertEqual(data["names"]["classes"][str(0x0c0340)], "USB4 host controller")
        self.assertEqual([(e["what"], e["details"]) for e in data["history"] if "USB" in e["details"]], [
            ("Maker Stick (1-2)", "USB"), ("Maker Hub (1-1)", "USB, 1 more behind it")])
        when = next(e["time"] for e in data["history"] if e["what"].startswith("Maker"))
        past = self.server.collector.past_lab(when)
        self.assertEqual(len(past["hosts"][0]["buses"]["usb"]), 4)
        self.assertEqual(past["names"]["classes"], data["names"]["classes"])
