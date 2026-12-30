# SPDX-License-Identifier: MIT
"""Reading and writing of the registers."""

import sys
import types
import unittest
import unittest.mock
import warnings

from vasama import changes, lab, registers

from .test_topology import HOST_UUID

COMMAND = {
    "operation": "registers", "device": "1-301", "uuid": HOST_UUID, "adapter": 3,
    "space": "config", "retimer": None,
}

WRITE = {
    **COMMAND, "operation": "write-register", "offset": 0x31, "name": "LANE_ADP_CS_1", "values": [],
    "fields": [{"name": "State", "value": 2}], "force": False,
}


class Register:
    def __init__(self, offset, name=None, value=5, cap_id=0, relative_offset=0):
        self.offset, self.name, self.value, self.cap_id = offset, name, value, cap_id
        self.vs_cap_id, self.relative_offset, self.dwords = 0, relative_offset, [value, 0]

    def fields(self):
        return {"State": self.value} if self.name else {}

    def value_name(self, name):
        return "CL0"


class Registers(unittest.TestCase):
    def setUp(self):
        self.adapter = types.SimpleNamespace(
            registers=[Register(0x31, "LANE_ADP_CS_1", cap_id=1, relative_offset=1)],
            path_registers=[Register(16), Register(17)],
            counter_registers=[Register(i) for i in range(6)], has_sideband=True,
            sideband=lambda retimer: types.SimpleNamespace(registers=[Register(retimer or 0)]))
        self.router = types.SimpleNamespace(
            is_router=True, unique_id=HOST_UUID, registers=[Register(0, "ROUTER_CS_0")],
            adapter=lambda number: {3: self.adapter}[number])

    def run_read(self, **values):
        self.found = []
        module = types.SimpleNamespace(find_device=lambda *a: self.found.append(a) or self.router)
        with unittest.mock.patch.dict(sys.modules, tbtools=module):
            return registers.run({**COMMAND, **values})

    def test_check(self):
        registers.check(COMMAND)
        registers.check({**COMMAND, "adapter": 0})
        registers.check({**COMMAND, "adapter": 0, "space": "drom"})
        registers.check({**COMMAND, "space": "sideband", "retimer": 1})
        for command in (
            None, [], {}, {**COMMAND, "operation": "reset-port"}, {**COMMAND, "extra": 1},
            {**COMMAND, "adapter": 64}, {**COMMAND, "adapter": -1}, {**COMMAND, "adapter": True},
            {**COMMAND, "space": "other"}, {**COMMAND, "space": "drom"}, {**COMMAND, "space": "path", "adapter": 0},
            {**COMMAND, "retimer": 1}, {**COMMAND, "space": "sideband", "retimer": 0},
            {**COMMAND, "device": "0-1/.."}, {**COMMAND, "uuid": ""},
        ):
            with self.assertRaises(ValueError, msg=command):
                registers.check(command)

    def test_read(self):
        self.assertEqual(self.run_read(), [{
            "offset": 0x31, "name": "LANE_ADP_CS_1", "place": "Capability 1 + 1", "values": [5],
            "fields": [{"name": "State", "value": 5, "text": "CL0"}],
        }])
        self.assertEqual(self.found, [(0x301, 1)])
        self.assertEqual([r["name"] for r in self.run_read(adapter=0)], ["ROUTER_CS_0"])
        self.assertEqual([r["place"] for r in self.run_read(space="path")], ["HopID 8"] * 2)
        self.assertEqual([(r["place"], r["name"]) for r in self.run_read(space="counters")][2:4],
                         [("Set 0", "Dropped Packets"), ("Set 1", "Received Counter Low")])
        self.assertEqual([(r["offset"], r["values"]) for r in self.run_read(space="sideband", retimer=2)],
                         [(2, [5, 0])])

    def read_drom(self, **values):
        def entry(offset, kind, /, **fields):
            return types.SimpleNamespace(offset=offset, kind=kind, bytes=bytes([5, 1]), fields=lambda: fields)

        drom = types.SimpleNamespace(**{
            "version": 1, "length": 40, "crc32": 0x1234, "is_crc32_valid": True, "is_tb3_compatible": True,
            "uuid": 0x8086000000000001, "crc8": 3, "is_crc8_valid": False, "header": bytes([1, 2]),
            "entries": lambda: [
                entry(22, "LaneAdapter", adapter_num=1, dual_lane_adapter=True, dual_lane_adapter_num=2),
                entry(30, "AsciiVendorName", value="Vendor"),
                entry(40, "ProductDescriptor", vendor=0x8087, fw_version="1.2"),
                entry(55, "Usb3PortMapping", value=[{"usb3_adapter_num": 17}, {"usb3_adapter_num": 18}]),
                entry(69, "Generic", kind=48, data=[1, 2]), entry(73, "Unknown", value=[1])], **values})
        self.router.read_drom = lambda: drom
        module = types.SimpleNamespace(find_device=lambda *a: self.router, vendor_name={0x8087: "Intel"}.get)
        with unittest.mock.patch.dict(sys.modules, tbtools=module):
            found = registers.run({**COMMAND, "adapter": 0, "space": "drom"})
        self.assertTrue(lab.matches(found, [registers.REGISTER]))
        return [(r["offset"], r["name"], r["values"],
                 [(f["name"], f["value"], f["text"]) for f in r["fields"]]) for r in found]

    def test_unreadable(self):
        """The others are there even if one of the routers did not answer."""
        class Silent(types.SimpleNamespace):
            @property
            def registers(self):
                raise OSError("registers are not accessible")
            adapters = registers

        def no_drom():
            raise OSError("no DROM")

        values = {"domain": 0, "is_router": True, "kind": "router", "read_drom": no_drom}
        self.adapter.number = 3
        good = types.SimpleNamespace(**values, route=1, kernel_name="0-1", unique_id=HOST_UUID, adapters=[self.adapter],
                                     registers=self.router.registers, adapter=self.router.adapter)
        silent = Silent(**values, route=3, kernel_name="0-3", unique_id="other")
        state = types.SimpleNamespace(time=1, find_devices=lambda: [silent, good])
        found = registers.from_state("host", state)
        self.assertEqual({(f["device"], f["adapter"], f["space"]) for f in found},
                         {("0-1", 0, "config"), *(("0-1", 3, s) for s in ("config", "path", "counters", "sideband"))})

    def test_drom(self):
        self.assertEqual(self.read_drom(), [
            (0, "Header", [1, 2], [
                ("Version", 1, None), ("Length", 40, None), ("CRC32", 0x1234, "valid"),
                ("UUID", None, "8086000000000001"), ("CRC8", 3, "not valid")]),
            (22, "Lane Adapter 1", [5, 1], [
                ("Dual Lane Adapter", 1, "yes"), ("Dual Lane Adapter Number", 2, None)]),
            (30, "ASCII Vendor Name", [5, 1], [("Value", None, "Vendor")]),
            (40, "Product Descriptor", [5, 1], [("Vendor", 0x8087, "Intel"), ("Firmware Version", None, "1.2")]),
            (55, "USB3 Port Mapping", [5, 1], [
                ("1: USB3 Adapter Number", 17, None), ("2: USB3 Adapter Number", 18, None)]),
            (69, "Generic Entry", [5, 1], [("Kind", 48, None)]), (73, "Unknown Entry", [5, 1], []),
        ])
        names = [name for name, *_ in self.read_drom(is_tb3_compatible=False, uuid=None, crc8=None)[0][3]]
        self.assertEqual(names, ["Version", "Length", "CRC32"])

    def test_no_drom(self):
        def missing():
            raise FileNotFoundError

        self.router.read_drom = missing
        with self.assertRaisesRegex(ValueError, "does not have DROM"):
            self.run_read(adapter=0, space="drom")

    def test_refused(self):
        with self.assertRaises(LookupError):
            self.run_read(adapter=4)
        with self.assertRaises(ValueError):
            self.run_read(uuid="other")
        self.adapter.has_sideband = False
        with self.assertRaises(ValueError):
            self.run_read(space="sideband")

    def write(self, warning=None, **values):
        written = []

        def function(offset, value):
            if warning:
                warnings.warn(warning)
            written.append((offset, value))

        self.router.write = self.adapter.write = self.adapter.write_path = function
        self.adapter.sideband = lambda retimer: types.SimpleNamespace(
            registers=[Register(retimer or 0)], write=function)
        module = types.SimpleNamespace(find_device=lambda *a: self.router)
        try:
            with unittest.mock.patch.dict(sys.modules, tbtools=module):
                self.assertEqual(changes.run({**WRITE, **values}), [])
        finally:
            self.written = written
        return written

    def test_check_write(self):
        changes.check(WRITE)
        changes.check({**WRITE, "values": [0xffffffff], "fields": []})
        changes.check({**WRITE, "space": "sideband", "values": [1] * 16, "fields": []})
        for values in (
            {"values": [1]}, {"fields": []}, {"values": [1, 2], "fields": []}, {"extra": 1},
            {"values": [1 << 32], "fields": []}, {"values": [-1], "fields": []}, {"values": [True], "fields": []},
            {"fields": [{"name": "State", "value": 1 << 32}]}, {"fields": WRITE["fields"] * 2},
            {"offset": -1}, {"offset": 0x2000}, {"space": "counters"}, {"adapter": 64}, {"force": 1},
            {"space": "path", "adapter": 0}, {"device": "../0-1"}, {"name": "x" * 101},
            {"space": "sideband", "values": [1] * 17, "fields": []},
            {"space": "drom", "adapter": 0},
        ):
            with self.assertRaises(ValueError, msg=values):
                changes.check({**WRITE, **values})

    def test_describe_write(self):
        self.assertEqual(changes.describe(WRITE), "Write LANE_ADP_CS_1 of 1-301 adapter 3: State = 0x2")
        self.assertEqual(
            changes.describe({**WRITE, "space": "sideband", "retimer": 1, "offset": 9, "name": None,
                              "values": [1, 2], "fields": []}),
            "Write sideband 0x9 of 1-301 adapter 3 retimer 1: 0x00000001 0x00000002")
        self.assertIn("Write HopID 8 PATH_CS_1 of 1-301",
                      changes.describe({**WRITE, "space": "path", "offset": 17, "name": "PATH_CS_1"}))

    def test_write(self):
        self.assertEqual(self.write(), [(0x31, {"State": 2})])
        self.assertEqual(self.write(values=[7], fields=[]), [(0x31, [7])])
        self.assertEqual(self.write(adapter=0, offset=0, name="ROUTER_CS_0"), [(0, {"State": 2})])
        self.assertEqual(self.write(space="path", offset=17, name=None, values=[7], fields=[]), [(17, [7])])
        self.assertEqual(self.write(space="sideband", retimer=2, offset=2, name=None, values=[1, 2], fields=[]),
                         [(2, [1, 2])])

    def test_write_refused(self):
        for values in ({"name": "LANE_ADP_CS_0"}, {"name": None}, {"offset": 0x32}, {"uuid": "other"},
                       {"warning": "read only"}):
            with self.assertRaises(ValueError, msg=values):
                self.write(**values)
            self.assertEqual(self.written, [])
        self.assertEqual(len(self.write(warning="read only", force=True)), 1)


if __name__ == "__main__":
    unittest.main()
