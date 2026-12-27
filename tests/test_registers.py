"""Reading of the registers."""

import sys
import types
import unittest
import unittest.mock

from vasama import registers

from .test_topology import HOST_UUID

COMMAND = {
    "operation": "registers", "device": "1-301", "uuid": HOST_UUID, "adapter": 3,
    "space": "config", "retimer": None,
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
        registers.check({**COMMAND, "space": "sideband", "retimer": 1})
        for command in (
            None, [], {}, {**COMMAND, "operation": "reset-port"}, {**COMMAND, "extra": 1},
            {**COMMAND, "adapter": 64}, {**COMMAND, "adapter": -1}, {**COMMAND, "adapter": True},
            {**COMMAND, "space": "drom"}, {**COMMAND, "space": "path", "adapter": 0},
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

    def test_refused(self):
        with self.assertRaises(LookupError):
            self.run_read(adapter=4)
        with self.assertRaises(ValueError):
            self.run_read(uuid="other")
        self.adapter.has_sideband = False
        with self.assertRaises(ValueError):
            self.run_read(space="sideband")


if __name__ == "__main__":
    unittest.main()
