# SPDX-License-Identifier: MIT
"""Tests of the DROM checks. The DROM is made up but it is parsed the same way as a real one."""

import json
import unittest
from unittest import mock

from vasama import checks, drom

from .test_checks import register
from .test_topology import device, state

# Types of the adapters in ADP_CS_2.
LANE, PCIE_DOWN, PCIE_UP, DP_IN, DP_OUT, USB3_DOWN, USB3_UP = (
    0x1, 0x100101, 0x100102, 0x0e0101, 0x0e0102, 0x200101, 0x200102)
KINDS = {1: LANE, 2: LANE, 3: LANE, 4: LANE, 5: DP_IN, 6: DP_IN, 7: PCIE_UP, 8: PCIE_DOWN, 9: USB3_UP,
         10: USB3_DOWN, 11: USB3_DOWN, 12: DP_OUT, 13: 0}

VENDOR = bytes((9, 1)) + b"Vendor\0"
MODEL = bytes((8, 2)) + b"Model\0"
TMU = bytes((3, 8, 9))
PRODUCT = bytes.fromhex("0f0910043412785645230000000001")
PORTS = bytes.fromhex("080b 01818a 02828b")
MANDATORY = (VENDOR, MODEL, TMU, PRODUCT, PORTS)
LANES = tuple(bytes.fromhex(x) for x in (
    "0881800200000000", "0882900100000000", "0883800400000000", "0884900300000000"))
UUID = 0x8087123456789a00


def crc32(data):
    crc = 0xffffffff
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = crc >> 1 ^ (0x82f63b78 if crc & 1 else 0)
    return crc ^ 0xffffffff


def crc8(data):
    crc = 0xff
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc << 1 ^ (0x07 if crc & 0x80 else 0)) & 0xff
    return crc


def tb3_header():
    uuid = UUID.to_bytes(8, "little")
    return bytes([crc8(uuid)]) + uuid


class Drom(unittest.TestCase):
    def router(self, entries, route=1, version=1, usb4=True, ids=bytes(9), crc=0, reserved=0, kinds=KINDS):
        """Returns hub if the route is not zero. Upstream adapter is always 1."""
        body = b"".join(entries)
        if version < 3:
            body = bytes(6) + body  # Vendor, model and the revisions
        body = bytes([version]) + (len(body) + 3 | reserved << 12).to_bytes(2, "little") + body
        contents = (ids or tb3_header()) + (crc32(body) ^ crc).to_bytes(4, "little") + body
        registers = [register(i, i, 0, v) for i, v in ((1, 1 << 8), (7, UUID >> 32), (8, UUID & 0xffffffff))]
        return state(device(
            f"0-{route:x}", "device", route, usb4_version={"major": 1, "minor": 0} if usb4 else None,
            registers=registers, drom=contents.hex(),
            adapters=[{"adapter": n, "registers": [register(2, 2, 0, kind)]} for n, kind in kinds.items()])).find_devices()[0]

    def check(self, *entries, **values):
        """Checks a DROM that has the mandatory entries too."""
        return self.check_all(*MANDATORY, *entries, **values)

    def check_all(self, *entries, **values):
        values = {"ids": None, **values}
        found = drom.problems(self.router(entries, **values))
        return [(message, adapter) for _, message, adapter, _ in found]

    def messages(self, *entries, **values):
        return [message for message, _ in self.check(*entries, **values)]

    def test_good(self):
        everything = (
            *LANES, bytes.fromhex("0585000041"), bytes.fromhex("0586000000"), bytes.fromhex("0b872000000000000000 00"),
            bytes.fromhex("038840"), bytes.fromhex("02cd"), bytes.fromhex("060a09043100"), bytes.fromhex("060c09045600"),
            bytes.fromhex("060c07045600"), bytes.fromhex("030e01"), bytes.fromhex("070f05220020 41"),
            bytes.fromhex("060f06112260"), bytes.fromhex("031003"), bytes.fromhex("04300157"), bytes.fromhex("032500"))
        self.assertEqual(self.check(*everything), [])
        self.assertEqual(self.check(*everything[4:], version=3, ids=bytes(9)), [])
        # Host router does not need the USB port mapping.
        self.assertEqual(self.check_all(*MANDATORY[:-1], version=3, ids=bytes(9), route=0), [])

    def test_header(self):
        self.assertEqual(self.check(crc=1), [("CRC32 of the contents does not match", None)])
        self.assertEqual(self.check(ids=bytes([tb3_header()[0] ^ 1]) + tb3_header()[1:]),
                         [("CRC8 of the UUID does not match", None)])
        other = (UUID + 0x100).to_bytes(8, "little")
        self.assertEqual(self.messages(ids=bytes([crc8(other)]) + other),
                         ["UUID is 0x8087123456789b00 but the router has 0x8087123456789a00"])
        self.assertEqual(self.messages(version=2), ["version is 2 but it is 1 or 3 in USB4 routers"])
        self.assertEqual(self.messages(version=4, ids=bytes(9)), ["version is 4 but it is 1 or 3 in USB4 routers"])
        self.assertEqual(self.messages(version=3, ids=b"\x01" + bytes(8)), ["reserved bits of the header are not zero"])

    def test_older(self):
        """Routers before USB4 have their own rules."""
        self.assertEqual(self.check_all(bytes.fromhex("0588504000"), version=2, usb4=False, ids=None), [])
        self.assertEqual(self.check_all(bytes.fromhex("0881800500000000"), version=2, usb4=False),
                         [("the other lane of adapter 1 is 5 but that is not a lane adapter", 1)])

    def test_adapters(self):
        self.assertEqual(self.check(bytes.fromhex("028d"), bytes.fromhex("02a0")), [
            ("it has adapter 13 but the router does not", 13), ("it has adapter 32 but the router does not", None)])
        self.assertEqual(self.check(bytes.fromhex("0585000048")),
                         [("the preferred lane of adapter 5 is 8 but that is not a lane adapter", 5)])
        self.assertEqual(self.check(*LANES, LANES[0]), [("it has adapter 1 many times", 1)])

    def test_lanes(self):
        for entry, message in (
            ("0881900200000000", "adapter 1 is lane 1 but in the router it is lane 0"),
            ("0881000200000000", "adapter 1 is not dual-lane capable"),
            ("0881800300000000", "the other lane of adapter 1 is 3 but that is not in the same USB4 port"),
        ):
            self.assertEqual(self.check(bytes.fromhex(entry)), [(message, 1)])

    def test_dptx_ranking(self):
        start = "DPTX ranking entry at 0x41"
        for entry, message, adapter in (
            ("060f01210020", "it has DPTX ranking for adapter 1 but that is not a DisplayPort IN adapter", 1),
            ("060f0c210020", "it has DPTX ranking for adapter 12 but that is not a DisplayPort IN adapter", 12),
            ("060f20210020", "it has DPTX ranking for adapter 32 but that is not a DisplayPort IN adapter", None),
            ("050f052000", f"{start} does not have any ranking records", 5),
            ("060f05210030", f"{start} has a reserved rank type", 5),
            ("070f0522002040", f"{start} has the same rank type many times", 5),
            ("070f0521002000", f"{start} has 7 bytes but it should have 6", None),
            ("060f45210020", f"reserved bits of the {start} are not zero", None),
        ):
            self.assertEqual(self.check(bytes.fromhex(entry)), [(message, adapter)])
        self.assertEqual(self.check(bytes.fromhex("060f05210020"), bytes.fromhex("060f05210020")),
                         [("it has DPTX ranking for adapter 5 many times", 5)])
        self.assertEqual(self.check(bytes.fromhex("02c5"), bytes.fromhex("060f05210020")),
                         [("DPTX ranking entry at 0x43 is for adapter 5 but that is marked as unused", 5)])

    def test_embedded_link(self):
        for number, message, adapter in (
            (4, "it has embedded link for adapter 4 but that is not a lane 0 adapter", 4),
            (5, "it has embedded link for adapter 5 but that is not a lane 0 adapter", 5),
            (32, "it has embedded link for adapter 32 but that is not a lane 0 adapter", None),
            (1, "it has embedded link for adapter 1 but that is upstream", 1),
        ):
            self.assertEqual(self.check(bytes((3, 0x10, number))), [(message, adapter)])
        self.assertEqual(self.check(bytes.fromhex("031003"), bytes.fromhex("031003")),
                         [("it has embedded link for adapter 3 many times", 3)])

    def ports(self, entry, **values):
        return self.check_all(*MANDATORY[:-1], bytes.fromhex(entry), **values)

    def test_port_mapping(self):
        self.assertEqual(self.ports("050b018189"),
                         [("USB3 port 1 is connected to adapter 9 but that is not a USB3 downstream adapter", 9)])
        self.assertEqual(self.ports("050b018109"), [])  # Not connected to an adapter
        start = "USB port mapping entry at 0x39"
        self.assertEqual(self.ports("080b01818a01828b"), [(f"{start} has USB3 port 1 many times", None)])
        self.assertEqual(self.ports("080b01818a02828a"), [(f"{start} has adapter 10 many times", 10)])
        self.assertEqual(self.ports("060b01818a00"), [(f"{start} has 6 bytes but it should have 5", None)])
        self.assertEqual(self.ports("050b11818a"), [(f"reserved bits of the {start} are not zero", None)])
        self.assertEqual(self.ports("050b01a18a"),
                         [(f"xHCI index of the {start} is not zero but this is not a host router", None)])
        self.assertEqual(self.ports("080b01818a01a28b", route=0), [])
        self.assertEqual(self.ports("080b01818a01c28b", route=0),
                         [(f"xHCI indexes of the {start} do not start from zero or some are missing", None)])

    def test_values(self):
        for i, entry, message in (
            (0, "030100", "ASCII vendor name entry at 0x16 is empty"),
            (2, "03080b", "TMU mode of the TMU minimum requested mode entry at 0x27 is reserved"),
            (2, "030801", "TMU refresh rate of the TMU minimum requested mode entry at 0x27 is reserved"),
            (2, "030819", "reserved bits of the TMU minimum requested mode entry at 0x27 are not zero"),
            (2, "034809", "reserved bits of the TMU minimum requested mode entry at 0x27 are not zero"),
            (2, "04080900", "TMU minimum requested mode entry at 0x27 has 4 bytes but it should have 3"),
            (3, "0f09100434127856 4a000000000001", "bcdProductFWRevision of the product descriptor entry at 0x2a is 004a "
             "but that is not binary-coded decimal"),
        ):
            entries = list(MANDATORY)
            entries[i] = bytes.fromhex(entry)
            with self.subTest(entry):
                self.assertEqual(self.check_all(*entries), [(message, None)])
        self.assertEqual(self.messages(bytes.fromhex("030e02")),
                         ["value of the preferred single data path entry at 0x41 is reserved"])

    def test_missing(self):
        names = ("ASCII vendor name", "ASCII model name", "TMU minimum requested mode", "product descriptor")
        for i, name in enumerate(names):
            self.assertEqual(self.check_all(*MANDATORY[:i], *MANDATORY[i + 1:]), [(f"{name} entry is missing", None)])
        self.assertEqual(self.check_all(*MANDATORY[:-1]),
                         [("USB port mapping entry is missing but this is a hub", None)])
        # Peripheral device does not use its other USB4 port.
        self.assertEqual(self.check_all(*MANDATORY[:-1], bytes.fromhex("02c3"), bytes.fromhex("02c4")), [])
        # The rest cannot be read so it is not known what is missing.
        self.assertEqual(self.check_all(VENDOR, bytes.fromhex("ff020000")), [("entry at 0x1f is not valid", None)])

    def test_offsets(self):
        """The page shows the entry, or the header if there is no entry."""
        for entries, offset in ((MANDATORY[1:], 0), ((*MANDATORY, bytes.fromhex("02c3"), TMU), 0x43)):
            self.assertEqual([p[3] for p in drom.problems(self.router(entries, ids=None))], [offset])

    def test_many(self):
        self.assertEqual(self.check(TMU), [("it has TMU minimum requested mode entry many times", None)])
        name = bytes.fromhex("060c09045600")
        self.assertEqual(self.check(name, name), [("it has UTF16 vendor name for language 0x0409 many times", None)])

    def test_findings(self):
        router = self.router([*MANDATORY, bytes.fromhex("031004"), bytes.fromhex("030e04")], ids=None)
        missing = mock.Mock()
        missing.read_drom.side_effect = FileNotFoundError
        found = list(checks.check_drom(mock.Mock(routers={(0, 0): missing, (0, 1): router})))
        self.assertEqual([(f["severity"], f["domain"], f["route"], f["adapter"], f["drom"]) for f in found],
                         [("warning", 0, 1, 4, 0x41), ("note", 0, 1, None, 0x44)])
        self.assertEqual(found[0]["message"], "DROM is not right: it has embedded link for adapter 4 but that is not a lane 0 adapter")


if __name__ == "__main__":
    unittest.main()
