# SPDX-License-Identifier: MIT
"""Controls a switch that is not real."""

import json
import pathlib
import tempfile
import unittest
import unittest.mock

from vasama import switches
from vasama.switches import base, ft2232h

# These are not from any real board.
SWITCH = {"type": "ft2232h", "name": "one", "serial": "X1", "channel": "A",
          "off": ["0x00", "0x00"], "ports": {"1": ["0x01", "0x10"], "2": ["0x02", "0x20"]}}


class Library:
    """Does the same as libftdi with a chip that remembers its pins."""

    def __init__(self):
        self.calls, self.pins, self.answer = [], [], b""
        self.broken = self.silent = False
        self.missing = False
        for name in ("ftdi_new", "ftdi_get_error_string", "ftdi_free", "ftdi_usb_close"):
            setattr(self, name, unittest.mock.Mock(return_value=1))
        self.ftdi_get_error_string.return_value = b"device not found"

    def ftdi_set_interface(self, context, channel):
        self.calls.append(("channel", channel))
        return 0

    def ftdi_usb_open_desc(self, context, vendor, product, description, serial):
        self.calls.append(("open", vendor, product, serial))
        return -3 if self.missing else 0

    def ftdi_set_bitmode(self, context, mask, mode):
        self.calls.append(("mode", mask.value, mode.value))
        return 0

    def ftdi_write_data(self, context, data, length):
        low, high = data[1], data[4]
        self.assert_format(data, low, high)
        self.pins.append((low, high))
        self.answer = b"" if self.silent else bytes([low, 0xff if self.broken else high])
        return length

    @staticmethod
    def assert_format(data, low, high):
        assert data == bytes([0x80, low, 0xff, 0x82, high, 0xff, 0x81, 0x83, 0x87]), data

    def ftdi_read_data(self, context, buffer, length):
        # It can come in parts.
        part, self.answer = self.answer[:1], self.answer[1:]
        buffer[:len(part)] = part
        return len(part)


class Other(switches.Switch):
    """Has nothing in common with the chip above, for example text commands to a serial port."""

    type, settings, ports = "other", {"device": str}, ("1", "2")

    def __init__(self, settings):
        super().__init__(settings)
        self.device, self.calls = settings["device"], []

    def open(self):
        if self.device == "missing":
            raise switches.Error("no such device")
        self.calls.append("open")

    def select(self, port):
        self.calls.append(f"port {port or 0}")

    def close(self):
        self.calls.append("close")


class Switches(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = pathlib.Path(directory.name) / "switches.json"
        self.library = Library()
        for patch in (unittest.mock.patch.object(ft2232h.ctypes, "CDLL", return_value=self.library),
                      unittest.mock.patch.object(base, "OFF_TIME", 0),
                      unittest.mock.patch.object(ft2232h, "READ_TIME", 0.01)):
            patch.start()
            self.addCleanup(patch.stop)

    def load(self, *found):
        self.path.write_text(json.dumps(found))
        return switches.load(self.path)

    def test_connect(self):
        switch = self.load(SWITCH)["one"]
        switch.connect("2")
        self.assertEqual(self.library.calls, [("channel", 1), ("open", 0x0403, 0x6010, b"X1"), ("mode", 0, 2)])
        switch.connect("1")
        switch.connect(None)
        # Everything is disconnected in between.
        self.assertEqual(self.library.pins, [(0, 0), (2, 0x20), (0, 0), (1, 0x10), (0, 0)])
        self.assertEqual(self.library.ftdi_usb_close.call_count, 3)
        with self.assertRaisesRegex(ValueError, "no port 3"):
            switch.connect("3")
        self.assertEqual(len(self.library.pins), 5)

    def test_problems(self):
        switch = self.load(SWITCH)["one"]
        for name, reason in (("broken", "the pins are 00 ff and not 00 00"), ("silent", "does not answer"),
                             ("missing", "device not found")):
            setattr(self.library, name, True)
            with self.assertRaisesRegex(switches.Error, reason):
                switch.connect("1")
            setattr(self.library, name, False)
        self.assertNotIn((1, 0x10), self.library.pins)
        self.assertEqual((self.library.ftdi_usb_close.call_count, self.library.ftdi_free.call_count), (2, 3))
        with unittest.mock.patch.object(ft2232h.ctypes, "CDLL", side_effect=OSError("x")):
            with self.assertRaisesRegex(switches.Error, "libftdi"):
                switch.connect("1")

    def test_identity(self):
        switch = self.load(SWITCH)["one"]
        devices = self.path.parent / "devices"
        with unittest.mock.patch.object(ft2232h, "DEVICES", devices):
            self.assertEqual(switch.identity(), "")
            for name, values in (("1-1", ("0403", "6010", "other", "1", "4")), ("1-2", ("0403", "6001", "X1", "1", "5")),
                                 ("1-3", ("0403", "6010", "X1", "1", "6"))):
                self.assertEqual(switch.identity(), "")
                (devices / name).mkdir(parents=True)
                for file, value in zip(("idVendor", "idProduct", "serial", "busnum", "devnum"), values):
                    (devices / name / file).write_text(value + "\n")
            first = switch.identity()
            self.assertTrue(first.endswith(" 1 6"), first)
            (devices / "1-3" / "devnum").write_text("7\n")
            self.assertNotIn(switch.identity(), ("", first))

    def test_other_type(self):
        with unittest.mock.patch.dict(switches.TYPES, other=Other):
            other = {"type": "other", "name": "two", "device": "x"}
            found = self.load(SWITCH, other, {**other, "name": "three", "device": "missing"})
            with self.assertRaises(ValueError):
                self.load({**other, "serial": "X1"})
        self.assertEqual([(s.name, list(s.ports)) for s in found.values()], [
            ("one", ["1", "2"]), ("two", ["1", "2"]), ("three", ["1", "2"])])
        found["two"].connect("2")
        self.assertEqual(found["two"].calls, ["open", "port 0", "port 2", "close"])
        with self.assertRaisesRegex(switches.Error, "no such device"):
            found["three"].connect("1")
        self.assertEqual(found["three"].calls, [])

    def test_settings(self):
        self.assertEqual(switches.load(self.path), {})
        for change in ({"channel": "C"}, {"serial": ""}, {"off": ["0x00"]}, {"off": ["0", "0"]}, {"ports": {}},
                       {"ports": {"1": 1}}, {"ports": [1]}, {"extra": 1}, {"host": "lab1"}, {"name": 1}, {"name": ""},
                       {"type": "other"}, {"type": []}):
            with self.assertRaises(ValueError, msg=change):
                self.load({**SWITCH, **change})
        for found in ((SWITCH, SWITCH), (1,)):
            with self.assertRaises(ValueError):
                self.load(*found)
        self.path.write_text("{}")
        with self.assertRaises(ValueError):
            switches.load(self.path)
