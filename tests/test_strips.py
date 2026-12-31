# SPDX-License-Identifier: MIT
"""Controls a power strip that is not real."""

import ctypes
import json
import pathlib
import tempfile
import unittest
import unittest.mock

from vasama import strips
from vasama.strips import sispm

STRIP = {"type": "sispm", "name": "one", "serial": "", "outlets": {"1": "lab1", "3": "hub"}}


class Kernel:
    """Does what usbdevfs does with power strips that remember their outlets."""

    def __init__(self):
        self.on, self.claimed, self.failures, self.stuck = {}, set(), 0, False
        self.serials = {}
        self.length = 5

    def ioctl(self, file, request, data):
        if request == 0x8108551b:  # USBDEVFS_DISCONNECT_CLAIM
            assert (data.interface, data.flags) == (0, 0)
            self.claimed.add(file)
            return 0
        assert request == 0xc0185500 and file in self.claimed  # USBDEVFS_CONTROL
        assert (data.index, data.length) == (0, 5) and data.timeout and data.value >> 8 == 3
        if self.failures:
            self.failures -= 1
            raise OSError(110, "Connection timed out")
        buffer, report = (ctypes.c_uint8 * 5).from_address(data.data), data.value & 0xff
        assert buffer[0] == report
        if (data.type, data.request) == (0x21, 0x09):
            assert buffer[1] in (0, 3)
            if not self.stuck:
                self.on[file, report // 3] = buffer[1] == 3
        else:
            assert (data.type, data.request) == (0xa1, 0x01)
            if report == 1:
                buffer[:] = self.serials[file]
            else:
                # The other bit tells that there is power.
                buffer[1] = 2 | self.on.get((file, report // 3), False)
        return self.length


class Strips(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = pathlib.Path(directory.name) / "strips.json"
        self.devices = self.path.parent / "devices"
        self.kernel, self.closed = Kernel(), []
        for target, values in ((sispm, {"DEVICES": self.devices}),
                               (sispm.fcntl, {"ioctl": self.kernel.ioctl}),
                               (sispm.os, {"open": self.open, "close": self.closed.append})):
            patch = unittest.mock.patch.multiple(target, **values)
            patch.start()
            self.addCleanup(patch.stop)

    def open(self, node, flags):
        if self.denied:
            raise PermissionError(13, "Permission denied")
        return str(node)

    denied = False

    def add_device(self, number, product="fd15", serial=b"\1\2\3\4\5"):
        path = self.devices / f"1-{number}"
        path.mkdir(parents=True)
        for name, value in (("idVendor", "04b4"), ("idProduct", product), ("busnum", "1"), ("devnum", str(number))):
            (path / name).write_text(value + "\n")
        self.kernel.serials[f"/dev/bus/usb/001/{number:03}"] = serial

    def load(self, *settings):
        self.path.write_text(json.dumps(settings))
        return strips.load(self.path)

    def test_settings(self):
        self.assertEqual(strips.load(self.path), {})
        self.assertEqual(self.load(STRIP)["one"].outlets, {"1": "lab1", "3": "hub"})
        for settings, reason in (
                ([{**STRIP, "type": "x"}], "must be one of sispm"), (["x"], "must be one of"),
                ([{**STRIP, "more": 1}], "unexpected data"), ([{**STRIP, "name": ""}], "unexpected data"),
                ([{**STRIP, "outlets": {"5": "lab1"}}], "must be some of 1, 2, 3, 4"),
                ([{**STRIP, "outlets": {}}], "must be some of"), ([{**STRIP, "outlets": {"1": ""}}], "must be some of"),
                ([STRIP, STRIP], "two power strips"), ([STRIP, {**STRIP, "name": "two"}], "is in two outlets")):
            with self.assertRaisesRegex(ValueError, reason):
                self.load(*settings)
        self.path.write_text("{}")
        with self.assertRaisesRegex(ValueError, "unexpected data"):
            strips.load(self.path)

    def test_set(self):
        self.add_device(4, "fd12")  # Has only one outlet
        self.add_device(7)
        strip = self.load(STRIP)["one"]
        self.assertEqual(strip.read(), {"1": False, "3": False})
        strip.set("3", True)
        self.assertEqual(strip.read(), {"1": False, "3": True})
        self.assertEqual(self.kernel.on, {("/dev/bus/usb/001/007", 3): True})
        strip.set("3", False)
        self.assertEqual(strip.read(), {"1": False, "3": False})
        self.assertEqual(len(self.closed), 5)

    def test_many(self):
        self.add_device(1)
        self.add_device(2, "fd13", b"\xaa\0\0\0\1")
        with self.assertRaisesRegex(strips.Error, "one of 01:02:03:04:05, aa:00:00:00:01"):
            self.load(STRIP)["one"].read()
        self.load({**STRIP, "serial": "AA:00:00:00:01"})["one"].set("1", True)
        self.assertEqual(self.kernel.on, {("/dev/bus/usb/001/002", 1): True})
        self.assertEqual(len(self.closed), 4)

    def test_problems(self):
        strip = self.load(STRIP)["one"]
        with self.assertRaisesRegex(strips.Error, "not there"):
            strip.read()
        self.add_device(1)
        self.kernel.failures = 2  # These are tried again
        self.assertEqual(strip.read(), {"1": False, "3": False})
        self.kernel.failures = 100
        with self.assertRaisesRegex(strips.Error, "does not answer: Connection timed out"):
            strip.read()
        self.kernel.failures, self.kernel.stuck = 0, True
        with self.assertRaisesRegex(strips.Error, "outlet 1 of one did not turn on"):
            strip.set("1", True)
        self.kernel.length = 2
        with self.assertRaisesRegex(strips.Error, "unexpected answer"):
            strip.read()
        self.assertEqual(len(self.closed), 4)
        self.denied = True
        with self.assertRaisesRegex(strips.Error, "could not use /dev/bus/usb/001/001: Permission denied"):
            strip.read()


if __name__ == "__main__":
    unittest.main()
