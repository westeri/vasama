# SPDX-License-Identifier: MIT
"""Power strips from Energenie and Gembird that are controlled through USB, such as EG-PMS2 and SIS-PM."""

import ctypes
import fcntl
import os
import pathlib

from .base import Error, Strip

VENDOR_ID = "04b4"
PRODUCT_IDS = ("fd11", "fd13", "fd15")  # The ones with four outlets
DEVICES = pathlib.Path("/sys/bus/usb/devices")
NODES = pathlib.Path("/dev/bus/usb")
TIMEOUT = 1000  # ms
TRIES = 3
# Everything is in feature reports of five bytes, the first byte is the number of the report.
LENGTH = 5
SET_REPORT, GET_REPORT = (0x21, 0x09), (0xa1, 0x01)
FEATURE = 3 << 8
SERIAL = 1
ON, OFF = 3, 0
IS_ON = 1 << 0


class Transfer(ctypes.Structure):
    """struct usbdevfs_ctrltransfer"""

    _fields_ = [("type", ctypes.c_uint8), ("request", ctypes.c_uint8), ("value", ctypes.c_uint16),
                ("index", ctypes.c_uint16), ("length", ctypes.c_uint16), ("timeout", ctypes.c_uint32),
                ("data", ctypes.c_void_p)]


class Claim(ctypes.Structure):
    """struct usbdevfs_disconnect_claim"""

    _fields_ = [("interface", ctypes.c_uint), ("flags", ctypes.c_uint), ("driver", ctypes.c_char * 256)]


USBDEVFS_CONTROL = 3 << 30 | ctypes.sizeof(Transfer) << 16 | ord("U") << 8 | 0
USBDEVFS_DISCONNECT_CLAIM = 2 << 30 | ctypes.sizeof(Claim) << 16 | ord("U") << 8 | 27


class Device:
    """The outlets stay as they are after this is closed."""

    def __init__(self, node):
        self.file = None
        try:
            self.file = os.open(node, os.O_RDWR | os.O_CLOEXEC)
            # The kernel can have a driver for it because it looks like a HID device.
            fcntl.ioctl(self.file, USBDEVFS_DISCONNECT_CLAIM, Claim())
        except OSError as err:
            self.close()
            raise Error(f"could not use {node}: {err.strerror}") from None

    def close(self):
        if self.file is not None:
            os.close(self.file)
            self.file = None

    def transfer(self, request, report, data=()):
        buffer = (ctypes.c_uint8 * LENGTH)(report, *data)
        for left in reversed(range(TRIES)):
            try:
                count = fcntl.ioctl(self.file, USBDEVFS_CONTROL, Transfer(
                    *request, FEATURE | report, 0, LENGTH, TIMEOUT, ctypes.addressof(buffer)))
            except OSError as err:
                if not left:
                    raise Error(f"the power strip does not answer: {err.strerror}") from None
                continue
            if count == LENGTH:
                return bytes(buffer)
        raise Error("unexpected answer from the power strip")

    def serial(self):
        return self.transfer(GET_REPORT, SERIAL).hex(":")


def find_nodes():
    def read(path):
        try:
            return path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return ""

    return [NODES / f"{int(read(d / 'busnum') or 0):03}" / f"{int(read(d / 'devnum') or 0):03}"
            for d in sorted(DEVICES.glob("*"))
            if read(d / "idVendor") == VENDOR_ID and read(d / "idProduct") in PRODUCT_IDS]


class SisPm(Strip):
    type = "sispm"
    settings = {"serial": str}  # Can be empty if there is only one
    numbers = ("1", "2", "3", "4")

    def __init__(self, settings):
        super().__init__(settings)
        self.serial = settings["serial"].lower()
        self.device = None

    def open(self):
        nodes, serials = find_nodes(), []
        if not nodes:
            raise Error("the power strip is not there, check its USB cable")
        for node in nodes:
            device = Device(node)
            try:
                serials.append(device.serial())
            except Error:
                device.close()
                raise
            if serials[-1] == self.serial or not self.serial and len(nodes) == 1:
                self.device = device
                return
            device.close()
        raise Error(f"serial must be one of {', '.join(serials)}")

    def is_on(self, outlet):
        return bool(self.device.transfer(GET_REPORT, 3 * int(outlet))[1] & IS_ON)

    def turn(self, outlet, on):
        self.device.transfer(SET_REPORT, 3 * int(outlet), (ON if on else OFF,))

    def close(self):
        self.device.close()
        self.device = None
