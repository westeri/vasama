# SPDX-License-Identifier: MIT
"""Switches made of FT2232H from FTDI and some multiplexers.

Only the settings tell what the pins do, because it depends on the board.
"""

import ctypes
import pathlib
import re
import time

from .. import lab
from .base import Error, Switch

VENDOR_ID, PRODUCT_ID = 0x0403, 0x6010
LIBRARY = "libftdi1.so.2"
MPSSE = 2  # The mode where the pins are set with the commands below
SET_LOW, SET_HIGH, GET_LOW, GET_HIGH, SEND_NOW = 0x80, 0x82, 0x81, 0x83, 0x87
OUTPUTS = 0xff
CHANNELS = ("A", "B")
DEVICES = pathlib.Path("/sys/bus/usb/devices")
BOOT = pathlib.Path("/proc/sys/kernel/random/boot_id")
READ_TIME = 1


def parse_pins(values):
    if len(values) != 2 or not all(re.fullmatch("0x[0-9a-f]{2}", v) for v in values):
        raise ValueError("pins must be two values such as 0x1f")
    return bytes(int(v, 16) for v in values)


class Device:
    """The chip. The pins stay as they are after this is closed."""

    def __init__(self, serial, channel):
        try:
            self.library = ctypes.CDLL(LIBRARY)
        except OSError as err:
            raise Error(f"libftdi is needed for this: {err}") from None
        self.library.ftdi_new.restype = ctypes.c_void_p
        self.library.ftdi_get_error_string.restype = ctypes.c_char_p
        self.context = ctypes.c_void_p(self.library.ftdi_new())
        if not self.context:
            raise Error("out of memory")
        self.is_open = False
        try:
            self.call("ftdi_set_interface", CHANNELS.index(channel) + 1)
            # There can be serial adapters with the same chip, so the serial number is always needed.
            self.call("ftdi_usb_open_desc", VENDOR_ID, PRODUCT_ID, None, serial.encode())
            self.is_open = True
            self.call("ftdi_set_bitmode", ctypes.c_ubyte(0), ctypes.c_ubyte(MPSSE))
        except Error:
            self.close()
            raise

    def call(self, name, *args):
        result = getattr(self.library, name)(self.context, *args)
        if result < 0:
            reason = self.library.ftdi_get_error_string(self.context) or b"unknown error"
            raise Error(reason.decode(errors="replace"))
        return result

    def close(self):
        if self.is_open:
            self.library.ftdi_usb_close(self.context)
        self.library.ftdi_free(self.context)

    def set_pins(self, pins):
        """Sets all the pins and checks that they really changed."""
        low, high = pins
        data = bytes([SET_LOW, low, OUTPUTS, SET_HIGH, high, OUTPUTS, GET_LOW, GET_HIGH, SEND_NOW])
        if self.call("ftdi_write_data", data, len(data)) != len(data):
            raise Error("could not set the pins")
        found, buffer = b"", ctypes.create_string_buffer(2)
        end = time.monotonic() + READ_TIME
        while len(found) < 2:
            count = self.call("ftdi_read_data", buffer, 2 - len(found))
            found += buffer.raw[:count]
            if not count and time.monotonic() > end:
                raise Error("the switch does not answer")
        if found != pins:
            raise Error(f"the pins are {found.hex(' ')} and not {pins.hex(' ')}")


class Ft2232h(Switch):
    type = "ft2232h"
    # Pins are the values of the low and high byte, and off is when nothing is connected.
    settings = {"serial": str, "channel": str, "off": [str], "ports": None}

    def __init__(self, settings):
        super().__init__(settings)
        self.serial, self.channel, ports = settings["serial"], settings["channel"], settings["ports"]
        if not self.serial or self.channel not in CHANNELS:
            raise ValueError("invalid serial or channel")
        if not isinstance(ports, dict) or not ports or not all(lab.matches(v, [str]) for v in ports.values()):
            raise ValueError("there are no ports")
        self.off, self.ports = parse_pins(settings["off"]), {name: parse_pins(v) for name, v in ports.items()}
        self.device = None

    def identity(self):
        def read(path):
            try:
                return path.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                return None

        for path in DEVICES.glob("*/serial"):
            device = path.parent
            if read(path) == self.serial and (read(device / "idVendor"), read(device / "idProduct")) == (
                    f"{VENDOR_ID:04x}", f"{PRODUCT_ID:04x}"):
                # The number is a new one each time the device is plugged.
                return f"{read(BOOT)} {read(device / 'busnum')} {read(device / 'devnum')}"
        return ""

    def open(self):
        self.device = Device(self.serial, self.channel)

    def select(self, port):
        self.device.set_pins(self.off if port is None else self.ports[port])

    def close(self):
        self.device.close()
