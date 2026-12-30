# SPDX-License-Identifier: MIT
"""PCI and USB devices of the host.

There are no events about these from tbtools, so they are read all the time. This does not wake up the
devices. Speed of a PCIe link is not here because reading it does.

Serial numbers are not included.
"""

import pathlib
import re

PCI = pathlib.Path("/sys/bus/pci/devices")
USB = pathlib.Path("/sys/bus/usb/devices")
BOOT = pathlib.Path("/proc/sys/kernel/random/boot_id")

ADDRESS = re.compile(r"[0-9a-f]{4,}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]")
USB_DEVICE = re.compile(r"usb\d+|\d+-\d+(\.\d+)*")  # Not the interfaces such as 1-2:1.0
USB4_CONTROLLER = "0x0c0340"


def read_file(path):
    """Returns None if there is no such file, or nothing in it."""
    try:
        return path.read_text(errors="replace").strip() or None
    except OSError:
        return None


def driver(path):
    try:
        return (path / "driver").readlink().name
    except OSError:
        return None


def usb_order(name):
    """1-2 is before 1-10."""
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", name)]


def controller(path):
    """Returns the USB4 host controller that the device needs, None if it does not need any.

    The kernel links the PCIe root ports and USB devices that are behind a tunnel to it.
    """
    for link in sorted(path.glob("supplier:pci:*")):
        name = link.name.removeprefix("supplier:pci:")
        if read_file(PCI / name / "class") == USB4_CONTROLLER:
            return name
    return None


def read_pci(path):
    real = path.resolve()
    return {
        "id": path.name,
        "parent": next((p.name for p in real.parents if ADDRESS.fullmatch(p.name)), None),
        "class": int((path / "class").read_text(), 16),
        "vendor_id": int((path / "vendor").read_text(), 16),
        "device_id": int((path / "device").read_text(), 16),
        "driver": driver(path),
        "usb4": controller(path),
    }


def read_usb(path):
    real = path.resolve()
    return {
        "id": path.name,
        # The controller is not always a PCI device.
        "parent": real.parent.name,
        "root": path.name.startswith("usb"),
        "vendor_id": int((path / "idVendor").read_text(), 16),
        "device_id": int((path / "idProduct").read_text(), 16),
        "vendor": read_file(path / "manufacturer"),
        "name": read_file(path / "product"),
        "drivers": sorted({d for i in path.glob("*:*") if (d := driver(i))}),
        "usb4": controller(path),
    }


def read_all(directory, pattern, read_device, order=None):
    found = []
    try:
        paths = [p for p in directory.iterdir() if pattern.fullmatch(p.name)]
    except OSError:
        return found  # There is no such bus
    for path in sorted(paths, key=lambda p: order(p.name) if order else p.name):
        try:
            found.append(read_device(path))
        except (OSError, ValueError):
            continue  # It was removed at the same time
    return found


def read():
    """Returns all the devices."""
    return {"boot": read_file(BOOT), "pci": read_all(PCI, ADDRESS, read_pci),
            "usb": read_all(USB, USB_DEVICE, read_usb, usb_order)}
