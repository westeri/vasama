# SPDX-License-Identifier: MIT
"""Names of the PCI and USB devices."""

import functools
import pathlib
import re

FILES = ("/usr/share/hwdata/pci.ids", "/usr/share/misc/pci.ids")

# The ones that can be in a system today, the rest are found with the first two digits.
CLASSES = {
    0x0100: "SCSI controller", 0x0101: "IDE controller", 0x0104: "RAID controller", 0x0106: "SATA controller",
    0x0107: "SAS controller", 0x0108: "NVMe controller", 0x0109: "UFS controller", 0x0200: "Ethernet controller",
    0x0280: "Network controller", 0x0300: "VGA controller", 0x0302: "3D controller", 0x0380: "Display controller",
    0x0401: "Audio controller", 0x0403: "Audio controller", 0x0500: "RAM", 0x0600: "Host bridge",
    0x0601: "ISA bridge", 0x0604: "PCI bridge", 0x0700: "Serial port", 0x0780: "Communication controller",
    0x0805: "SD host controller", 0x0806: "IOMMU", 0x0C00: "FireWire controller", 0x0C03: "USB controller",
    0x0C05: "SMBus", 0x0C80: "Serial bus controller", 0x0D11: "Bluetooth", 0x1080: "Encryption controller",
    0x1180: "Signal processing controller", 0x1200: "Processing accelerator", 0x1300: "Non-essential instrumentation",
}
BASES = {
    0x01: "Storage controller", 0x02: "Network controller", 0x03: "Display controller", 0x04: "Multimedia controller",
    0x05: "Memory controller", 0x06: "Bridge", 0x07: "Communication controller", 0x08: "System peripheral",
    0x09: "Input device", 0x0A: "Docking station", 0x0B: "Processor", 0x0C: "Serial bus controller",
    0x0D: "Wireless controller", 0x10: "Encryption controller", 0x11: "Signal processing controller",
    0x12: "Processing accelerator",
}
INTERFACES = {0x0C0330: "xHCI controller", 0x0C0340: "USB4 host controller"}


def class_name(number):
    return (INTERFACES.get(number) or CLASSES.get(number >> 8) or BASES.get(number >> 16)
            or f"Device of class {number:06x}")


@functools.lru_cache(maxsize=1)
def pci_ids():
    """Returns names of the vendors and devices. Empty if this system does not have them."""
    for path in FILES:
        try:
            text = pathlib.Path(path).read_text(errors="replace")
        except OSError:
            continue
        found, vendor = {}, None
        for match in re.finditer(r"^(\t?)([0-9a-f]{4})  (.+)$", text, re.MULTILINE):
            is_device, number, name = match.groups()
            if is_device:
                found[vendor, int(number, 16)] = name
            else:
                vendor = int(number, 16)
                found[vendor, None] = name
        return found
    return {}


def find(hosts):
    """Returns names of all the PCI devices and classes of the hosts for the page."""
    known, devices, classes = pci_ids(), {}, {}
    for host in hosts:
        for d in host["buses"]["pci"] if host.get("buses") else ():
            classes[str(d["class"])] = class_name(d["class"])
            names = known.get((d["vendor_id"], None)), known.get((d["vendor_id"], d["device_id"]))
            if any(names):
                devices[f"{d['vendor_id']:04x}:{d['device_id']:04x}"] = names
    return {"pci": devices, "classes": classes}


def usb_name(device):
    """The name can have the vendor too."""
    vendor, name = device["vendor"] or "", device["name"] or ""
    if device["root"]:
        return "USB root hub"
    if vendor and not name.lower().startswith(vendor.lower()):
        name = f"{vendor} {name}".strip()
    return name or f"{device['vendor_id']:04x}:{device['device_id']:04x}"
