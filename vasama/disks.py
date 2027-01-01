# SPDX-License-Identifier: MIT
"""Reads the disks that are behind the PCIe and USB 3 tunnels.

Everything is read twice and compared, so there does not need to be anything special on the disks. Nothing
is written, and disks that are in use are left alone because their contents can change.
"""

import ctypes
import errno
import mmap
import os
import pathlib
import random
import threading
import time

from . import buses

BLOCK = pathlib.Path("/sys/block")
DEV = pathlib.Path("/dev")
COMMAND = {"operation": str, "seconds": int}
# Device is the PCI or USB one, name is empty if it does not have a disk. Rate is in bits per second.
DISK = {"device": str, "name": str, "read": int, "rate": (int, float), "wrong": int, "problem": str}

MAX_SECONDS = 15  # There is a limit how long the agent can take
MAX_DISKS = 16
GRACE = 10  # For the last reads
BLOCK_SIZE = 4 << 20
READERS = 4  # For each disk, one is not enough to fill the tunnel
SECTOR = 512  # The size in sysfs is always in these
MASS_STORAGE = 0x01
USB_DRIVERS = {"usb-storage", "uas"}
NVME = 0x0108  # There is always a disk in these, but not in the other controllers


def is_read(command):
    return isinstance(command, dict) and command.get("operation") == "read-disks"


def check(command):
    if not 0 < command["seconds"] <= MAX_SECONDS:
        raise ValueError("invalid time")


def behind_tunnels(found):
    """Returns PCI and USB devices that can have disks and are behind a tunnel, see buses.read()."""
    devices = {d["id"]: d for d in found["pci"] + found["usb"]}

    def is_tunneled(d):
        seen = set()
        while d and d["id"] not in seen:
            if d["usb4"]:
                return True
            seen.add(d["id"])
            d = devices.get(d["parent"])
        return False

    return [d["id"] for d in devices.values() if is_tunneled(d) and (
        d["class"] >> 16 == MASS_STORAGE if "class" in d else USB_DRIVERS.intersection(d["drivers"]))]


def find(devices):
    """Returns device, name and size of the disks.

    Size is zero if there is nothing to read, like in an empty card reader, and None if there should be.
    """
    found = []
    for path in sorted(BLOCK.iterdir()):
        parents = [p.name for p in path.resolve().parents]
        device = next((p for p in parents if p in devices), None)
        size = int(buses.read_file(path / "size") or 0) * SECTOR
        if device:
            is_empty = (buses.read_file(path / "hidden") == "1" or 0 < size < BLOCK_SIZE
                        or not size and buses.read_file(path / "removable") == "1")
            found.append((device, path.name, 0 if is_empty else size or None))
    return found


def without_disk(found, devices, known):
    """Returns the devices that should have a disk but the kernel did not find any."""
    other = {d["id"] for d in found["pci"] if d["class"] >> 8 != NVME}
    return [d for d in devices if d not in other and d not in known]


class Disk:
    def __init__(self, device, name, size):
        self.device, self.name, self.blocks = device, name, size // BLOCK_SIZE
        self.lock = threading.Lock()
        self.read, self.wrong, self.problem = 0, 0, ""
        self.begin = self.end = time.monotonic()
        self.threads, self.file = [], None

    def start(self, deadline):
        try:
            # This fails if the disk or a partition of it is in use, and nobody can start using it.
            self.file = os.open(DEV / self.name, os.O_RDONLY | os.O_DIRECT | os.O_EXCL | os.O_CLOEXEC)
        except OSError as err:
            self.problem = "in use" if err.errno == errno.EBUSY else err.strerror
            return
        self.begin = self.end = time.monotonic()
        self.threads = [threading.Thread(target=self.run, args=(deadline,), daemon=True) for _ in range(READERS)]
        for thread in self.threads:
            thread.start()

    def run(self, deadline):
        try:
            self.compare(deadline)
        except (OSError, ValueError) as err:
            with self.lock:
                self.problem = self.problem or getattr(err, "strerror", None) or str(err)

    def compare(self, deadline):
        # Memory from here is aligned, that is needed to read without the page cache.
        buffers = [mmap.mmap(-1, BLOCK_SIZE) for _ in range(2)]
        addresses = [ctypes.addressof(ctypes.c_char.from_buffer(b)) for b in buffers]
        memcmp = ctypes.CDLL(None).memcmp  # The other readers can run during this
        memcmp.argtypes = ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t
        while time.monotonic() < deadline and not self.problem:
            offset = random.randrange(self.blocks) * BLOCK_SIZE
            for buffer in buffers:
                if os.preadv(self.file, [buffer], offset) != BLOCK_SIZE:
                    raise ValueError("could not read everything")
                with self.lock:
                    self.read += BLOCK_SIZE
                    self.end = time.monotonic()
            if memcmp(*addresses, BLOCK_SIZE):
                with self.lock:
                    self.wrong += 1

    def finish(self, deadline):
        for thread in self.threads:
            thread.join(max(0, deadline - time.monotonic()))
        if any(t.is_alive() for t in self.threads):
            # The file is left open because it is still used.
            self.problem = self.problem or "does not answer"
        elif self.file is not None:
            os.close(self.file)
        with self.lock:
            seconds = self.end - self.begin
            return {"device": self.device, "name": self.name, "read": self.read, "wrong": self.wrong,
                    "rate": self.read * 8 / seconds if seconds else 0, "problem": self.problem[:200]}


def run(command):
    """Reads all the disks at the same time. Needs root."""
    connected = buses.read()
    devices = behind_tunnels(connected)
    found = find(devices)
    broken = [(d, "", "the kernel did not find the disk") for d in without_disk(connected, devices, {d[0] for d in found})]
    broken += [(device, name, "the kernel could not read the size") for device, name, size in found if size is None]
    found = [d for d in found if d[2]]
    if not found and not broken:
        raise ValueError("there are no disks behind tunnels")
    disks = [Disk(*d) for d in found[:MAX_DISKS]]
    deadline = time.monotonic() + command["seconds"]
    for disk in disks:
        disk.start(deadline)
    return [disk.finish(deadline + GRACE) for disk in disks] + [
        {"device": device, "name": name, "read": 0, "wrong": 0, "rate": 0, "problem": problem}
        for device, name, problem in broken[:MAX_DISKS]]
