# SPDX-License-Identifier: MIT
"""Reading disks behind the tunnels. Files are used instead of the real disks."""

import errno
import os
import pathlib
import tempfile
import unittest
import unittest.mock

from vasama import agent, changes, disks, lab

from .test_page import pci, usb

COMMAND = {"operation": "read-disks", "seconds": 1}
SIZE = 1 << 16
DISK = "0000:01:00.0"


def found(*devices):
    return {"boot": "x", "pci": [d for d in devices if "class" in d], "usb": [d for d in devices if "class" not in d]}


class Disks(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        for name in ("block", "dev"):
            (self.root / name).mkdir()
        self.flags = []
        self.buses = found(pci("0000:00:07.0", 0x060400, usb4="0000:00:0d.2"),
                           pci(DISK, 0x010802, parent="0000:00:07.0"))
        real = os.open

        def open_file(path, flags):
            self.flags.append(flags)
            return real(path, flags & ~(os.O_DIRECT | os.O_EXCL))
        for patch in (unittest.mock.patch.multiple(disks, BLOCK=self.root / "block", DEV=self.root / "dev",
                                                   BLOCK_SIZE=SIZE, GRACE=0.5),
                      unittest.mock.patch.object(disks.buses, "read", lambda: self.buses),
                      unittest.mock.patch.object(disks.os, "open", open_file)):
            patch.start()
            self.addCleanup(patch.stop)

    def add(self, name, device=DISK, size=4 * SIZE, **values):
        path = self.root / "devices" / device / "x" / name
        path.mkdir(parents=True)
        for key, value in {"size": size // 512, **values}.items():
            (path / key).write_text(f"{value}\n")
        (self.root / "block" / name).symlink_to(path)
        (self.root / "dev" / name).write_bytes(os.urandom(size))

    def run_command(self, deadline=0.05):
        clock = disks.time.monotonic
        begin = clock()
        # One second takes less here.
        with unittest.mock.patch.object(disks.time, "monotonic", lambda: begin + (clock() - begin) / deadline):
            return agent.answer({"id": "1", "command": COMMAND}, True)

    def test_behind_tunnels(self):
        self.assertEqual(disks.behind_tunnels(found(
            pci("0000:00:07.0", 0x060400, usb4="0000:00:0d.2"),
            pci("0000:01:00.0", 0x010802, parent="0000:00:07.0"),
            pci("0000:02:00.0", 0x020000, parent="0000:00:07.0"),
            pci("0000:03:00.0", 0x010802),
            usb("2-1", "usb2", drivers=["hub"], usb4="0000:00:0d.2"),
            usb("2-1.1", "2-1", drivers=["uas"]),
            usb("2-1.2", "2-1", drivers=["usbhid"]),
            usb("2-2", "usb2", drivers=["usb-storage"]))), ["0000:01:00.0", "2-1.1"])
        # It can be anything that the host sends.
        self.assertEqual(disks.behind_tunnels(found(pci("a", 0x010802, parent="b"), pci("b", 0, parent="a"))), [])

    def test_read(self):
        self.add("nvme0n1")
        self.add("nvme0c0n1", hidden=1)
        self.add("sda", "0000:03:00.0")
        self.add("sdb", size=0, removable=1)
        result = self.run_command()
        self.assertTrue(lab.matches(result, changes.DISK_RESULT))
        self.assertEqual((result["done"], result["message"]), (True, ""))
        (disk,) = result["disks"]
        self.assertEqual((disk["device"], disk["name"], disk["wrong"], disk["problem"]), (DISK, "nvme0n1", 0, ""))
        self.assertGreater(disk["read"], 0)
        self.assertGreater(disk["rate"], 0)
        (flags,) = self.flags
        self.assertEqual(flags & (os.O_ACCMODE | os.O_DIRECT | os.O_EXCL), os.O_RDONLY | os.O_DIRECT | os.O_EXCL)

    def test_wrong(self):
        self.add("nvme0n1")
        real = os.preadv

        def read(file, buffers, offset):
            count = real(file, buffers, offset)
            buffers[0][SIZE - 1] = os.urandom(1)[0]
            return count
        with unittest.mock.patch.object(disks.os, "preadv", read):
            (disk,) = self.run_command()["disks"]
        self.assertGreater(disk["wrong"], 0)

    def test_problems(self):
        self.add("nvme0n1")
        for err, text in ((errno.EIO, "Input/output error"), (errno.ENODEV, "No such device")):
            with unittest.mock.patch.object(disks.os, "preadv", side_effect=OSError(err, os.strerror(err))):
                self.assertEqual(self.run_command()["disks"][0]["problem"], text)
        with unittest.mock.patch.object(disks.os, "preadv", return_value=512):
            self.assertEqual(self.run_command()["disks"][0]["problem"], "could not read everything")
        with unittest.mock.patch.object(disks.os, "open", side_effect=OSError(errno.EBUSY, "busy")):
            self.assertEqual(self.run_command()["disks"], [
                {"device": DISK, "name": "nvme0n1", "read": 0, "rate": 0, "wrong": 0, "problem": "in use"}])

    def test_no_answer(self):
        self.add("nvme0n1")
        stop = disks.threading.Event()
        self.addCleanup(stop.set)

        def read(file, buffers, offset):
            stop.wait(20)
            return SIZE
        with unittest.mock.patch.object(disks.os, "preadv", read):
            self.assertEqual(self.run_command()["disks"][0]["problem"], "does not answer")

    def test_no_disks(self):
        # Controllers of SATA disks and card readers can be empty.
        self.buses = found(pci("0000:00:07.0", 0x060400, usb4="0000:00:0d.2"), pci("0000:01:00.0", 0x010601, parent="0000:00:07.0"),
                           usb("2-1", "usb2", drivers=["usb-storage"], usb4="0000:00:0d.2"))
        self.add("sda", "2-1", size=0, removable=1)
        self.assertEqual(self.run_command()["message"], "there are no disks behind tunnels")

    def test_without_disk(self):
        self.buses["usb"].append(usb("2-1", "usb2", drivers=["uas"], usb4="0000:00:0d.2"))
        empty = [{"device": d, "name": "", "read": 0, "rate": 0, "wrong": 0, "problem": "the kernel did not find the disk"}
                 for d in (DISK, "2-1")]
        result = self.run_command()
        self.assertTrue(lab.matches(result, changes.DISK_RESULT))
        self.assertEqual(result["disks"], empty)
        self.add("sdb", "2-1", size=0, removable=0)
        self.assertEqual([(d["name"], d["problem"]) for d in self.run_command()["disks"]], [
            ("", "the kernel did not find the disk"), ("sdb", "the kernel could not read the size")])
        # Only the hidden one is here if there can be many paths to the disk.
        self.add("nvme0c0n1", hidden=1)
        self.add("sda", "2-1")
        self.assertEqual([(d["name"], d["problem"]) for d in self.run_command()["disks"]], [
            ("sda", ""), ("sdb", "the kernel could not read the size")])

    def test_check(self):
        changes.check(COMMAND)
        self.assertEqual(changes.describe(COMMAND), "Read disks for 1 s")
        for command in ({**COMMAND, "seconds": 0}, {**COMMAND, "seconds": 16}, {**COMMAND, "seconds": "1"},
                        {**COMMAND, "device": "sda"}):
            with self.assertRaises(ValueError):
                changes.check(command)
        self.assertFalse(agent.answer({"id": "1", "command": COMMAND}, False)["done"])
