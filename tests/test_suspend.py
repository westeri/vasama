# SPDX-License-Identifier: MIT
"""Suspends a host that is only files."""

import errno
import pathlib
import tempfile
import time
import unittest
import unittest.mock

from vasama import agent, changes, suspend

COMMAND = {"operation": "suspend", "state": "s2idle", "seconds": 20}
SWAPS = "Filename Type Size Used Priority\n"
HIBERNATE = {**COMMAND, "state": "disk", "seconds": 120}


class Suspend(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = pathlib.Path(directory.name)
        self.power, self.clock = root / "power", root / "rtc/rtc0"
        for path, text in ((self.power / "state", "freeze mem disk\n"), (self.power / "mem_sleep", "[s2idle] deep\n"),
                           (self.power / "resume", "8:3\n"), (self.power / "image_size", "1000\n"),
                           (root / "swaps", SWAPS + "/dev/sda3 partition 4194300 0 -1\n"),
                           (root / "mounts", "/dev/sda2 / ext4 rw 0 0\nproc /proc proc rw 0 0\n"),
                           (self.power / "suspend_stats/total_hw_sleep", "1000000\n"),
                           (self.power / "suspend_stats/max_hw_sleep", "500000000\n"),
                           (self.power / "suspend_stats/last_failed_dev", "\n0000:00:01.0\n"),
                           (self.clock / "wakealarm", ""), (self.clock / "device/power/wakeup", "disabled"),
                           (root / "irq/9/actions", "acpi\n")):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.now = 100.0
        self.slept = 21.25
        self.error = None
        self.written = []
        write = pathlib.Path.write_text

        def write_text(path, text, **values):
            self.written.append((path.name, text))
            if path == self.power / "state":
                if self.error:
                    raise OSError(self.error, "x")
                self.now += self.slept
                write(self.power / "suspend_stats/total_hw_sleep", "18000000\n")
                return None
            return write(path, text, **values)
        for patch in (unittest.mock.patch.multiple(suspend, POWER=self.power, RTC=root / "rtc", IRQ=root / "irq",
                                                        SWAPS=root / "swaps", MOUNTS=root / "mounts"),
                      unittest.mock.patch.object(time, "clock_gettime", lambda clock: self.now),
                      unittest.mock.patch.object(pathlib.Path, "write_text", write_text)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_suspend(self):
        self.assertEqual(suspend.run(COMMAND), {"seconds": 21.25, "resume": 1.25, "hardware": 80.0, "woken": None})
        self.assertEqual(self.written, [("wakeup", "enabled"), ("wakealarm", "0"), ("wakealarm", "+20"),
                                        ("state", "freeze"), ("wakealarm", "0")])

    def test_not_measured(self):
        (self.power / "suspend_stats/max_hw_sleep").write_text("0\n")
        self.assertIsNone(suspend.run(COMMAND)["hardware"])

    def test_deep(self):
        result = suspend.run({**COMMAND, "state": "deep"})
        self.assertIsNone(result["hardware"])
        self.assertEqual(self.written[3:6], [("mem_sleep", "deep"), ("state", "mem"), ("mem_sleep", "s2idle")])
        (self.power / "mem_sleep").write_text("[s2idle]\n")
        self.written.clear()
        with self.assertRaisesRegex(ValueError, "does not support deep"):
            suspend.run({**COMMAND, "state": "deep"})
        self.assertNotIn("state", dict(self.written))

    def test_hibernate(self):
        self.slept = 160
        result = suspend.run(HIBERNATE)
        self.assertEqual((result["resume"], result["hardware"], result["woken"]), (40, None, None))
        self.assertEqual(self.written[2:6], [("wakealarm", "+120"), ("image_size", "0"), ("state", "disk"),
                                             ("image_size", "1000")])
        self.error = errno.ENOSPC
        with self.assertRaisesRegex(ValueError, "could not hibernate: No space left"):
            suspend.run(HIBERNATE)
        self.assertEqual(self.written[-2:], [("image_size", "1000"), ("wakealarm", "0")])

    def test_hibernate_from_memory(self):
        """The files would go to the swap if the image is made small."""
        (self.power.parent / "mounts").write_text("rootfs / rootfs rw 0 0\nproc /proc proc rw 0 0\n")
        self.written.clear()
        suspend.run(HIBERNATE)
        self.assertEqual([name for name, _ in self.written if name in ("state", "image_size")], ["state", "image_size"])
        self.assertEqual((self.power / "image_size").read_text().strip(), "1000")

    def test_hibernation(self):
        self.assertEqual(suspend.hibernation(), {"possible": True, "details": "swap on sda3 (4 GB)"})
        # This one is in the memory.
        (self.power.parent / "swaps").write_text(SWAPS + "/dev/zram0 partition 4194300 0 100\n")
        found = suspend.hibernation()
        self.assertFalse(found["possible"])
        self.assertIn("does not have swap", found["details"])

    def test_cannot_hibernate(self):
        for path, text, reason in ((self.power / "resume", "0:0\n", "resume="),
                                   (self.power.parent / "swaps", SWAPS, "swap"),
                                   (self.power / "state", "freeze mem\n", "does not support")):
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            with self.subTest(reason), self.assertRaisesRegex(ValueError, reason):
                suspend.run(HIBERNATE)
        self.assertEqual(self.written, [])

    def test_wakes_up_early(self):
        self.slept = 3
        self.assertEqual(suspend.run(COMMAND)["woken"], "something")
        (self.power / "pm_wakeup_irq").write_text("9\n")
        result = suspend.run(COMMAND)
        self.assertEqual((result["woken"], result["resume"]), ("interrupt 9 (acpi)", None))

    def test_fails(self):
        self.error = errno.EBUSY
        with self.assertRaisesRegex(ValueError, "could not suspend: Device or resource busy, 0000:00:01.0"):
            suspend.run(COMMAND)
        self.assertEqual(self.written[-1], ("wakealarm", "0"))

    def test_no_clock(self):
        (self.clock / "wakealarm").unlink()
        with self.assertRaisesRegex(ValueError, "clock"):
            suspend.run(COMMAND)
        self.assertEqual(self.written, [])

    def test_check(self):
        changes.check(COMMAND)
        changes.check(HIBERNATE)
        for values in ({"seconds": 4}, {"seconds": 3601}, {"state": "disk"}, {"state": "standby", "seconds": 200}, {"state": None}, {"x": 1}):
            with self.subTest(values), self.assertRaises(ValueError):
                changes.check({**COMMAND, **values})

    def test_agent(self):
        result = agent.answer({"id": "1", "command": COMMAND}, True)
        self.assertEqual((result["done"], result["sleep"]["resume"]), (True, 1.25))
        self.written.clear()
        self.assertFalse(agent.answer({"id": "1", "command": COMMAND}, False)["done"])
        self.assertEqual(self.written, [])


if __name__ == "__main__":
    unittest.main()
