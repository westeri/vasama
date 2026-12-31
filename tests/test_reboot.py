# SPDX-License-Identifier: MIT
"""Checks how the host is rebooted and powered off. Nothing is started here."""

import shutil
import unittest
import unittest.mock

from vasama import agent, changes, reboot

COMMAND = {"operation": "reboot"}
POWER_OFF = {"operation": "power-off"}


class Reboot(unittest.TestCase):
    def setUp(self):
        self.program = "/sbin/reboot"
        self.started = []
        for patch in (unittest.mock.patch.object(reboot, "subprocess"),
                      unittest.mock.patch.object(shutil, "which", lambda name, path: self.program)):
            patch.start()
            self.addCleanup(patch.stop)
        reboot.subprocess.Popen = lambda command, **values: self.started.append((command, values))

    def test_reboot(self):
        result = agent.answer({"id": "1", "command": COMMAND}, True)
        self.assertEqual(result, {"id": "1", "done": True, "message": "", "margins": []})
        ((command, values),) = self.started
        # The answer must be sent before the host goes down.
        self.assertEqual(command, ["/bin/sh", "-c", 'sleep 2; exec "$0"', "/sbin/reboot"])
        self.assertTrue(values["start_new_session"])

    def test_power_off(self):
        with unittest.mock.patch.object(shutil, "which", lambda name, path: f"/sbin/{name}"):
            self.assertTrue(agent.answer({"id": "1", "command": POWER_OFF}, True)["done"])
        ((command, _),) = self.started
        self.assertEqual(command, ["/bin/sh", "-c", 'sleep 2; exec "$0"', "/sbin/poweroff"])

    def test_refused(self):
        self.assertFalse(agent.answer({"id": "1", "command": COMMAND}, False)["done"])
        self.program = None
        self.assertIn("reboot command", agent.answer({"id": "1", "command": COMMAND}, True)["message"])
        self.assertFalse(agent.answer({"id": "1", "command": POWER_OFF}, False)["done"])
        self.assertIn("poweroff command", agent.answer({"id": "1", "command": POWER_OFF}, True)["message"])
        self.assertEqual(self.started, [])

    def test_check(self):
        changes.check(COMMAND)
        self.assertEqual(changes.describe(COMMAND), "Reboot")
        changes.check(POWER_OFF)
        self.assertEqual(changes.describe(POWER_OFF), "Power off")
        with self.assertRaises(ValueError):
            changes.check({**COMMAND, "force": True})


if __name__ == "__main__":
    unittest.main()
