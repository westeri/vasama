# SPDX-License-Identifier: MIT
"""Program that is run when something happens."""

import contextlib
import io
import pathlib
import tempfile
import unittest
import unittest.mock

from vasama import notify


class Notify(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)

    def send(self, script, *messages):
        program = self.root / "notify"
        program.write_text(f"#!/bin/sh\n{script}\n")
        program.chmod(0o755)
        notifier = notify.Notifier(str(program))
        error = io.StringIO()
        with contextlib.redirect_stderr(error):
            for message in messages:
                notifier.send(*message)
            notifier.waiting.join()
        return error.getvalue()

    def test_send(self):
        output = self.root / "output"
        self.assertEqual(self.send(f'echo "$#,$1,$2,$(cat)" >> {output}',
                                   ("failed", "Test\nof $(id)\0 a", "one\ntwo"), ("crash", "b", "\udc80")), "")
        self.assertEqual(output.read_text(), "2,failed,Test of $(id) a,one\ntwo\n2,crash,b,?\n")

    def test_problems(self):
        self.assertEqual(self.send("exit 3", ("crash", "x", "")), "Could not notify about x: exit status 3\n")
        with unittest.mock.patch.object(notify, "TIMEOUT", 0.1):
            self.assertIn("timed out", self.send("exec sleep 5", ("crash", "x", "")))
        with self.assertRaisesRegex(ValueError, "cannot run"):
            notify.Notifier(str(self.root / "missing"))

    def test_no_program(self):
        notifier = notify.Notifier()
        notifier.send("crash", "x", "")
        self.assertTrue(notifier.waiting.empty())
