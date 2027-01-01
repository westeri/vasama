# SPDX-License-Identifier: MIT
"""Runs the examples so that they work also after something has changed."""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

from vasama import __main__ as command

from .test_topology import HOST_UUID, device, state

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"


class Examples(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)

    def program(self, name, script):
        path = self.root / name
        path.write_text(f"#!/bin/sh\n{script}\n")
        path.chmod(0o755)

    def run_example(self, name, *args, data=""):
        """Programs of this test are used instead of the real ones."""
        return subprocess.run([EXAMPLES / name, *args], input=data, stdout=subprocess.PIPE, text=True, timeout=60,
                              env={**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}"})

    def commands(self, name, *args, fail="nothing"):
        """Returns exit status and commands that the script runs, all of them must be valid."""
        self.program("sleep", "")
        self.program("python3", f'echo "$*" >> {self.root}/commands; case "$*" in *{fail}*) exit 1;; esac')
        status = self.run_example(name, *args).returncode
        found = [line.split()[2:] for line in (self.root / "commands").read_text().splitlines()]
        for args in found:
            with unittest.mock.patch.object(sys, "argv", ["vasama", *args]), \
                    unittest.mock.patch.multiple("vasama.client", run=unittest.mock.DEFAULT, switch=unittest.mock.DEFAULT,
                                                 create_report=unittest.mock.DEFAULT) as called:
                command.main()
            self.assertEqual(sum(c.call_count for c in called.values()), 1)
        (self.root / "commands").unlink()
        return status, [" ".join(args[:3]) for args in found]

    def test_nightly(self):
        tests = ["test link host1", "test data host1", "test suspend host1"]
        self.assertEqual(self.commands("nightly.sh"), (0, tests))
        self.assertEqual([c.split(" -")[0] for c in self.commands("nightly.sh", fail="link")[1]],
                         [tests[0], "report", *tests[1:]])
        self.assertEqual(self.commands("nightly.sh", fail="link")[0], 1)

    def test_every_cable(self):
        args = "every-cable.sh", "switch1", "host1", "0-0:1", "2", "4"
        both = ["switch switch1 2", "test link host1", "switch switch1 4", "test link host1"]
        self.assertEqual(self.commands(*args), (0, both))
        self.assertEqual(self.commands(*args, fail="link"), (1, both))
        self.assertEqual(self.commands(*args, fail="switch"), (2, both[:1]))

    def test_copy_agent(self):
        # Creates the same files as the real one.
        self.program("python3", f'echo "$*" >> {self.root}/commands; mkdir -p "$6/usr/share/vasama/vasama"; '
                                'echo agent > "$6/usr/share/vasama/vasama/agent.py"')
        self.program("ssh", f'mkdir {self.root}/$3; tar x -C {self.root}/$3; echo "$4" > {self.root}/script; '
                            'echo vasama v1; [ $3 != bad ]')
        (self.root / "tbtools.abi3.so").write_text("module")
        with unittest.mock.patch.dict(os.environ, TBTOOLS=str(self.root)):
            found = self.run_example("copy-agent.sh", "bad", "good")
            self.assertEqual((found.returncode, found.stdout), (1, "good: vasama v1\n"))
            self.assertEqual((self.root / "good/vasama/agent.py").read_text(), "agent\n")
            self.assertEqual((self.root / "good/tbtools.abi3.so").read_text(), "module")
            self.assertFalse((self.root / "good/etc").exists())
            subprocess.run(["sh", "-n", self.root / "script"], check=True)
            (self.root / "tbtools.abi3.so").unlink()
            self.assertEqual(self.run_example("copy-agent.sh", "other").returncode, 0)
            self.assertFalse((self.root / "other/tbtools.abi3.so").exists())
        self.assertEqual(self.run_example("copy-agent.sh").returncode, 2)

    def test_margins(self):
        margin = {"lane": 0, "margin": "low", "eye": None, "value": 80.5, "unit": "mV"}
        runs = [{"training": 1, "margins": [margin]}]
        found = self.run_example("margins.py", data=json.dumps({"results": {"receivers": [{"name": "a", "runs": runs}]}}))
        self.assertEqual(found.stdout, "receiver,training,lane,margin,eye,value,unit\na,1,0,low,,80.5,mV\n")

    def test_check_state(self):
        def check(**values):
            path = self.root / "lab1.json"
            path.write_text(state(device("0-0", "device", 0, unique_id=HOST_UUID, **values)).to_json())
            shown = subprocess.run([sys.executable, "-m", "vasama", "view", "--json", path], cwd=EXAMPLES.parent,
                                   stdout=subprocess.PIPE, text=True, check=True)
            found = self.run_example("check-state.py", data=shown.stdout)
            return found.returncode, found.stdout

        self.assertEqual(check(), (0, ""))
        self.assertEqual(check(adapters=[], drom=bytes(13).hex() + "030300"),
                         (1, "lab1 0-0: DROM is not right: CRC32 of the contents does not match\n"))
        # Crash of the kernel is not about any router.
        problems = [{"host": "lab1", "node": None, "severity": s, "message": s} for s in ("error", "note")]
        found = self.run_example("check-state.py", data=json.dumps({"checks": [{"findings": problems}]}))
        self.assertEqual((found.returncode, found.stdout), (1, "lab1: error\n"))

    def test_notify_mail(self):
        self.program("mail", f'echo "$2: $(cat)" >> {self.root}/sent')
        for what in "passed", "failed", "crash":
            self.run_example("notify-mail.sh", what, f"it {what}", data="why")
        self.assertEqual((self.root / "sent").read_text(), "it failed: why\nit crash: why\n")
