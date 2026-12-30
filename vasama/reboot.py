# SPDX-License-Identifier: MIT
"""Reboots the host."""

import os
import shutil
import subprocess

COMMAND = {"operation": str}
DELAY = 2  # The collector gets the answer before this
PATHS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")


def is_reboot(command):
    return isinstance(command, dict) and command.get("operation") == "reboot"


def run():
    """Returns before the host goes down. Needs root."""
    program = shutil.which("reboot", path=os.pathsep.join(PATHS))
    if not program:
        raise ValueError("this host does not have the reboot command")
    # This must continue after the process that started it has ended.
    subprocess.Popen(["/bin/sh", "-c", f'sleep {DELAY}; exec "$0"', program], start_new_session=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
