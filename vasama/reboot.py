# SPDX-License-Identifier: MIT
"""Reboots the host or powers it off."""

import os
import shutil
import subprocess

COMMAND = {"operation": str}
DELAY = 2  # The collector gets the answer before this
PATHS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")


def is_reboot(command):
    return isinstance(command, dict) and command.get("operation") == "reboot"


def is_power_off(command):
    return isinstance(command, dict) and command.get("operation") == "power-off"


def run(command):
    """Returns before the host goes down. Needs root."""
    name = "poweroff" if is_power_off(command) else "reboot"
    program = shutil.which(name, path=os.pathsep.join(PATHS))
    if not program:
        raise ValueError(f"this host does not have the {name} command")
    # This must continue after the process that started it has ended.
    subprocess.Popen(["/bin/sh", "-c", f'sleep {DELAY}; exec "$0"', program], start_new_session=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
