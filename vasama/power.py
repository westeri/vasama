# SPDX-License-Identifier: MIT
"""Runtime power management status of the devices.

There are no events about this. Reading these files does not wake up the hardware, but almost
everything else does, so do not read anything else because of a change here.
"""

import pathlib
import re

from . import lab

DEVICES = pathlib.Path("/sys/bus/thunderbolt/devices")
ROUTER = re.compile(r"\d+-[0-9a-f]+")  # The other hosts have the same kind of names

# State is what the kernel has set, and ACPI is what the firmware tells about the power resources now.
# Source is the device it is from, None if there is not any.
CONTROLLER = {"id": str, "state": lab.OPTIONAL_STR, "acpi": lab.OPTIONAL_STR, "source": lab.OPTIONAL_STR}

# Controller is only for the host routers. Delay is how long it must be idle, None if that is not used. The rest of the times are totals.
# All of them are in milliseconds.
DEVICE = {
    "id": str, "status": str, "allowed": bool, "delay": lab.OPTIONAL_INT, "active": int, "suspended": int,
    "controller": (CONTROLLER, type(None)),
}


def read_file(path):
    try:
        return path.read_text().strip()
    except OSError:
        return None


def read_controller(path):
    """Returns power state of the PCI device the domain belongs to."""
    controller = path.resolve().parent.parent
    # Power of an add-in card or a discrete controller comes from the port above it.
    for device in (controller, *controller.parents):
        if not (device / "power_state").exists():
            break
        acpi = read_file(device / "firmware_node/real_power_state")
        if acpi:
            return {"id": controller.name, "state": read_file(controller / "power_state"), "acpi": acpi,
                    "source": device.name}
    state = read_file(controller / "power_state")
    return state and {"id": controller.name, "state": state, "acpi": None, "source": None}


def read_device(path):
    def read(name):
        return (path / "power" / name).read_text().strip()

    try:
        delay = int(read("autosuspend_delay_ms"))
    except OSError:
        delay = None
    return {
        "id": path.name,
        "status": read("runtime_status"),
        "allowed": read("control") == "auto",
        "delay": delay,
        "active": int(read("runtime_active_time")),
        "suspended": int(read("runtime_suspended_time")),
        "controller": read_controller(path) if path.name.endswith("-0") else None,
    }


def read():
    """Returns status of all the routers and the other hosts."""
    found = []
    for path in sorted(DEVICES.glob("*-*")):
        if ROUTER.fullmatch(path.name):
            try:
                found.append(read_device(path))
            except (OSError, ValueError):
                # It was removed at the same time, or the kernel does not have runtime PM.
                continue
    return found


def is_same(before, after):
    """The times change all the time so they do not matter."""
    def states(devices):
        return [{k: v for k, v in d.items() if k not in ("active", "suspended")} for d in devices]

    return before is not None and states(before) == states(after)


def check(devices):
    """Raises ValueError if the data from a host is not what is expected."""
    if not lab.matches(devices, [DEVICE]):
        raise ValueError("unexpected data")
