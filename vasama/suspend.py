# SPDX-License-Identifier: MIT
"""Suspends or hibernates the host, and wakes it up with the clock."""

import contextlib
import os
import pathlib
import time

from . import lab

COMMAND = {"operation": str, "state": str, "seconds": int}
STATES = ("s2idle", "deep")
HIBERNATE = "disk"
MIN_SECONDS, MAX_SECONDS = 5, 3600
# The host would not wake up if the time passes before everything is on the disk.
MIN_HIBERNATE = 120
# Resume tells how long it took after the alarm, None if the host woke up before it. Hardware is how
# many percent of the time was in the lowest power state, None if it is not known. Woken tells what
# woke it up too early.
RESULT = {
    "seconds": (int, float), "resume": (int, float, type(None)), "hardware": (int, float, type(None)),
    "woken": lab.OPTIONAL_STR,
}
RETRY_TIME = 60  # It can take a while until the network works again
BOOT_TIME = 240  # For the firmware, and to read everything from the disk

POWER = pathlib.Path("/sys/power")
RTC = pathlib.Path("/sys/class/rtc")
IRQ = pathlib.Path("/sys/kernel/irq")
SWAPS = pathlib.Path("/proc/swaps")
MOUNTS = pathlib.Path("/proc/mounts")


def is_suspend(command):
    return isinstance(command, dict) and command.get("operation") == "suspend"


def check(command):
    """Raises ValueError if the command is not valid. The types have been checked already."""
    if command["state"] not in (*STATES, HIBERNATE):
        raise ValueError("no such state")
    if not (MIN_HIBERNATE if command["state"] == HIBERNATE else MIN_SECONDS) <= command["seconds"] <= MAX_SECONDS:
        raise ValueError("invalid time")


def time_limit(command):
    """Returns how many seconds it can take until the host has resumed and the network works."""
    return command["seconds"] + RETRY_TIME + (BOOT_TIME if command["state"] == HIBERNATE else 0)


def write_time(command):
    """Returns how many seconds of the sleep the time limits of the agent need to allow.

    The clock they use does not run when the host is off. It does when the memory is written to the
    swap, and that can take minutes. It must be over before the host is woken up. In s2idle the clock
    runs if the CPU does not have the right idle states.
    """
    if not is_suspend(command) or not lab.matches(command, COMMAND):
        return 0
    return max(0, min(command["seconds"], MAX_SECONDS))


def describe(command):
    if command["state"] == HIBERNATE:
        return f"Hibernate for {command['seconds']} seconds"
    return f"Suspend to {command['state']} for {command['seconds']} seconds"


def read(path):
    """Returns contents of the file, empty if there is nothing."""
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def find_clock():
    for rtc in sorted(RTC.glob("rtc*")):
        if (rtc / "wakealarm").exists():
            return rtc
    # It would sleep until somebody goes there.
    raise ValueError("this host does not have a clock that can wake it up")


def hardware_sleep():
    """Returns seconds in the lowest power state after the boot, None if it is not known."""
    total, longest = (read(POWER / "suspend_stats" / name) for name in ("total_hw_sleep", "max_hw_sleep"))
    # This is zero if there is no driver that measures it.
    return int(total) / 1e6 if total.isdecimal() and longest not in ("", "0") else None


def wake_source():
    number = read(POWER / "pm_wakeup_irq")
    if not number.isdecimal():
        return "something"
    name = read(IRQ / number / "actions")
    return f"interrupt {number}" + (f" ({name})" if name else "")


def find_swaps():
    """Returns name and size in bytes of the swaps that are still there after the power is off."""
    lines = [line.split() for line in read(SWAPS).splitlines()[1:]]
    return [(line[0].removeprefix("/dev/"), int(line[2]) * 1024) for line in lines
            if len(line) > 2 and line[2].isdecimal() and not line[0].startswith("/dev/zram")]


def check_hibernate():
    """Raises ValueError if everything in the memory would be lost."""
    if HIBERNATE not in read(POWER / "state").split():
        raise ValueError("the kernel of this host does not support hibernation")
    if not find_swaps():
        raise ValueError("this host does not have swap for hibernation")
    if read(POWER / "resume") in ("", "0:0"):
        raise ValueError("the kernel does not know where to resume from, resume= is missing from the command line")


def hibernation():
    """Tells if this host is able to hibernate, and the reason if it is not."""
    try:
        check_hibernate()
    except ValueError as err:
        return {"possible": False, "details": str(err)}
    return {"possible": True, "details": "swap on " + ", ".join(
        f"{name} ({size / 2 ** 30:.3g} GB)" for name, size in find_swaps())}


def is_root_in_memory():
    mounts = [line.split() for line in read(MOUNTS).splitlines()]
    # The last one is on top of the others.
    return next((m[2] for m in reversed(mounts) if len(m) > 2 and m[1] == "/"), None) in ("rootfs", "ramfs", "tmpfs")


def hibernate():
    size = read(POWER / "image_size")
    # It is faster to write and read when there is less of it. The files cannot be dropped if they are
    # only in the memory. Then they would go to the swap first, and that is not even compressed.
    if not is_root_in_memory():
        (POWER / "image_size").write_text("0")
    try:
        (POWER / "state").write_text(HIBERNATE)
    finally:
        (POWER / "image_size").write_text(size)


def enter(state):
    """Returns after the host has resumed."""
    if state == HIBERNATE:
        hibernate()
        return
    if state == "s2idle":
        (POWER / "state").write_text("freeze")
        return
    modes = read(POWER / "mem_sleep").split()
    if not {"deep", "[deep]"} & set(modes):
        raise ValueError("this host does not support deep")
    selected = next(m for m in modes if m.startswith("[")).strip("[]")
    (POWER / "mem_sleep").write_text("deep")
    try:
        (POWER / "state").write_text("mem")
    finally:
        (POWER / "mem_sleep").write_text(selected)


def run(command):
    """Suspends this host. Needs root."""
    check(command)
    if command["state"] == HIBERNATE:
        check_hibernate()
    seconds, clock = command["seconds"], find_clock()
    alarm = clock / "wakealarm"
    with contextlib.suppress(OSError):
        (clock / "device/power/wakeup").write_text("enabled")
    # The kernel does this too, but it forgets the alarm if that comes before everything is on the disk.
    os.sync()
    before = hardware_sleep()
    # There can be only one.
    alarm.write_text("0")
    alarm.write_text(f"+{seconds}")
    # These run during the sleep too.
    begin = time.clock_gettime(time.CLOCK_BOOTTIME)
    try:
        enter(command["state"])
    except OSError as err:
        device = read(POWER / "suspend_stats/last_failed_dev").split("\n")[-1]
        what = "hibernate" if command["state"] == HIBERNATE else "suspend"
        raise ValueError(f"could not {what}: {os.strerror(err.errno) if err.errno else err}" + (f", {device}" if device else "")) from None
    finally:
        with contextlib.suppress(OSError):
            alarm.write_text("0")
    past = time.clock_gettime(time.CLOCK_BOOTTIME) - begin
    # The clock has only full seconds.
    is_early = past < seconds - 1
    after = hardware_sleep() if command["state"] == "s2idle" and before is not None else None
    return {
        "seconds": round(past, 2), "resume": None if is_early else round(max(0, past - seconds), 2),
        "hardware": None if after is None else round(min(100, 100 * (after - before) / past), 1),
        "woken": wake_source() if is_early else None,
    }
