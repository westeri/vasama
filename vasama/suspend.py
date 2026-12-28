# SPDX-License-Identifier: MIT
"""Suspends the host, and wakes it up with the clock."""

import contextlib
import os
import pathlib
import time

from . import lab

COMMAND = {"operation": str, "state": str, "seconds": int}
STATES = ("s2idle", "deep")
MIN_SECONDS, MAX_SECONDS = 5, 3600
# Resume tells how long it took after the alarm, None if the host woke up before it. Hardware is how
# many percent of the time was in the lowest power state, None if it is not known. Woken tells what
# woke it up too early.
RESULT = {
    "seconds": (int, float), "resume": (int, float, type(None)), "hardware": (int, float, type(None)),
    "woken": lab.OPTIONAL_STR,
}
RETRY_TIME = 60  # It can take a while until the network works again

POWER = pathlib.Path("/sys/power")
RTC = pathlib.Path("/sys/class/rtc")
IRQ = pathlib.Path("/sys/kernel/irq")


def is_suspend(command):
    return isinstance(command, dict) and command.get("operation") == "suspend"


def check(command):
    """Raises ValueError if the command is not valid. The types have been checked already."""
    if command["state"] not in STATES:
        raise ValueError("no such state")
    if not MIN_SECONDS <= command["seconds"] <= MAX_SECONDS:
        raise ValueError("invalid time")


def describe(command):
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


def enter(state):
    """Returns after the host has resumed."""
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
    seconds, clock = command["seconds"], find_clock()
    alarm = clock / "wakealarm"
    with contextlib.suppress(OSError):
        (clock / "device/power/wakeup").write_text("enabled")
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
        raise ValueError(f"could not suspend: {os.strerror(err.errno)}" + (f", {device}" if device else "")) from None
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
