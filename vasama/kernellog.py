# SPDX-License-Identifier: MIT
"""Reads the kernel log.

The kernel gives a number to each message, so it is possible to continue from where it was left.
"""

import contextlib
import os
import pathlib
import re
import time

CRASHES = "/sys/fs/pstore"
BOOT_ID = "/proc/sys/kernel/random/boot_id"
CLOCKS = "/sys/kernel/debug/sched/debug"
CLOCK_INTERVAL = 60
SLEPT = 0.1  # More than the time between reading two clocks
MAX_TEXT = 2000
WARNING = 4

# The rest of the log can have anything about the system, so there is an option to send only these.
# Devices behind the PCIe tunnels are seen only from the PCI messages.
RELATED = re.compile(r"thunderbolt|usb4|typec|ucsi|pciehp|PM: (suspend|hibernat)|^(pci|pci_bus|pcieport) [0-9a-f]{4}:",
                     re.IGNORECASE)

MESSAGE = {"seq": int, "time": (int, float), "timestamp": (int, float), "level": (int, type(None)),
           "text": str}


def is_related(level, text):
    """Is this about USB4, or a warning or worse."""
    return (level is not None and level <= WARNING) or RELATED.search(text) is not None


def unescape(text):
    """Replaces \\xNN that the kernel uses for other than printable ASCII characters."""
    raw = re.sub(rb"\\x([0-9a-f]{2})", lambda m: bytes.fromhex(m[1].decode()), text)
    return raw.decode(errors="replace")


def parse_record(record, everything=True):
    """Returns message from a single record, None if it is not wanted."""
    header, separator, text = record.partition(b";")
    try:
        priority, seq, usecs = (int(v) for v in header.split(b",")[:3])
    except ValueError:
        return None
    level = priority & 7
    # The lines after the first one are properties of the device.
    text = unescape(text.split(b"\n", 1)[0])[:MAX_TEXT]
    # The rest of the priority tells if it is from the kernel.
    if not separator or (not everything and (priority >> 3 or not is_related(level, text))):
        return None
    return {"seq": seq, "timestamp": usecs / 1e6, "level": level, "text": text}


def clock_offset(path=CLOCKS):
    """Returns how much the clock of the log is ahead of the monotonic clock, in seconds.

    It is started earlier in the boot, usually a second or two.
    """
    try:
        with open(path, "rb", buffering=0) as f:
            clocks = dict(re.findall(r"^(ktime|cpu_clk)\s*:\s*([\d.]+)", f.read(4096).decode(), re.M))
        return (float(clocks["cpu_clk"]) - float(clocks["ktime"])) / 1000
    except (OSError, LookupError, ValueError):
        return 0


class KernelLog:
    def __init__(self, everything=True, path="/dev/kmsg", boot_id=BOOT_ID):
        self.everything = everything
        with open(boot_id, encoding="ascii") as f:
            self.boot = f.read().strip()
        self.fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        self.offset = 0
        self.offset_until = 0
        self.slept = 0

    def fileno(self):
        return self.fd

    def read(self, count=500):
        """Returns messages that are there now but does not read more than count of them."""
        messages = []
        # The monotonic clock stops during sleep but the one of the log may not, it depends on the
        # system and the sleep state. This is right for the new messages.
        now = time.monotonic()
        slept = time.clock_gettime(time.CLOCK_BOOTTIME) - now
        if now >= self.offset_until or slept - self.slept > SLEPT:
            self.offset, self.offset_until, self.slept = clock_offset(), now + CLOCK_INTERVAL, slept
        boot_time = time.time() - now - self.offset
        for _ in range(count):
            try:
                record = os.read(self.fd, 8192)
            except BlockingIOError:
                break
            except BrokenPipeError:
                # Some were lost, this continues from the oldest one.
                continue
            if not record:
                break
            message = parse_record(record, self.everything)
            if message:
                message["time"] = round(boot_time + message["timestamp"], 6)
                messages.append(message)
        return messages


def parse_crash(text):
    """Returns messages of a single part that the kernel saved when it crashed."""
    found = []
    for line in text.splitlines():
        # The first line tells the reason and number of the part. There can be the CPU or thread too.
        match = re.match(r"<(\d+)>\[\s*(\d+\.\d+)\](?:\[[^]]*\])? ?(.*)", line)
        if not match:
            continue
        priority, message = int(match[1]), match[3][:MAX_TEXT]
        if not priority >> 3 and is_related(priority & 7, message):
            found.append({"timestamp": float(match[2]), "level": priority & 7, "text": message})
    return found


def saved_crashes(directory=CRASHES, booted=None):
    """Returns messages of each crash that the firmware has kept over the boot.

    These are never removed from there. The ones after the boot are in the normal log.
    """
    if booted is None:
        booted = time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)
    crashes = {}
    try:
        paths = sorted(pathlib.Path(directory).glob("dmesg-*"))
    except OSError:
        return []
    for path in paths:
        # Compressed ones are here only if the kernel could not read them.
        if path.name.endswith(".z"):
            continue
        with contextlib.suppress(OSError):
            # This is when it crashed, all the parts have the same.
            when = int(path.stat().st_mtime)
            if when < booted:
                crashes.setdefault(when, []).extend(
                    parse_crash(path.read_text(encoding="utf-8", errors="replace")))
    found = []
    for when, messages in sorted(crashes.items()):
        if not messages:
            continue
        last = max(m["timestamp"] for m in messages)
        crash = {(m["timestamp"], m["text"]): {**m, "time": round(when - last + m["timestamp"], 6)}
                 for m in messages}
        # The log is saved again if it crashes more than once, and most of it is the same.
        if found and not crash.keys().isdisjoint(found[-1]):
            found[-1] = {**crash, **found[-1]}
        else:
            found.append(crash)
    # The parts are from the newest to the oldest.
    return [sorted(crash.values(), key=lambda m: m["timestamp"]) for crash in found]


def from_state(state):
    """Returns the messages that are in the saved state. All of them are included."""
    boot_time = state.boot_time or 0
    return [
        {"seq": i, "time": round(boot_time + m.timestamp, 6), "timestamp": m.timestamp,
         "level": m.level, "text": m.text[:MAX_TEXT]}
        for i, m in enumerate(state.dmesg() or [])
    ]
