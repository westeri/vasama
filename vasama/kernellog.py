# SPDX-License-Identifier: MIT
"""Reads the kernel log.

The kernel gives a number to each message, so it is possible to continue from where it was left.
"""

import os
import re
import time

BOOT_ID = "/proc/sys/kernel/random/boot_id"
CLOCKS = "/sys/kernel/debug/sched/debug"
CLOCK_INTERVAL = 60
MAX_TEXT = 2000
WARNING = 4

# The rest of the log can have anything about the system so it is not sent by default.
RELATED = re.compile(r"thunderbolt|usb4|typec|ucsi|pciehp|PM: (suspend|hibernat)", re.IGNORECASE)

MESSAGE = {"seq": int, "time": (int, float), "timestamp": (int, float), "level": (int, type(None)),
           "text": str}


def is_related(level, text):
    """Is this about USB4, or a warning or worse."""
    return (level is not None and level <= WARNING) or RELATED.search(text) is not None


def unescape(text):
    """Replaces \\xNN that the kernel uses for other than printable ASCII characters."""
    raw = re.sub(rb"\\x([0-9a-f]{2})", lambda m: bytes.fromhex(m[1].decode()), text)
    return raw.decode(errors="replace")


def parse_record(record, everything=False):
    """Returns message from a single record, None if it is not interesting."""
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
    def __init__(self, everything=False, path="/dev/kmsg", boot_id=BOOT_ID):
        self.everything = everything
        with open(boot_id, encoding="ascii") as f:
            self.boot = f.read().strip()
        self.fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        self.offset = 0
        self.offset_until = 0

    def fileno(self):
        return self.fd

    def read(self, count=500):
        """Returns messages that are there now but does not read more than count of them."""
        messages = []
        # The clock of the log does not run during sleep. This is right for the new ones.
        now = time.monotonic()
        if now >= self.offset_until:
            self.offset, self.offset_until = clock_offset(), now + CLOCK_INTERVAL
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


def from_state(state):
    """Returns the messages that are in the saved state. All of them are included."""
    boot_time = state.boot_time or 0
    return [
        {"seq": i, "time": round(boot_time + m.timestamp, 6), "timestamp": m.timestamp,
         "level": m.level, "text": m.text[:MAX_TEXT]}
        for i, m in enumerate(state.dmesg() or [])
    ]
