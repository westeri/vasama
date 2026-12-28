# SPDX-License-Identifier: MIT
"""Creates files for the tools in tbtools."""

import json
import re

AROUND = 5  # Seconds of the kernel log before and after the packets
CLOCKS = 0.5  # The clocks are never exactly the same
PACKET = re.compile(r"\s(\d+\.\d+): tb_(?:tx|rx|event)\b")


def trace_start(raw, entries):
    """Returns time when the clock of the trace was zero, None if there are no packets."""
    found = PACKET.findall(raw)
    return entries[-1]["time"] - float(found[-1]) if found and entries else None


def log_lines(messages, start):
    """Returns the messages in the format of dmesg -r with the clock of the trace.

    The clock of the kernel log does not run when the system is suspended.
    """
    lines = []
    for m in messages:
        behind = m["time"] - m["timestamp"] - start
        timestamp = max(0, m["timestamp"] + (behind if abs(behind) > CLOCKS else 0))
        level = "" if m["level"] is None else f"<{m['level']}>"
        lines += f"{level}[{timestamp:12.6f}] {m['text']}".split("\n")
    return lines


def trace_state(state, trace, raw, lines):
    """Returns saved state that has the trace and the given lines of the kernel log too.

    The trace has only values of the registers. What they are is found from the devices.
    """
    state = json.loads(state)
    start = trace_start(raw, trace["entries"])
    state["trace"] = raw.splitlines()
    state["time"] = round(trace["time"])
    state.pop("dmesg", None)
    if start is not None:
        state["boot_time"] = round(start)
    if lines:
        state["dmesg"] = lines
    return json.dumps(state, ensure_ascii=False, separators=(",", ":")).encode()
