# SPDX-License-Identifier: MIT
"""Creates files for the tools in tbtools."""

import contextlib
import json
import pathlib
import re
import shutil
import subprocess
import tempfile

AROUND = 5  # Seconds of the kernel log before and after the packets
PAGE_TIMEOUT = 30
PACKET = re.compile(r"\s(\d+\.\d+): tb_(?:tx|rx|event)\b")


def trace_start(raw, entries):
    """Returns time when the clock of the trace was zero, None if there are no packets."""
    found = PACKET.findall(raw)
    return entries[-1]["time"] - float(found[-1]) if found and entries else None


def log_lines(messages, start):
    """Returns the messages in the format of dmesg -r with the clock of the trace.

    The clock of the kernel log starts earlier and may not run when the system is suspended.
    """
    lines = []
    for m in messages:
        timestamp = max(0, m["time"] - start)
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


def find_tbtrace():
    """Returns path of tbtrace, None if it is not installed. It can be next to the Python module."""
    with contextlib.suppress(ImportError):
        import tbtools

        path = getattr(tbtools, "__file__", None)
        found = path and shutil.which("tbtrace", path=pathlib.Path(path).parent)
        if found:
            return found
    return shutil.which("tbtrace")


def trace_page(name, contents, lines=()):
    """Returns HTML page that tbtrace makes of the trace. Raises ValueError if it fails.

    Contents is either the trace or a saved state that has it. The lines are for the first one. Name is
    shown in the page.
    """
    tbtrace = find_tbtrace()
    if not tbtrace:
        raise ValueError("tbtrace is not installed")
    with tempfile.TemporaryDirectory() as directory:
        # The page has the paths too.
        pathlib.Path(directory, name).write_bytes(contents)
        command = [tbtrace, "dump", "--html", f"--input={name}"]
        if lines:
            log = f"{name}.log"
            pathlib.Path(directory, log).write_text("\n".join(lines) + "\n", encoding="utf-8")
            command.append(f"--dmesg={log}")
        try:
            result = subprocess.run(command, cwd=directory, stdin=subprocess.DEVNULL, capture_output=True,
                                    timeout=PAGE_TIMEOUT, check=False)
        except (OSError, subprocess.TimeoutExpired) as err:
            raise ValueError(f"tbtrace failed: {err}") from None
    if result.returncode or not result.stdout:
        raise ValueError(f"tbtrace failed: {result.stderr.decode(errors='replace').strip()[:500]}")
    return result.stdout
