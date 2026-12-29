# SPDX-License-Identifier: MIT
"""Traces control packets of the driver.

Names of the registers are found out after the tracing is stopped, because that reads the
hardware and would be in the trace too.
"""

import contextlib
import os
import re
import time

from . import lab

TRACEFS = "/sys/kernel/tracing"
MAX_ENTRIES = 20000
MAX_RAW = 8 << 20

READ = {"operation": "read-trace"}

FIELD = {"name": str, "value": int, "text": lab.OPTIONAL_STR}
# The same registers are there many times so the entries only have indices to these.
REGISTER = {"name": lab.OPTIONAL_STR, "value": int, "fields": [FIELD]}
ENTRY = {
    "time": (int, float), "sent": bool, "type": str, "dropped": bool, "domain": int, "route": str,
    "adapter": lab.OPTIONAL_INT, "space": lab.OPTIONAL_STR, "offset": lab.OPTIONAL_INT,
    "name": lab.OPTIONAL_STR, "task": str, "registers": [[int]],
}
# Lost ones did not fit to the buffer of the kernel, or there were too many of them.
TRACE = {"entries": [ENTRY], "registers": [REGISTER], "lost": int, "raw": str}
RESULT = {"id": str, "done": bool, "message": str, "trace": (TRACE, type(None))}


def is_read(command):
    return command == READ


def check(trace):
    """Raises ValueError if indices are not valid. The rest is in the schema."""
    count = len(trace["registers"])
    if len(trace["entries"]) > MAX_ENTRIES:
        raise ValueError("too many packets")
    for e in trace["entries"]:
        if not re.fullmatch("[0-9a-f]{1,16}", e["route"]):
            raise ValueError("invalid route")
        if any(len(r) != 2 or not 0 <= r[1] < count for r in e["registers"]):
            raise ValueError("invalid register")


def prepare():
    """Mounts tracefs if it is not mounted already."""
    import tbtools

    # The kernel may not support this.
    with contextlib.suppress(OSError):
        tbtools.trace.is_enabled()


def read_attribute(name):
    try:
        with open(f"{TRACEFS}/{name}", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def is_enabled():
    # There can be other events of the driver that are not enabled.
    return read_attribute("events/thunderbolt/tb_tx/enable").strip() == "1"


def set_enabled(enabled):
    """Starts or stops the tracing. Needs root."""
    import tbtools

    if not enabled:
        tbtools.trace.disable()
        return
    if is_enabled():
        raise ValueError("tracing is on already")
    tbtools.trace.enable()
    # The default one does not run when the system is suspended. This clears the buffer too.
    with open(f"{TRACEFS}/trace_clock", "w", encoding="ascii") as f:
        f.write("boot\n")
    tbtools.trace.clear()


def clock_start():
    """Returns time when the clock of the trace was zero."""
    from . import kernellog

    if "[boot]" in read_attribute("trace_clock"):
        return time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)
    # Somebody else started this.
    return time.time() - time.monotonic() - kernellog.clock_offset()


class Decoder:
    def __init__(self, devices):
        self.routers = {(d.domain, d.route): d for d in devices if d.is_router}
        self.names = {}
        self.registers = []
        self.known = {}

    def index(self, register):
        fields = tuple((name, value, register.value_name(name))
                       for name, value in register.fields().items())
        if register.name == "Route String High" and not fields:
            # The rest of it is in the route. This is set in everything that is sent to the
            # connection manager.
            to_cm = register.value >> 31
            fields = (("CM", to_cm, "to the connection manager" if to_cm else "from the connection manager"),)
        key = register.name, register.value, fields
        if key not in self.known:
            self.known[key] = len(self.registers)
            self.registers.append({
                "name": register.name, "value": register.value,
                "fields": [{"name": n, "value": v, "text": t} for n, v, t in fields],
            })
        return self.known[key]

    def find_name(self, router, entry):
        """Returns name of the first register, the requests do not have any contents."""
        if router is None or entry.config_space not in ("Router", "Adapter"):
            return None
        adapter = entry.adapter if entry.config_space == "Adapter" else 0
        key = entry.domain, entry.route, adapter
        if key not in self.names:
            try:
                space = router.adapter(adapter) if adapter else router
                self.names[key] = {r.offset: r.name for r in space.registers}
            except (OSError, LookupError):
                self.names[key] = {}
        return self.names[key].get(entry.offset)

    def decode(self, entry, start):
        router = self.routers.get((entry.domain, entry.route))
        if entry.offset is None:
            contents = entry.fields
        else:
            try:
                contents = entry.registers(router)
            except (OSError, ValueError):
                contents = entry.registers()
        return {
            "time": round(start + entry.timestamp, 6), "sent": entry.function == "tb_tx",
            "type": entry.pdf, "dropped": entry.dropped, "domain": entry.domain,
            "route": f"{entry.route:x}",
            "adapter": None if entry.config_space == "Router" else entry.adapter,
            "space": entry.config_space, "offset": entry.offset,
            "name": self.find_name(router, entry), "task": entry.task,
            "registers": [[r.offset, self.index(r)] for r in contents],
        }


def decode(entries, devices, start, raw=""):
    decoder = Decoder(devices)
    counts = re.search(r"entries-in-buffer/entries-written: (\d+)/(\d+)", raw)
    lost = int(counts[2]) - int(counts[1]) if counts else 0
    skipped = max(0, len(entries) - MAX_ENTRIES)
    decoded = [decoder.decode(e, start) for e in entries[skipped:]]
    if len(raw) > MAX_RAW:
        # Keep the newest ones.
        raw = raw[-MAX_RAW:].split("\n", 1)[1]
    return {"entries": decoded, "registers": decoder.registers, "lost": lost + skipped, "raw": raw}


def read():
    """Returns what was traced. Needs root."""
    import tbtools

    if is_enabled():
        raise ValueError("tracing is still on")
    start = clock_start()
    raw = read_attribute("trace")
    # Read only once so that both have the same packets.
    fd = os.memfd_create("trace")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(raw)
        f.flush()
        entries = tbtools.trace.read(f"/proc/self/fd/{fd}")
    return decode(entries, tbtools.find_devices() if entries else [], start, raw)


def from_state(name, state):
    """Returns the trace in the saved state, None if there is nothing."""
    entries = state.trace()
    if not entries:
        return None
    trace = decode(entries, state.find_devices(), state.boot_time or 0)
    del trace["raw"]
    return {"host": name, "time": state.time, **trace}
