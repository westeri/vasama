"""Reads registers of a router, an adapter or the sideband.

The collector and the agent both check what is asked. This never writes anything.
"""

import re

from . import lab

COMMAND = {
    "operation": str, "device": str, "uuid": str, "adapter": int, "space": str,
    "retimer": lab.OPTIONAL_INT,
}
SPACES = ("config", "path", "counters", "sideband")
FIELD = {"name": str, "value": int, "text": lab.OPTIONAL_STR}
# Most have only one value, but registers of the sideband can be longer. Place tells what it
# belongs to, it is the same on other routers even if the offset is not.
REGISTER = {
    "offset": int, "name": lab.OPTIONAL_STR, "place": lab.OPTIONAL_STR, "values": [int],
    "fields": [FIELD],
}
RESULT = {"id": str, "done": bool, "message": str, "registers": [REGISTER]}

# From the USB4 spec, tbtools does not have these.
COUNTERS = ("Received Counter Low", "Received Counter High", "Dropped Packets")


def is_read(command):
    return isinstance(command, dict) and command.get("operation") == "registers"


def check(command):
    """Raises ValueError if this is not something that can be read."""
    if not is_read(command) or not lab.matches(command, COMMAND):
        raise ValueError("unexpected data")
    if not re.fullmatch(r"[0-9]{1,3}-[0-9a-f]{1,16}", command["device"], flags=re.ASCII):
        raise ValueError("invalid device")
    if not command["uuid"] or len(command["uuid"]) > 64:
        raise ValueError("invalid UUID")
    if command["space"] not in SPACES:
        raise ValueError("no such registers")
    # Adapter 0 is the router itself.
    if not (0 if command["space"] == "config" else 1) <= command["adapter"] < 64:
        raise ValueError("invalid adapter")
    if command["retimer"] is not None and (
            command["space"] != "sideband" or not 0 < command["retimer"] < 16):
        raise ValueError("invalid retimer")


def convert(register, name, place, values):
    return {
        "offset": register.offset, "name": name, "place": place, "values": values,
        "fields": [{"name": field, "value": value, "text": register.value_name(field)}
                   for field, value in register.fields().items()],
    }


def config_place(register):
    if not register.cap_id:
        return None
    vendor = f".{register.vs_cap_id}" if register.vs_cap_id else ""
    return f"Capability {register.cap_id}{vendor} + {register.relative_offset}"


def read(router, adapter, space, retimer=None):
    """Returns the registers as plain data."""
    if space == "config":
        return [convert(r, r.name, config_place(r), [r.value])
                for r in (router.adapter(adapter) if adapter else router).registers]
    adapter = router.adapter(adapter)
    if space == "path":
        return [convert(r, r.name, f"HopID {r.offset // 2}", [r.value])
                for r in adapter.path_registers]
    if space == "counters":
        return [convert(r, COUNTERS[r.offset % 3], f"Set {r.offset // 3}", [r.value])
                for r in adapter.counter_registers]
    if not adapter.has_sideband:
        raise ValueError("this adapter does not have sideband registers")
    return [convert(r, r.name, None, r.dwords) for r in adapter.sideband(retimer).registers]


def run(command):
    """Reads the registers of this host. Needs root."""
    import tbtools

    check(command)
    domain, route = command["device"].split("-")
    router = tbtools.find_device(int(route, 16), int(domain))
    # Something else can be connected there now.
    if router is None or not router.is_router or router.unique_id != command["uuid"]:
        raise ValueError("the device is not there any more")
    return read(router, command["adapter"], command["space"], command["retimer"])


def from_state(name, state):
    """Returns everything that is in the saved state."""
    found = []
    devices = state.find_devices()

    def add(router, adapter, space, retimer=None):
        try:
            registers = read(router, adapter, space, retimer)
        except (OSError, ValueError):
            return  # Not in the state
        if registers:
            found.append({
                "host": name, "device": router.kernel_name, "uuid": router.unique_id,
                "adapter": adapter, "space": space, "retimer": retimer, "time": state.time,
                "registers": registers,
            })

    for router in devices:
        if not router.is_router:
            continue
        add(router, 0, "config")
        for adapter in router.adapters:
            for space in ("config", "path", "counters"):
                add(router, adapter.number, space)
            if adapter.has_sideband:
                add(router, adapter.number, "sideband")
        for retimer in devices:
            if (retimer.kind == "retimer"
                    and (retimer.domain, retimer.route) == (router.domain, router.route)):
                add(router, retimer.adapter_number, "sideband", retimer.index)
    return found
