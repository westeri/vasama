# SPDX-License-Identifier: MIT
"""Reads and writes registers of a router, an adapter or the sideband. Reads the router DROM too.

The collector and the agent both check what is asked. Writing is one of the changes and needs an
option of its own in the agent.
"""

import re
import warnings

from . import lab, states

COMMAND = {
    "operation": str, "device": str, "uuid": str, "adapter": int, "space": str,
    "retimer": lab.OPTIONAL_INT,
}
SPACES = ("config", "path", "counters", "sideband", "drom")
# Names and such in the DROM have only the text.
FIELD = {"name": str, "value": lab.OPTIONAL_INT, "text": lab.OPTIONAL_STR}
# Most have only one value, but registers of the sideband can be longer. Entries of the DROM have the
# bytes. Place tells what it
# belongs to, it is the same on other routers even if the offset is not.
REGISTER = {
    "offset": int, "name": lab.OPTIONAL_STR, "place": lab.OPTIONAL_STR, "values": [int],
    "fields": [FIELD],
}
RESULT = {"id": str, "done": bool, "message": str, "registers": [REGISTER]}

# Either the whole register or some of the fields is written. Name makes sure that it is the right one.
# Force is needed if the USB4 spec does not allow it, for example if the field is read only.
WRITE = {
    **COMMAND, "offset": int, "name": lab.OPTIONAL_STR, "values": [int],
    "fields": [{"name": str, "value": int}], "force": bool,
}
MAX_NAME = 100
MAX_VALUES = 16

# From the USB4 spec, tbtools does not have these.
COUNTERS = ("Received Counter Low", "Received Counter High", "Dropped Packets")

# How words in the names of the DROM entries and their fields are written.
WORDS = {
    "Pcie": "PCIe", "Usb3": "USB3", "Usb4": "USB4", "Usb": "USB", "Xhci": "xHCI", "Tmu": "TMU", "Pd": "PD",
    "Dptx": "DPTX", "Ascii": "ASCII", "Utf16": "UTF-16", "Num": "Number", "Id": "ID", "Lang": "Language",
    "Fw": "Firmware", "Hw": "Hardware", "Nrr": "Number of Records", "Mh": "MST Hub", "Mu": "MST Upstream",
}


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
    first, last = {"config": (0, 63), "drom": (0, 0)}.get(command["space"], (1, 63))
    if not first <= command["adapter"] <= last:
        raise ValueError("invalid adapter")
    if command["retimer"] is not None and (
            command["space"] != "sideband" or not 0 < command["retimer"] < 16):
        raise ValueError("invalid retimer")


def is_write(command):
    return isinstance(command, dict) and command.get("operation") == "write-register"


def check_write(command):
    """Raises ValueError if this is not something that can be written."""
    if not is_write(command) or not lab.matches(command, WRITE):
        raise ValueError("unexpected data")
    check({**{k: command[k] for k in COMMAND}, "operation": "registers"})
    if command["space"] == "counters":
        raise ValueError("counters cannot be written")
    if command["space"] == "drom":
        raise ValueError("DROM cannot be written")
    if not 0 <= command["offset"] < 0x2000 or len(command["name"] or "") > MAX_NAME:
        raise ValueError("invalid register")
    values, fields = command["values"], command["fields"]
    if bool(values) == bool(fields):
        raise ValueError("either the value or the fields are needed")
    if len(values) > (MAX_VALUES if command["space"] == "sideband" else 1) or len(fields) > 32:
        raise ValueError("too many values")
    if len({f["name"] for f in fields}) != len(fields) or any(len(f["name"]) > MAX_NAME for f in fields):
        raise ValueError("invalid fields")
    if not all(0 <= v < 1 << 32 for v in values + [f["value"] for f in fields]):
        raise ValueError("invalid value")


def describe_write(command):
    adapter = f" adapter {command['adapter']}" if command["adapter"] else ""
    retimer = f" retimer {command['retimer']}" if command["retimer"] else ""
    what = ", ".join(f"{f['name']} = {f['value']:#x}" for f in command["fields"])
    if command["values"]:
        what = " ".join(f"0x{v:08x}" for v in command["values"])
    space = f"{command['space']} " if command["space"] != "config" else ""
    if command["space"] == "path":
        space = f"HopID {command['offset'] // 2} "  # The names are the same in all of them
    return (f"Write {space}{command['name'] or hex(command['offset'])} of "
            f"{command['device']}{adapter}{retimer}: {what}")


def write(router, command):
    """Writes the register. The fields that are not given are kept as they are in the hardware."""
    adapter = router.adapter(command["adapter"]) if command["adapter"] else None
    if command["space"] == "path":
        found, function = adapter.path_registers, adapter.write_path
    elif command["space"] == "sideband":
        if not adapter.has_sideband:
            raise ValueError("this adapter does not have sideband registers")
        sideband = adapter.sideband(command["retimer"])
        found, function = sideband.registers, sideband.write
    else:
        target = adapter or router
        found, function = target.registers, target.write
    register = next((r for r in found if r.offset == command["offset"]), None)
    if register is None or register.name != command["name"]:
        raise ValueError("the register is not there")
    value = command["values"] or {f["name"]: f["value"] for f in command["fields"]}
    with warnings.catch_warnings():
        # These are given before anything is written.
        warnings.simplefilter("ignore" if command["force"] else "error")
        try:
            function(command["offset"], value)
        except Warning as err:
            raise ValueError(f"not allowed by the USB4 spec: {err}") from None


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


def drom_name(name):
    """LaneAdapter and lane_adapter are both Lane Adapter."""
    words = re.findall(r"DisplayPort|[A-Z][a-z0-9]*|[a-z0-9]+", name)
    return " ".join(WORDS.get(w, w) for w in (w[0].upper() + w[1:] for w in words))


def drom_fields(values, prefix=""):
    import tbtools

    fields = []
    for key, value in values.items():
        name = prefix + drom_name(key)
        if isinstance(value, dict):
            fields += drom_fields(value, f"{name} ")
        elif isinstance(value, (list, tuple, bytes)):
            # The others are only the raw bytes.
            for i, v in enumerate(value, 1):
                if isinstance(v, dict):
                    fields += drom_fields(v, f"{prefix}{i}: ")
        elif isinstance(value, bool):
            fields.append({"name": name, "value": int(value), "text": "yes" if value else "no"})
        elif isinstance(value, int):
            text = tbtools.vendor_name(value) if key == "vendor" else None
            fields.append({"name": name, "value": value, "text": text})
        elif value is not None:
            fields.append({"name": name, "value": None, "text": str(value)})
    return fields


def read_drom(router):
    """Returns the header and the entries. The driver has read these already."""
    try:
        drom = router.read_drom()
    except FileNotFoundError:
        raise ValueError("the driver does not have DROM of this router") from None
    valid = {True: "valid", False: "not valid"}
    header = [
        {"name": "Version", "value": drom.version, "text": None},
        {"name": "Length", "value": drom.length, "text": None},
        {"name": "CRC32", "value": drom.crc32, "text": valid[drom.is_crc32_valid]},
    ]
    if drom.is_tb3_compatible:
        header += [
            # Too big for a number in the page.
            {"name": "UUID", "value": None, "text": f"{drom.uuid:016x}"},
            {"name": "CRC8", "value": drom.crc8, "text": valid[drom.is_crc8_valid]},
        ]
    found = [{"offset": 0, "name": "Header", "place": "Header", "values": list(drom.header), "fields": header}]
    for entry in drom.entries():
        fields = entry.fields()
        name = drom_name(entry.kind)
        if entry.kind in ("Unknown", "Generic"):
            name += " Entry"
        # Offsets are not the same in another router.
        if "adapter_num" in fields:
            name += f" {fields.pop('adapter_num')}"
        found.append({"offset": entry.offset, "name": name, "place": "Entry", "values": list(entry.bytes),
                      "fields": drom_fields(fields)})
    return found


def read(router, adapter, space, retimer=None):
    """Returns the registers as plain data."""
    if space == "drom":
        return read_drom(router)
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
    return find(tbtools, command)


def find(source, command):
    """Source is either tbtools or a saved state."""
    domain, route = command["device"].split("-")
    router = source.find_device(int(route, 16), int(domain))
    # Something else can be connected there now.
    if router is None or not router.is_router or router.unique_id != command["uuid"]:
        raise ValueError("the device is not there any more")
    return read(router, command["adapter"], command["space"], command["retimer"])


def from_contents(contents, command):
    """Returns registers from contents of a saved state."""
    check(command)
    try:
        import tbtools
    except ImportError:
        raise ValueError("the collector needs the Python module of tbtools for this") from None
    try:
        with states.parsing():
            return find(tbtools.State.parse(contents.decode()), command)
    except ValueError as err:
        if command["space"] == "sideband":
            raise ValueError("sideband registers were not saved") from err
        raise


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
        add(router, 0, "drom")
        try:
            adapters = router.adapters
        except OSError:
            adapters = []  # It did not answer when the state was saved
        for adapter in adapters:
            for space in ("config", "path", "counters"):
                add(router, adapter.number, space)
            if adapter.has_sideband:
                add(router, adapter.number, "sideband")
        for retimer in devices:
            if (retimer.kind == "retimer"
                    and (retimer.domain, retimer.route) == (router.domain, router.route)):
                add(router, retimer.adapter_number, "sideband", retimer.index)
    return found
