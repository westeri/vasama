# SPDX-License-Identifier: MIT
"""Changes that can be made on a host over the network.

The collector and the agent both check these. Only what is here can be done.
"""

import contextlib
import re
import time

from . import counters, disks, lab, reboot, registers, streams, suspend, traces

COMMANDS = {
    "reset-port": {"operation": str, "device": str, "uuid": str, "adapter": int},
    "retrain": {"operation": str, "device": str, "uuid": str, "adapter": int, "speed": int},
    "set-lanes": {"operation": str, "device": str, "uuid": str, "adapter": int, "lanes": int},
    "margining": {
        "operation": str, "device": str, "uuid": str, "adapter": int,
        "retimer": lab.OPTIONAL_INT, "test": str,
    },
    "authorize": {"operation": str, "device": str, "uuid": str, "authorized": bool},
    "trace": {"operation": str, "enabled": bool},
    "count-packets": {"operation": str, "enabled": bool},
    "clear-counters": {"operation": str},
    "write-register": registers.WRITE,
    "test-data": streams.COMMAND,
    "read-disks": disks.COMMAND,
    "suspend": suspend.COMMAND,
    "reboot": reboot.COMMAND,
    "power-off": reboot.COMMAND,
}
# Limit is the largest one the receiver can measure, speed is generation of the link and ber is the
# bit error ratio the hardware used.
MARGIN = {
    "lane": int, "margin": str, "eye": lab.OPTIONAL_STR, "value": (int, float), "unit": str,
    "exceeds": bool, "limit": (int, float, type(None)), "speed": lab.OPTIONAL_INT,
    "ber": (int, float, type(None)),
}
RESULT = {"id": str, "done": bool, "message": str, "margins": [MARGIN]}
DATA_RESULT = {**RESULT, "data": [streams.DATA]}  # Only for the data test
SLEEP_RESULT = {**RESULT, "sleep": suspend.RESULT}  # Only for suspend
DISK_RESULT = {**RESULT, "disks": [disks.DISK]}  # Only for the disk test
MAX_MARGINS = 64

RESET_TIME = 1
LINK_TIME = 10  # For the link to come back after reset

# Generation of the link: bit in Supported and Current Link Speed, and value of Target Link Speed.
# The target allows the slower ones too.
SPEEDS = {2: (0x8, 0x8), 3: (0x4, 0xc), 4: (0x2, 0xe)}
LINK_UP = range(2, 7)  # Adapter State is one of the CL states, not CLd

# Software margining is slower. The agent does not wait for the result forever.
SOFTWARE_TIME = 25
HARDWARE_TRIES = 4  # If the result is not a real one
SOFTWARE_TRIES = 3
HAS_ERRORS = "has errors without any offset"


def check(command):
    """Raises ValueError if this is not one of the changes."""
    operation = command.get("operation") if isinstance(command, dict) else None
    if not isinstance(operation, str) or operation not in COMMANDS:
        raise ValueError("no such operation")
    if not lab.matches(command, COMMANDS[operation]):
        raise ValueError("unexpected data")
    if operation in ("trace", "count-packets", "clear-counters", "reboot", "power-off"):
        return
    if operation == "write-register":
        registers.check_write(command)
        return
    if operation == "test-data":
        streams.check(command)
        return
    if operation == "read-disks":
        disks.check(command)
        return
    if operation == "suspend":
        suspend.check(command)
        return
    if not re.fullmatch(r"[0-9]{1,3}-[0-9a-f]{1,16}", command["device"], flags=re.ASCII):
        raise ValueError("invalid device")
    if not command["uuid"] or len(command["uuid"]) > 64:
        raise ValueError("invalid UUID")
    if not 0 < command.get("adapter", 1) < 64:
        raise ValueError("invalid adapter")
    if command.get("retimer") is not None and not 0 < command["retimer"] < 16:
        raise ValueError("invalid retimer")
    if command.get("test", "voltage") not in ("voltage", "time"):
        raise ValueError("no such test")
    if command.get("speed", 2) not in SPEEDS:
        raise ValueError("no such speed")
    if command.get("lanes", 0) not in (0, 1, 2):
        raise ValueError("invalid lanes")


def is_trace(command):
    return isinstance(command, dict) and command.get("operation") == "trace"


def describe(command):
    if is_trace(command):
        return f"{'Start' if command['enabled'] else 'Stop'} tracing"
    if counters.is_command(command):
        return f"{'Start' if command['enabled'] else 'Stop'} counting packets"
    if counters.is_clear(command):
        return "Clear packet counters"
    if registers.is_write(command):
        return registers.describe_write(command)
    if streams.is_test(command):
        return streams.describe(command)
    if suspend.is_suspend(command):
        return suspend.describe(command)
    if disks.is_read(command):
        return f"Read disks for {command['seconds']} s"
    if reboot.is_reboot(command):
        return "Reboot"
    if reboot.is_power_off(command):
        return "Power off"
    if command["operation"] == "reset-port":
        return f"Reset {command['device']} port {command['adapter']}"
    if command["operation"] == "retrain":
        return f"Retrain {command['device']} port {command['adapter']} at Gen {command['speed']}"
    if command["operation"] == "set-lanes":
        what = ("Disable both lanes", "Disable lane 1", "Enable both lanes")[command["lanes"]]
        return f"{what} of {command['device']} port {command['adapter']}"
    if command["operation"] == "margining":
        retimer = f" retimer {command['retimer']}" if command["retimer"] else ""
        return f"{command['test'].capitalize()} margining of {command['device']} port {command['adapter']}{retimer}"
    return f"{'Authorize' if command['authorized'] else 'De-authorize'} {command['device']}"


def add_missing(margins):
    """Adds what the earlier agents do not send. This does not check anything."""
    for m in margins if isinstance(margins, list) else []:
        if isinstance(m, dict):
            m.update({k: None for k in ("limit", "speed", "ber") if k not in m})


def describe_margins(margins):
    """Returns the smallest margin of each lane."""
    lanes = {}
    for m in margins:
        if m["lane"] not in lanes or m["value"] < lanes[m["lane"]]["value"]:
            lanes[m["lane"]] = m
    return ", ".join(
        f"lane {lane}: {'> ' if m['exceeds'] else ''}{m['value']:.4g} {m['unit']}"
        for lane, m in sorted(lanes.items())
    )


def find_offset(margining, lane, steps, deadline):
    """Returns the largest offset that does not cause errors, None if there are always some."""
    def works(offset):
        margining.voltage_time_offset = offset
        # Some hosts have errors now and then even without any offset.
        for _ in range(SOFTWARE_TRIES):
            if time.monotonic() > deadline:
                raise ValueError("margining takes too long")
            if not margining.run().errors[lane]:
                return True
        return False

    if not works(0):
        return None
    if works(steps):
        return steps
    good, bad = 0, steps
    while bad - good > 1:
        middle = (good + bad) // 2
        if works(middle):
            good = middle
        else:
            bad = middle
    return good


def run_software(margining, test, lanes):
    """Finds the margins by moving the offset, software margining only counts the errors."""
    if margining.caps["extended_error_counter"]:
        # The counters that the kernel returns for these cannot be trusted.
        raise ValueError("extended error counters of software margining are not supported")
    if test == "time":
        steps, limit = margining.caps["time"]["steps"], margining.caps["time"]["max_offset"]
        sides, unit = ("left", "right"), "UI"
    else:
        steps, limit = margining.caps["voltage_steps"], margining.caps["max_voltage_offset"]
        sides, unit = ("low", "high"), "mV"
    if not steps:
        raise ValueError("margining is not supported")

    margining.mode = "software"
    margining.test = test
    # These are not there if they cannot be selected.
    if margining.margin is None:
        sides = (None,)
    eyes = (None,) if margining.eye is None else ("lower", "upper")
    deadline = time.monotonic() + SOFTWARE_TIME
    margins = []
    try:
        for lane in lanes:
            margining.lanes = lane
            for eye in eyes:
                if eye:
                    margining.eye = eye
                for side in sides:
                    if side:
                        margining.margin = side
                    offset = find_offset(margining, int(lane), steps, deadline)
                    if offset is None:
                        raise ValueError(f"lane {lane} {HAS_ERRORS}")
                    margins.append({
                        "lane": int(lane), "margin": side or "minimum", "eye": eye,
                        "value": offset * limit / steps, "unit": unit, "exceeds": offset == steps,
                        "limit": limit, "speed": None, "ber": None,
                    })
    except BaseException:
        # Do not leave the counters running.
        with contextlib.suppress(OSError):
            margining.error_counter = "stop"
            margining.run()
        raise
    return margins


def error_ratio(margining):
    """Returns the bit error ratio of hardware margining, None if it is not known."""
    level = margining.ber_level_contour
    lowest, highest = margining.caps["ber_level_contour"] or (None, None)
    if level is None and lowest == highest:
        level = lowest  # Cannot be selected
    if level is None:
        return None
    return float(f"{3 if level % 2 else 1}e{level // 2 - 12}")


def is_request(margins, margining, lane, steps, limit):
    """Returns True if the result of the lane is what was written there and not a real one.

    Some retimers do this now and then. It can look like the margin of one side is almost zero.
    """
    level = margining.ber_level_contour
    if level is None:
        level = (margining.caps["ber_level_contour"] or [0])[0]
    request = level << 5 | (margining.test == "time") << 3 | (7 if lane == "all" else int(lane))
    return len(margins) > 1 and all(
        round(m.value * steps / limit) == (request >> 8 if m.margin in ("low", "left") else request) & 0x7f
        for m in margins
    )


def run_hardware(margining, lane, steps, limit):
    """Returns margins of the lane, or both of them if it is all."""
    for _ in range(HARDWARE_TRIES):
        margins = [m for m in margining.run().margins if lane in ("all", str(m.lane))]
        if not any(is_request([m for m in margins if m.lane == n], margining, lane, steps, limit)
                   for n in {m.lane for m in margins}):
            return margins
    raise ValueError("the results are not real, the receiver returns what was written there")


def run_margining(device, command):
    """Runs margining of all the lanes that are in use, in hardware if it is supported."""
    adapter = device.adapter(command["adapter"])
    if not adapter.is_lane0:
        raise ValueError("this adapter is not a USB4 port")
    if not adapter.state.startswith("CL") or adapter.state == "CLd":
        raise ValueError("the link is not up")
    try:
        margining = adapter.margining(retimer=command["retimer"])
    except FileNotFoundError:
        raise ValueError("no margining, the kernel may not have it enabled") from None
    if command["test"] == "time":
        if not margining.caps["time"]:
            raise ValueError("time margining is not supported")
        if margining.caps["time"]["destructive"]:
            raise ValueError("time margining would cause errors on the link")

    lanes = used = ["0"]
    other = device.adapter(command["adapter"] + 1)
    if other.is_lane1 and other.state.startswith("CL") and other.state != "CLd":
        lanes.append("1")
    speed = link_speed(lane_fields(adapter))
    if not margining.caps["hardware"]:
        return [{**m, "speed": speed} for m in run_software(margining, command["test"], lanes)]
    if margining.caps["all_lanes"]:
        lanes = ["all"]
    margining.mode = "hardware"
    margining.test = command["test"]
    if command["test"] == "time":
        steps, limit = margining.caps["time"]["steps"], margining.caps["time"]["max_offset"]
    else:
        steps, limit = margining.caps["voltage_steps"], margining.caps["max_voltage_offset"]
    more = {"limit": limit, "speed": speed, "ber": error_ratio(margining)}
    margins = []
    for lane in lanes:
        margining.lanes = lane
        for m in run_hardware(margining, lane, steps, limit):
            if str(m.lane) not in used:
                continue  # All of them are there even if the lane is not used
            margins.append({**{k: getattr(m, k) for k in MARGIN if k not in more}, **more})
    return margins


def supported_speeds(value):
    return [speed for speed, (bit, _) in SPEEDS.items() if value & bit]


def target_speed(value):
    return next((speed for speed, (_, target) in SPEEDS.items() if value == target), None)


def reset_port(device, number, during=None):
    """Resets the port. The other function is called when it is in reset."""
    adapter = device.adapter(number)
    if not adapter.is_lane0:
        raise ValueError("this adapter is not a USB4 port")
    if adapter.is_upstream:
        raise ValueError("upstream port cannot be reset")
    try:
        adapter.write("PORT_CS_19", {"DPR": 1})
        time.sleep(RESET_TIME)
        if during:
            during()
    finally:
        # Never leave the port in reset.
        for left in reversed(range(5)):
            try:
                adapter.write("PORT_CS_19", {"DPR": 0})
                break
            except OSError:
                if not left:
                    raise
                time.sleep(0.2)


def lane_adapters(device, number):
    """Returns both lane adapters of the port."""
    lane0, lane1 = device.adapter(number), device.adapter(number + 1)
    if not lane0.is_lane0 or not lane1.is_lane1:
        raise ValueError("this adapter is not a USB4 port")
    if lane0.is_upstream:
        raise ValueError("this can only be done from the other end of the link")
    return lane0, lane1


def lane_fields(adapter):
    return adapter.register("LANE_ADP_CS_1", cached=False).fields()


def link_speed(fields):
    return (supported_speeds(fields["Current Link Speed"]) or [None])[0]


def wait_link(adapter):
    """Waits until the link is up again. Returns speed of it."""
    deadline = time.monotonic() + LINK_TIME
    while time.monotonic() < deadline:
        # The router can be busy with something else.
        with contextlib.suppress(OSError):
            fields = lane_fields(adapter)
            if fields["Adapter State"] in LINK_UP:
                return link_speed(fields)
        time.sleep(0.2)
    raise ValueError("the link did not come up again")


def set_target(adapters, speed):
    # Both have to be the same.
    for adapter in adapters:
        adapter.write("LANE_ADP_CS_1", {"Target Link Speed": SPEEDS[speed][1]})


def retrain(device, number, speed):
    """Initializes the link again so that the speed is not higher than what was given."""
    adapters = lane0, lane1 = lane_adapters(device, number)
    supported = lane0.register("LANE_ADP_CS_0").fields()["Supported Link Speeds"]
    if speed not in supported_speeds(supported):
        raise ValueError(f"Gen {speed} is not supported by this port")
    before = lane_fields(lane0)
    if before["Lane Disable"]:
        raise ValueError("the lanes are disabled")
    if speed == 4 and lane_fields(lane1)["Lane Disable"]:
        raise ValueError("Gen 4 needs both lanes")
    set_target(adapters, speed)
    reset_port(device, number)
    if before["Adapter State"] in LINK_UP:
        found = wait_link(lane0)
        # The other end can be slower, so the same speed as before is fine if nothing was changed.
        same = target_speed(before["Target Link Speed"]) == speed
        if found != speed and not (same and found == link_speed(before)):
            raise ValueError(f"the link is Gen {found} now, the other end or the cable may not "
                             f"support Gen {speed}")


def set_lanes(device, number, lanes):
    """Changes how many lanes are enabled. Lane 1 cannot be used without lane 0.

    Lane Disable can be changed only when the lanes are not bonded and the port is not initializing
    them. This is the case during reset, and when the lane is disabled already.
    """
    adapters = lane0, lane1 = lane_adapters(device, number)
    before = [lane_fields(a) for a in adapters]
    disabled = [not lanes, lanes < 2]
    if disabled == [bool(f["Lane Disable"]) for f in before]:
        return
    if lanes == 1 and target_speed(before[0]["Target Link Speed"]) == 4:
        # It does not work with one lane.
        set_target(adapters, 3)

    # Lane 0 must be enabled before lane 1, and disabled after it.
    for adapter, fields, disable in zip(adapters, before, disabled):
        if fields["Lane Disable"] and not disable:
            adapter.write("LANE_ADP_CS_1", {"LD": 0})

    def disable_lanes():
        for adapter, fields, disable in reversed(list(zip(adapters, before, disabled))):
            if disable and not fields["Lane Disable"]:
                adapter.write("LANE_ADP_CS_1", {"LD": 1})

    reset_port(device, number, disable_lanes)
    if lanes and before[0]["Adapter State"] in LINK_UP:
        wait_link(lane0)
    if disabled != [bool(lane_fields(a)["Lane Disable"]) for a in adapters]:
        raise ValueError("the lanes were changed by something else, most likely by the driver")


def run(command):
    """Makes the change on this host. Needs root. Returns the margins if there are any."""
    import tbtools

    check(command)
    if is_trace(command):
        traces.set_enabled(command["enabled"])
        return []
    if counters.is_clear(command):
        counters.clear()
        return []
    domain, route = command["device"].split("-")
    address = int(route, 16), int(domain)

    def find():
        device = tbtools.find_device(*address)
        # Something else can be connected there now.
        if device is None or not device.is_router or device.unique_id != command["uuid"]:
            raise ValueError("the device is not there any more")
        return device

    device = find()
    if registers.is_write(command):
        registers.write(device, command)
        return []
    if command["operation"] == "reset-port":
        reset_port(device, command["adapter"])
        return []
    if command["operation"] == "retrain":
        retrain(device, command["adapter"], command["speed"])
        return []
    if command["operation"] == "set-lanes":
        set_lanes(device, command["adapter"], command["lanes"])
        return []
    if command["operation"] == "margining":
        return run_margining(device, command)
    if device.route == 0:
        raise ValueError("host router is always authorized")
    device.authorize(command["authorized"])
    if find().authorized != command["authorized"]:
        raise ValueError("it did not change")
    return []
