"""Changes that can be made on a host over the network.

The collector and the agent both check these. Only what is here can be done.
"""

import contextlib
import re
import time

from . import lab, traces

COMMANDS = {
    "reset-port": {"operation": str, "device": str, "uuid": str, "adapter": int},
    "margining": {
        "operation": str, "device": str, "uuid": str, "adapter": int,
        "retimer": lab.OPTIONAL_INT, "test": str,
    },
    "authorize": {"operation": str, "device": str, "uuid": str, "authorized": bool},
    "trace": {"operation": str, "enabled": bool},
}
MARGIN = {
    "lane": int, "margin": str, "eye": lab.OPTIONAL_STR, "value": (int, float), "unit": str,
    "exceeds": bool,
}
RESULT = {"id": str, "done": bool, "message": str, "margins": [MARGIN]}
MAX_MARGINS = 64

RESET_TIME = 1

# Software margining is slower. The agent does not wait for the result forever.
SOFTWARE_TIME = 25
SOFTWARE_TRIES = 3


def check(command):
    """Raises ValueError if this is not one of the changes."""
    operation = command.get("operation") if isinstance(command, dict) else None
    if not isinstance(operation, str) or operation not in COMMANDS:
        raise ValueError("no such operation")
    if not lab.matches(command, COMMANDS[operation]):
        raise ValueError("unexpected data")
    if operation == "trace":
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


def is_trace(command):
    return isinstance(command, dict) and command.get("operation") == "trace"


def describe(command):
    if is_trace(command):
        return f"{'Start' if command['enabled'] else 'Stop'} tracing"
    if command["operation"] == "reset-port":
        return f"Reset {command['device']} port {command['adapter']}"
    if command["operation"] == "margining":
        retimer = f" retimer {command['retimer']}" if command["retimer"] else ""
        return f"{command['test'].capitalize()} margining of {command['device']} port {command['adapter']}{retimer}"
    return f"{'Authorize' if command['authorized'] else 'De-authorize'} {command['device']}"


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
                        raise ValueError(f"lane {lane} has errors without any offset")
                    margins.append({
                        "lane": int(lane), "margin": side or "minimum", "eye": eye,
                        "value": offset * limit / steps, "unit": unit, "exceeds": offset == steps,
                    })
    except BaseException:
        # Do not leave the counters running.
        with contextlib.suppress(OSError):
            margining.error_counter = "stop"
            margining.run()
        raise
    return margins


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

    lanes = ["0"]
    other = device.adapter(command["adapter"] + 1)
    if other.is_lane1 and other.state.startswith("CL") and other.state != "CLd":
        lanes.append("1")
    if not margining.caps["hardware"]:
        return run_software(margining, command["test"], lanes)
    if margining.caps["all_lanes"]:
        lanes = ["all"]
    margining.mode = "hardware"
    margining.test = command["test"]
    margins = []
    for lane in lanes:
        margining.lanes = lane
        for m in margining.run().margins:
            if lane in ("all", str(m.lane)):
                margins.append({k: getattr(m, k) for k in MARGIN})
    return margins


def reset_port(device, number):
    adapter = device.adapter(number)
    if not adapter.is_lane0:
        raise ValueError("this adapter is not a USB4 port")
    if adapter.is_upstream:
        raise ValueError("upstream port cannot be reset")
    try:
        adapter.write("PORT_CS_19", {"DPR": 1})
        time.sleep(RESET_TIME)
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


def run(command):
    """Makes the change on this host. Needs root. Returns the margins if there are any."""
    import tbtools

    check(command)
    if is_trace(command):
        traces.set_enabled(command["enabled"])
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
    if command["operation"] == "reset-port":
        reset_port(device, command["adapter"])
        return []
    if command["operation"] == "margining":
        return run_margining(device, command)
    if device.route == 0:
        raise ValueError("host router is always authorized")
    device.authorize(command["authorized"])
    if find().authorized != command["authorized"]:
        raise ValueError("it did not change")
    return []
