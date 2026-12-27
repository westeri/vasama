"""Changes that can be made on a host over the network.

The collector and the agent both check these. Only what is here can be done.
"""

import re
import time

from . import lab

COMMANDS = {
    "reset-port": {"operation": str, "device": str, "uuid": str, "adapter": int},
    "margining": {
        "operation": str, "device": str, "uuid": str, "adapter": int,
        "retimer": lab.OPTIONAL_INT, "test": str,
    },
    "authorize": {"operation": str, "device": str, "uuid": str, "authorized": bool},
}
MARGIN = {
    "lane": int, "margin": str, "eye": lab.OPTIONAL_STR, "value": (int, float), "unit": str,
    "exceeds": bool,
}
RESULT = {"id": str, "done": bool, "message": str, "margins": [MARGIN]}
MAX_MARGINS = 64

RESET_TIME = 1


def check(command):
    """Raises ValueError if this is not one of the changes."""
    operation = command.get("operation") if isinstance(command, dict) else None
    if not isinstance(operation, str) or operation not in COMMANDS:
        raise ValueError("no such operation")
    if not lab.matches(command, COMMANDS[operation]):
        raise ValueError("unexpected data")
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


def describe(command):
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


def run_margining(device, command):
    """Runs hardware margining of all the lanes that are in use.

    Software margining is not supported.
    """
    adapter = device.adapter(command["adapter"])
    if not adapter.is_lane0:
        raise ValueError("this adapter is not a USB4 port")
    if not adapter.state.startswith("CL") or adapter.state == "CLd":
        raise ValueError("the link is not up")
    try:
        margining = adapter.margining(retimer=command["retimer"])
    except FileNotFoundError:
        raise ValueError("no margining, the kernel may not have it enabled") from None
    if not margining.caps["hardware"]:
        raise ValueError("this one supports only software margining")
    if command["test"] == "time":
        if not margining.caps["time"]:
            raise ValueError("time margining is not supported")
        if margining.caps["time"]["destructive"]:
            raise ValueError("time margining would cause errors on the link")

    if margining.caps["all_lanes"]:
        lanes = ["all"]
    else:
        lanes = ["0"]
        other = device.adapter(command["adapter"] + 1)
        if other.is_lane1 and other.state.startswith("CL") and other.state != "CLd":
            lanes.append("1")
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
