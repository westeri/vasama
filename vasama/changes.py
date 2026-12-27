"""Changes that can be made on a host over the network.

The collector and the agent both check these. Only what is here can be done.
"""

import re
import time

from . import lab

COMMANDS = {
    "reset-port": {"operation": str, "device": str, "uuid": str, "adapter": int},
    "authorize": {"operation": str, "device": str, "uuid": str, "authorized": bool},
}
RESULT = {"id": str, "done": bool, "message": str}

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


def describe(command):
    if command["operation"] == "reset-port":
        return f"Reset {command['device']} port {command['adapter']}"
    return f"{'Authorize' if command['authorized'] else 'De-authorize'} {command['device']}"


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
    """Makes the change on this host. Needs root."""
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
        return
    if device.route == 0:
        raise ValueError("host router is always authorized")
    device.authorize(command["authorized"])
    if find().authorized != command["authorized"]:
        raise ValueError("it did not change")
