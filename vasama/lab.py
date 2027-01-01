# SPDX-License-Identifier: MIT
"""Combines topologies of the hosts.

This does not need tbtools so it can be used on a system without it.
"""

import hashlib
import json
import math
import pathlib

VERSION = 3

# These tell that it is not known if the change was done, the first one comes from the agent.
NO_ANSWER, NO_RESULT = "no answer", "no result, it may have been done"

# What a host sends. The page depends on these so check them before use. None as a type means that
# anything goes, and a tuple is a list of alternatives.
OPTIONAL_STR = (str, type(None))
OPTIONAL_INT = (int, type(None))
SPEED = (int, float, type(None))
LINK = {"mode": OPTIONAL_STR, "rx_speed": SPEED, "rx_lanes": OPTIONAL_INT, "tx_speed": SPEED, "tx_lanes": OPTIONAL_INT}
# Speeds are generations of the link that the port supports, target is the highest one it tries to
# use. Lanes is how many of them are enabled. These are not known for all routers.
# CL states are the low power states of the link. The ones that are enabled are used when it is idle.
# Margining tells if the kernel has it for the port, and margins which ones the receiver can measure
# without errors on the link. None if these are not known.
# Paths is how many of them enter the router through the port, each needs credits.
CREDITS = {"pools": [{"name": str, "used": int, "total": int}], "shared": int, "paths": int}
CL_STATES = {"supported": [str], "enabled": [str]}
PORT = {
    "adapter": int, "state": None, "upstream": bool, "route": OPTIONAL_INT, "speeds": [int],
    "target_speed": OPTIONAL_INT, "lanes": OPTIONAL_INT, "credits": (CREDITS, type(None)),
    "cl_states": (CL_STATES, type(None)), "margining": (bool, type(None)), "margins": ([str], type(None)),
}
# Plugged tells if there is a monitor, it is only known for DP OUT.
# Errors are how many packets were dropped. Only the lane adapters have all of them.
ERRORS = {"hec": OPTIONAL_INT, "hopid": OPTIONAL_INT, "ecc": OPTIONAL_INT}
ADAPTER = {
    "adapter": int, "kind": OPTIONAL_STR, "state": OPTIONAL_STR, "plugged": (bool, type(None)),
    "errors": (ERRORS, type(None)),
}
RETIMER = {
    "id": str, "adapter": int, "index": int, "vendor_id": int, "device_id": int,
    "vendor": OPTIONAL_STR, "nvm_version": OPTIONAL_STR, "margins": ([str], type(None)),
}
NODE = {
    "id": str, "kind": str, "domain": int, "route": int, "uuid": OPTIONAL_STR,
    "vendor_id": int, "device_id": int, "vendor": OPTIONAL_STR, "name": OPTIONAL_STR,
    "generation": None, "usb4_version": None, "nvm_version": OPTIONAL_STR, "authorized": None,
    "link": (LINK, type(None)), "ports": [PORT], "adapters": [ADAPTER], "parent": OPTIONAL_STR,
    "parent_adapter": OPTIONAL_INT, "retimers": [RETIMER], "firmware_cm": (bool, type(None)),
    "tmu": OPTIONAL_STR,
}
# Flow control is of the buffers where the packets come in: none, dedicated or shared. It and the
# credits are only known for the lane adapters.
HOP = {
    "router": str, "in_adapter": int, "in_hop": int, "out_adapter": int, "out_hop": int,
    "credits": OPTIONAL_INT, "flow_control": OPTIONAL_STR, "priority": OPTIONAL_INT, "weight": OPTIONAL_INT,
    # Packets that have come in and the ones that did not fit to the buffers, None if they are not counted.
    "received": OPTIONAL_INT, "dropped": OPTIONAL_INT,
}
TUNNEL = {
    "kind": str, "src": str, "dst": str, "route": [str], "details": None,
    "paths": [{"name": str, "hops": [HOP]}],
}
# PCI and USB devices. Parent of the first USB hub is the controller. USB4 is the host controller that
# the device needs because it is behind a tunnel.
PCI_DEVICE = {
    "id": str, "parent": OPTIONAL_STR, "class": int, "vendor_id": int, "device_id": int,
    "driver": OPTIONAL_STR, "usb4": OPTIONAL_STR,
}
USB_DEVICE = {
    "id": str, "parent": str, "root": bool, "vendor_id": int, "device_id": int, "vendor": OPTIONAL_STR,
    "name": OPTIONAL_STR, "drivers": [str], "usb4": OPTIONAL_STR,
}
# The numbers are different after each boot.
BUSES = {"boot": OPTIONAL_STR, "pci": [PCI_DEVICE], "usb": [USB_DEVICE]}
# Details tell the reason if it is not possible.
HIBERNATION = {"possible": bool, "details": str}
# Mode is None if the monitor is connected but not on.
DISPLAY = {"card": str, "connector": str, "monitor": OPTIONAL_STR, "mode": OPTIONAL_STR}
# Kernel is the release, it can be the same after the kernel is built again but the build is not.
HOST = {
    "name": str, "complete": bool, "kernel": OPTIONAL_STR, "build": OPTIONAL_STR, "time": None,
    "errors": [str], "nodes": [NODE], "tunnels": [TUNNEL],
    "buses": (BUSES, type(None)), "hibernation": (HIBERNATION, type(None)),
    "displays": ([DISPLAY], type(None)),
}


def matches(data, schema):
    if schema is None:
        return True
    if isinstance(schema, tuple):
        return any(matches(data, s) for s in schema)
    if isinstance(schema, list):
        return isinstance(data, list) and all(matches(d, schema[0]) for d in data)
    if isinstance(schema, dict):
        return (
            isinstance(data, dict)
            and data.keys() == schema.keys()
            and all(matches(data[k], s) for k, s in schema.items())
        )
    # True and False are integers too.
    return isinstance(data, schema) and (schema is bool or not isinstance(data, bool))


# What the agent consists of. The rest is only for the collector.
AGENT = ("agent", "buses", "changes", "counters", "disks", "displays", "kernellog", "lab", "power", "reboot", "registers",
         "states", "streams", "suspend", "topology", "traces")


def agent_version():
    """Returns version of the agent that is in this directory."""
    found = hashlib.sha256()
    for name in AGENT:
        found.update(pathlib.Path(__file__).with_name(f"{name}.py").read_bytes())
    return found.hexdigest()[:8]


# The agent sends these with the topology if they are true. They are not saved with it.
FLAGS = ("tracing", "counting")

# Asks the agent to read the topology again. There may not be an event when states change.
REFRESH = {"operation": "refresh"}


# What the earlier agents do not send.
MISSING = {
    "ports": {"speeds": [], "target_speed": None, "lanes": None, "credits": None, "cl_states": None,
              "margining": None, "margins": None},
    "retimers": {"margins": None},
    "adapters": {"plugged": None, "errors": None},
}


def loads(data):
    """Reads JSON from the network. Python takes numbers that the browsers do not."""
    def invalid(text):
        raise ValueError(f"invalid number {text}")

    def number(text):
        value = float(text)
        return value if math.isfinite(value) else invalid(text)

    return json.loads(data, parse_constant=invalid, parse_float=number)


def add_missing(host):
    """Makes data from an earlier agent look like the current one. This does not check anything."""
    if isinstance(host, dict):
        host.setdefault("build", None)
        host.setdefault("buses", None)
        host.setdefault("hibernation", None)
        host.setdefault("displays", None)
    nodes = host.get("nodes") if isinstance(host, dict) else None
    for n in nodes if isinstance(nodes, list) else []:
        if isinstance(n, dict):
            n.setdefault("firmware_cm", None)
            n.setdefault("tmu", None)
        for key, values in MISSING.items():
            found = n.get(key) if isinstance(n, dict) else None
            for data in found if isinstance(found, list) else []:
                if isinstance(data, dict):
                    data.update({k: v for k, v in values.items() if k not in data})
    tunnels = host.get("tunnels") if isinstance(host, dict) else None
    for hop in find_hops(tunnels):
        for name in "credits", "flow_control", "priority", "weight", "received", "dropped":
            hop.setdefault(name, None)


def find_hops(tunnels):
    """Yields all the hops. The data can be anything."""
    def items(data, key):
        found = data.get(key) if isinstance(data, dict) else None
        return found if isinstance(found, list) else []

    for tunnel in tunnels if isinstance(tunnels, list) else []:
        for path in items(tunnel, "paths"):
            yield from (h for h in items(path, "hops") if isinstance(h, dict))


def used_credits(credits):
    """Returns how many credits the paths have.

    The kernel takes the reserved pools from the common one, so they are counted as used there even
    if nothing has allocated them.
    """
    return sum(p["used"] if p["name"] == "common" else p["used"] - p["total"] for p in credits["pools"])


def check_host(host):
    """Raises ValueError if the data from a host is not what is expected."""
    if not matches(host, HOST):
        raise ValueError("unexpected data")
    ids = [n["id"] for n in host["nodes"]]
    if len(ids) != len(set(ids)):
        raise ValueError("the same device is there more than once")
    for n in host["nodes"]:
        # The route gets shorter towards the host router so there cannot be loops.
        parent = next((p for p in host["nodes"] if p["id"] == n["parent"]), None)
        if parent and parent["route"] >= n["route"]:
            raise ValueError("invalid parent")
        if any(p["lanes"] not in (None, 0, 1, 2) for p in n["ports"]):
            raise ValueError("invalid lanes")
    if host["buses"]:
        check_buses(host["buses"])


def check_buses(buses):
    """Raises ValueError if the devices are not a tree."""
    devices = buses["pci"] + buses["usb"]
    parents = {d["id"]: d["parent"] for d in devices}
    if len(parents) != len(devices):
        raise ValueError("the same device is there more than once")
    good = set()
    for name in parents:
        seen = []
        while name in parents and name not in good:
            if name in seen:
                raise ValueError("invalid parent")
            seen.append(name)
            name = parents[name]
        good.update(seen)


def connections(hosts):
    """Finds the hosts that are connected to each other.

    The other host is seen as an XDomain that has the UUID of its host router.
    """
    owners = {}
    for h in hosts:
        for n in h["nodes"]:
            if n["kind"] == "router" and n["route"] == 0 and n["uuid"]:
                owners[n["uuid"]] = (h, n)

    found = {}
    for h in hosts:
        for n in h["nodes"]:
            if n["kind"] != "xdomain" or n["uuid"] not in owners:
                continue
            if not any(p["id"] == n["parent"] for p in h["nodes"]):
                continue  # The host has not told everything yet
            peer_host, peer_router = owners[n["uuid"]]
            # Our domain is identified by its host router too.
            local = next(
                (
                    r
                    for r in h["nodes"]
                    if r["kind"] == "router" and r["route"] == 0 and r["domain"] == n["domain"]
                ),
                None,
            )
            if local is None:
                continue
            key = frozenset((n["uuid"], local["uuid"]))
            end = {"host": h["name"], "node": n["id"], "uuid": n["uuid"]}
            found.setdefault(key, []).append(end)
            n["peer"] = {"host": peer_host["name"], "node": peer_router["id"]}
    connections = []
    for key, ends in found.items():
        # Two cables to a host that does not see us look the same as a cable back to the host itself.
        seen = {(e["host"], e["uuid"]) for e in ends}
        parts = [ends] if len(seen) == len(key) else [[e] for e in ends]
        connections += [[{"host": e["host"], "node": e["node"]} for e in part] for part in parts]
    return connections


def combine(hosts):
    """Returns topology of all the hosts."""
    return {"version": VERSION, "connections": connections(hosts), "hosts": hosts}
