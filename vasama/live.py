# SPDX-License-Identifier: MIT
"""Finds problems from what the agents send all the time. Only the collector uses this.

The ones that are in the registers are found from the saved states, see checks.py.
"""

from . import checks, history

GUARD_BAND = 0.1  # The connection manager leaves this much of each link free
ROUNDING = 1.005  # Registers of USB 3 are not exact
# Beginning of what there is in the history, the problems from the states have something else.
BANDWIDTH, ACCESS = "Bandwidth of ", "Access to "


def add(node, kind, place, message, adapter=None):
    """Returns the finding, and what there is in the history of it."""
    return ({**checks.finding("error", message, place["domain"], place["route"], adapter), "node": place["id"], "time": None},
            (f"{kind}{history.title(node)}", message))


def numbers(tunnel):
    """The details are not checked when they come from the agent."""
    details = tunnel["details"] if isinstance(tunnel["details"], dict) else {}
    return {k: v for k, v in details.items() if isinstance(v, (int, float))}


def allocated(tunnel, is_down):
    """Returns Mb/s that are allocated to the tunnel away from the host and towards it."""
    details = numbers(tunnel)
    if "allocated_up" in details:
        found = details.get("allocated_down", 0), details["allocated_up"]
    elif "allocated" in details:
        found = details["allocated"], 0
    elif details.get("link_rate") and details.get("lanes"):
        # Encoding of DisplayPort is not sent through the tunnel.
        rate = details["link_rate"]
        found = rate * details["lanes"] * (128 / 132 if rate >= 10000 else 8 / 10), 0
    else:
        found = 0, 0
    return found if is_down else found[::-1]


def bandwidth(host):
    """The numbers are not in the messages because they change all the time. The page shows them."""
    nodes = {n["id"]: n for n in host["nodes"]}
    for device in host["nodes"]:
        link, parent = device["link"], nodes.get(device["parent"])
        if device["kind"] != "router" or not parent or not link or None in link.values():
            continue
        totals = [0, 0]
        for tunnel in host["tunnels"]:
            route = tunnel["route"]
            if device["id"] not in route or parent["id"] not in route:
                continue
            is_down = route.index(parent["id"]) < route.index(device["id"])
            totals = [a + b for a, b in zip(totals, allocated(tunnel, is_down))]
        # What the device receives goes away from the host.
        for side, total in zip(("rx", "tx"), totals):
            if total > link[f"{side}_speed"] * link[f"{side}_lanes"] * 1000 * (1 - GUARD_BAND) * ROUNDING:
                yield add(device, BANDWIDTH, parent, "More bandwidth of the link is allocated than there is without the guard band",
                          device["parent_adapter"])
                break
    for tunnel in host["tunnels"]:
        details, (source, _, adapter) = numbers(tunnel), tunnel["src"].partition(":")
        if (details.get("estimated") and source in nodes
                and details.get("requested", 0) > max(details["estimated"], details.get("allocated", 0))):
            yield add(nodes[source], BANDWIDTH, nodes[source],
                      f"The graphics driver asks for more bandwidth for {tunnel['dst']} than is available", int(adapter) if adapter.isdecimal() else None)


def access(host):
    nodes = {n["id"]: n for n in host["nodes"]}
    for error in host["errors"]:
        name, _, reason = error.partition(": ")
        # The others are about the whole host.
        node = nodes.get(name) or next(iter(nodes.values()), None)
        if node:
            yield add(node, ACCESS, node, f"Could not read: {reason if name in nodes else error}")


def find(host):
    """Returns the findings and what there is in the history of each."""
    return [*access(host), *bandwidth(host)]


def findings(host):
    return [{**f, "host": host["name"]} for f, _ in find(host)]


def events(host):
    return list(dict.fromkeys(event for _, event in find(host)))


def changes(known, lasting, host):
    """Returns events of what is gone and what is new. Lasting are the ones that have been there for a while."""
    now = events(host)
    # The bandwidth is not known if everything could not be read.
    kinds = (ACCESS,) if host["errors"] else (ACCESS, BANDWIDTH)
    gone = [e for e in known if e[0].startswith(kinds) and e not in now]
    return [("gone", *e) for e in gone], [("found", *e) for e in lasting if e not in known]
