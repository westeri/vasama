# SPDX-License-Identifier: MIT
"""What should be connected to a host. Only the collector uses this."""

import collections

from . import checks, history, links

DEVICE = ("id", "uuid", "kind", "domain", "route", "name", "vendor_id", "device_id", "parent",
          "parent_adapter", "link")
# These come and go depending on what the hosts run, not on what is connected.
BY_SOFTWARE = "DMA"


def tunnels(host):
    """Returns how many tunnels there are of each kind.

    Any DP IN of the router can be used, so only the router matters. The kind of USB 3 tunnels depends
    on the version of tbtools.
    """
    return collections.Counter(
        ("USB 3" if t["kind"].startswith("USB") else t["kind"], t["src"].split(":")[0], t["dst"])
        for t in host["tunnels"] if t["kind"] != BY_SOFTWARE)


def create(host, time, who):
    """Returns what needs to be saved."""
    return {
        "time": time, "who": who, "devices": [{k: n[k] for k in DEVICE} for n in host["nodes"]],
        "tunnels": [[*key, count] for key, count in sorted(tunnels(host).items())],
    }


def describe(saved):
    """Returns what the page needs to know."""
    return {"time": saved["time"], "who": saved["who"], "devices": sum(1 for d in saved["devices"] if d["route"]),
            "tunnels": sum(t[-1] for t in saved["tunnels"])}


def problems(name, saved, host):
    """Returns findings of what is missing or slower than expected. More than expected is fine."""
    def add(message, node, domain, route, adapter=None):
        found.append({**checks.finding("warning", message, domain, route, adapter), "host": name,
                      "node": node, "time": None})

    found = []
    now = {n["id"]: n for n in host["nodes"]}
    places = {n["uuid"]: n["id"] for n in host["nodes"] if n["uuid"] and n["kind"] == "router"}
    devices = {d["id"]: d for d in saved["devices"]}

    def is_there(d):
        # There is only one host router, and it is not always known by the same UUID.
        return d["id"] in now and (not d["route"] or now[d["id"]]["uuid"] == d["uuid"])

    missing = {i for i, d in devices.items() if not is_there(d)}
    # The ones behind these are missing because of them.
    top = {i for i in missing if devices[i]["parent"] not in missing}
    for i in sorted(top, key=lambda i: (devices[i]["domain"], devices[i]["route"])):
        d = devices[i]
        behind = [i]
        for parent in behind:
            behind += [k for k, other in devices.items() if other["parent"] == parent]
        text = history.title(d)
        count = len(behind) - 1
        if count:
            text += f" and {count} device{'s' if count > 1 else ''} behind it"
        text += " are missing" if count else " is missing"
        if d["kind"] == "router" and places.get(d["uuid"]):
            text += f", it is now {places[d['uuid']]}"
        elif i in now:
            text += f", {history.title(now[i])} is there instead"
        parent = devices.get(d["parent"])
        if parent:
            add(text, parent["id"], parent["domain"], parent["route"], d["parent_adapter"])
        else:
            add(text, i, d["domain"], d["route"])

    for i, d in devices.items():
        if i not in missing and links.is_slower(now[i]["link"], d["link"]):
            parent = devices.get(d["parent"], d)
            add(f"link of {history.title(d)} is {history.speed(now[i]['link'])}, expected {history.speed(d['link'])}",
                parent["id"], parent["domain"], parent["route"], d["parent_adapter"])

    # The tunnels are not known before everything has been read.
    if host["complete"] and not host["errors"]:
        there = tunnels(host)
        for kind, src, dst, count in saved["tunnels"]:
            if missing.isdisjoint((src, dst.split(":")[0])) and there[kind, src, dst] < count:
                n = now.get(src)
                if n:
                    add(f"{kind} tunnel from {src} to {dst} is missing", src, n["domain"], n["route"])
    return found
