# SPDX-License-Identifier: MIT
"""Finds out what has changed on the hosts."""

import collections

from . import lab, names


def is_same(old, new):
    """Returns True if there is no need to save the new one too.

    States of the links, bandwidth and so on change all the time.
    """
    def contents(host):
        nodes = [
            {**{k: n[k] for k in ("id", "uuid", "link", "authorized", "nvm_version", "retimers", "tmu")},
             "plugged": [a["adapter"] for a in n["adapters"] if a["plugged"]],
             "lanes": [(p["adapter"], p["lanes"], p["target_speed"], p["credits"], p["cl_states"]) for p in n["ports"]]}
            for n in host["nodes"]
        ]
        return host["buses"], nodes, sorted((t["kind"], t["src"], t["dst"]) for t in host["tunnels"])

    return contents(old) == contents(new)


def is_same_state(old, new):
    """Returns True if the state that was saved with the old one tells about the new one too.

    The state is not read again when only the PCIe and USB devices change.
    """
    def boot(host):
        return host["buses"] and host["buses"]["boot"]

    return boot(old) == boot(new) and is_same({**old, "buses": None}, {**new, "buses": None})


def title(node):
    name = node["name"] or f"{node['vendor_id']:04x}:{node['device_id']:04x}"
    return f"{name} ({node['id']})"


def side(speed, lanes):
    return f"{speed} Gb/s x{lanes}"


def speed(link):
    if not link:
        return "unknown speed"
    rx = side(link["rx_speed"], link["rx_lanes"])
    tx = side(link["tx_speed"], link["tx_lanes"])
    return rx if rx == tx else f"RX {rx}, TX {tx}"


def lost_credits(port):
    """Returns how many credits are used by nothing. This is a bug in the kernel."""
    found = port["credits"]
    return lab.used_credits(found) if found and not found["paths"] else 0


def keep_registers(old, new):
    """Returns the new one with ports and adapters of the old one if it does not have them.

    An agent that was just started sends the devices first, before it has read the registers.
    """
    known = {(n["id"], n["uuid"]): n for n in old["nodes"]}
    nodes = []
    for n in new["nodes"]:
        o = known.get((n["id"], n["uuid"]), n)
        nodes.append({**n, "ports": n["ports"] or o["ports"], "adapters": n["adapters"] or o["adapters"]})
    return {**new, "nodes": nodes}


def device_changes(old, new):
    old = {(n["id"], n["uuid"]): n for n in old["nodes"]}
    new = {(n["id"], n["uuid"]): n for n in new["nodes"]}
    # The ones behind the others first.
    for key in reversed(old):
        if key not in new:
            yield "removed", title(old[key]), ""
    for key, n in new.items():
        if key not in old:
            yield "added", title(n), speed(n["link"]) if n["route"] else ""
            continue
        o = old[key]
        if o["link"] and n["link"] and speed(o["link"]) != speed(n["link"]):
            yield "changed", title(n), f"link {speed(o['link'])} to {speed(n['link'])}"
        if o["authorized"] != n["authorized"] and n["authorized"] is not None:
            yield "changed", title(n), "authorized" if n["authorized"] else "deauthorized"
        if o["nvm_version"] != n["nvm_version"] and o["nvm_version"] and n["nvm_version"]:
            yield "changed", title(n), f"NVM {o['nvm_version']} to {n['nvm_version']}"
        lanes = {p["adapter"]: p["lanes"] for p in o["ports"]}
        for p in n["ports"]:
            if None not in (p["lanes"], lanes.get(p["adapter"])) and p["lanes"] != lanes[p["adapter"]]:
                what = ("both lanes disabled", "lane 1 disabled", "both lanes enabled")[p["lanes"]]
                yield "changed", title(n), f"port {p['adapter']} {what}"
        lost = {p["adapter"]: lost_credits(p) for p in o["ports"]}
        for p in n["ports"]:
            count = lost_credits(p)
            if count and count != lost.get(p["adapter"]):
                yield "changed", title(n), f"port {p['adapter']} has {count} credits in use without any paths"
        plugged = {a["adapter"]: a["plugged"] for a in o["adapters"]}
        for a in n["adapters"]:
            if a["plugged"] is not None and a["plugged"] != bool(plugged.get(a["adapter"])):
                yield ("changed", title(n),
                       f"monitor {'connected to' if a['plugged'] else 'removed from'} adapter {a['adapter']}")


def bus_changes(old, new):
    """The ones behind another device that came or went at the same time are only counted."""
    old, new = old["buses"], new["buses"]
    # The devices can have other numbers after the host has been booted.
    if not old or not new or old["boot"] != new["boot"]:
        return

    def devices(buses):
        return {(d["id"], d["vendor_id"], d["device_id"]): d for d in buses["pci"] + buses["usb"]}

    old, new = devices(old), devices(new)
    for action, found, others in (("removed", old, new), ("added", new, old)):
        found = {d["id"]: d for key, d in found.items() if key not in others}
        behind = collections.Counter()
        for d in found.values():
            top = d
            while top["parent"] in found:
                top = found[top["parent"]]
            behind[top["id"]] += 1
        for name, count in behind.items():
            d = found[name]
            is_pci = "class" in d
            title = names.class_name(d["class"]) if is_pci else names.usb_name(d)
            more = f"{count - 1} more behind it" if count > 1 else ""
            yield action, f"{title} ({name})", ", ".join(filter(None, ("PCIe" if is_pci else "USB", more)))


def tunnel_changes(old, new):
    # There can be many with the same ends.
    def tunnels(host):
        return collections.Counter((t["kind"], t["src"], t["dst"]) for t in host["tunnels"])

    old, new = tunnels(old), tunnels(new)
    for action, found in (("removed", old - new), ("added", new - old)):
        for kind, src, dst in found.elements():
            yield action, f"{kind} tunnel", f"{src} to {dst}"
