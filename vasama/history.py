"""Finds out what has changed on the hosts."""

import collections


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
        plugged = {a["adapter"]: a["plugged"] for a in o["adapters"]}
        for a in n["adapters"]:
            if a["plugged"] is not None and a["plugged"] != bool(plugged.get(a["adapter"])):
                yield ("changed", title(n),
                       f"monitor {'connected to' if a['plugged'] else 'removed from'} adapter {a['adapter']}")


def tunnel_changes(old, new):
    # There can be many with the same ends.
    def tunnels(host):
        return collections.Counter((t["kind"], t["src"], t["dst"]) for t in host["tunnels"])

    old, new = tunnels(old), tunnels(new)
    for action, found in (("removed", old - new), ("added", new - old)):
        for kind, src, dst in found.elements():
            yield action, f"{kind} tunnel", f"{src} to {dst}"
