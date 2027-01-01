# SPDX-License-Identifier: MIT
"""Finds the links from the topology, and what can be done with them."""


class Refused(Exception):
    """This cannot be done now."""


def find_node(host, name):
    return next((n for n in host["nodes"] if n["id"] == name), None)


def port_name(host, node, adapter):
    return f"{host} {node} port {adapter}"


def links(data):
    """Returns all the links between the routers and the hosts.

    Ends are the ports, adapter is None if it is not known. Peers are how the hosts see each other,
    there is only one if the link comes back to the same port.
    """
    hosts = {h["name"]: h for h in data["hosts"]}
    pairs, single = [], set()
    for ends in data["connections"]:
        if len(ends) == 2:
            pairs.append(sorted(((hosts[e["host"]], find_node(hosts[e["host"]], e["node"])) for e in ends),
                                key=lambda p: (p[0]["name"], p[1]["parent"] or "", p[1]["parent_adapter"] or 0)))
        else:
            single.update((e["host"], e["node"]) for e in ends)
    connected = {(h["name"], n["id"]) for pair in pairs for h, n in pair}

    def end(host, node, adapter):
        return {"host": host["name"], "node": node, "adapter": adapter}

    def peer(host, node):
        return {"host": host["name"], "device": node["id"], "uuid": node["uuid"],
                "name": port_name(host["name"], node["parent"], node["parent_adapter"])}

    found = []
    for h in data["hosts"]:
        for n in h["nodes"]:
            if not n["parent"] or (h["name"], n["id"]) in connected:
                continue
            upstream = next((p["adapter"] for p in n["ports"] if p["upstream"]), None)
            loop = (h["name"], n["id"]) in single and n.get("peer", {}).get("host") == h["name"]
            found.append({
                "name": f"{port_name(h['name'], n['parent'], n['parent_adapter'])} – {n['id']}",
                "ends": [end(h, n["parent"], n["parent_adapter"]), end(h, n["id"], upstream)],
                "peers": [peer(h, n)] if loop else [], "device": peer(h, n), "link": n["link"],
            })
    for pair in pairs:
        found.append({
            "name": " – ".join(port_name(h["name"], n["parent"], n["parent_adapter"]) for h, n in pair),
            "ends": [end(h, n["parent"], n["parent_adapter"]) for h, n in pair],
            "peers": [peer(h, n) for h, n in pair], "device": peer(*pair[0]), "link": pair[0][1]["link"],
        })
    return found


def find_link(data, host, device, adapter=None):
    """Returns the link of a port, or the one that connects the device if there is no adapter."""
    if not any(h["name"] == host for h in data["hosts"]):
        raise Refused(f"there is no host called {host}")
    for link in links(data):
        if adapter is None:
            devices = link["peers"] or [link["device"]]
            if any((d["host"], d["device"]) == (host, device) for d in devices):
                return link
        elif any((e["host"], e["node"], e["adapter"]) == (host, device, adapter) for e in link["ends"]):
            return link
    raise Refused(f"there is no link in {device}" + ("" if adapter is None else f" port {adapter}"))


def link_keys(data):
    """Returns what tells the links apart, also when another device is connected to the same port."""
    return {(link["name"], link["device"]["uuid"]) for link in links(data)}


def closest(data, others):
    """Returns the ports of the links that are not any of the others and closest to the hosts.

    The links behind these come and go with them.
    """
    found = [link for link in links(data) if (link["name"], link["device"]["uuid"]) not in others]
    behind_these = {(d["host"], d["device"]) for link in found for d in link["peers"] or [link["device"]]}
    ends = [link["ends"][0] for link in found]
    return sorted((e for e in ends if (e["host"], e["node"]) not in behind_these),
                  key=lambda e: (e["host"], e["node"], e["adapter"] or 0))


def at_other_end(data, link, side, retimer):
    """Returns True if the retimer is the one that the other host has too.

    Both hosts see all the retimers between them. The ones that are closer belong to each.
    """
    if len(link["peers"]) < 2:
        return False
    hosts = {h["name"]: h for h in data["hosts"]}

    def retimers(e):
        node = find_node(hosts[e["host"]], e["node"])
        return [r for r in node["retimers"] if r["adapter"] == e["adapter"]] if node else []

    ours, theirs = retimers(link["ends"][side]), retimers(link["ends"][1 - side])
    # One of the hosts may not see all of them.
    same = max(r["index"] for r in ours + theirs) + 1 - retimer["index"]
    return same < retimer["index"] and any(
        (r["index"], r["vendor_id"], r["device_id"]) == (same, retimer["vendor_id"], retimer["device_id"])
        for r in theirs)


def receivers(data, link):
    """Returns the receivers that can be measured in the order they are on the link."""
    hosts = {h["name"]: h for h in data["hosts"]}
    found = []
    for side, e in enumerate(link["ends"]):
        host = hosts[e["host"]]
        node = find_node(host, e["node"])
        if not host["changeable"] or e["adapter"] is None or not node or not node["uuid"]:
            continue
        port = next((p for p in node["ports"] if p["adapter"] == e["adapter"]), None)
        if port and port["margining"] is False:
            continue
        # What each of them can measure, None if it is not known.
        margins = {None: port and port["margins"],
                   **{r["index"]: r["margins"] for r in sorted(node["retimers"], key=lambda r: r["index"])
                      if r["adapter"] == e["adapter"] and not at_other_end(data, link, side, r)}}
        own = [{"host": e["host"], "device": e["node"], "uuid": node["uuid"], "adapter": e["adapter"],
                "retimer": retimer, "supports": supported, "name": port_name(e["host"], e["node"], e["adapter"])
                + (f" retimer {retimer}" if retimer else "")} for retimer, supported in margins.items()
               if supported != []]
        found += own if side == 0 else own[::-1]
    return found


def near_end(data, link):
    """Returns host, router and port that is closer to the host, None if it cannot be changed.

    This needs a USB4 port. If the firmware manages the links it does not know about the changes.
    """
    hosts = {h["name"]: h for h in data["hosts"]}
    for e in link["ends"]:
        host = hosts[e["host"]]
        node = find_node(host, e["node"])
        port = node and next((p for p in node["ports"] if p["adapter"] == e["adapter"]), None)
        if (host["changeable"] and port and node["uuid"] and node["usb4_version"]
                and not node["firmware_cm"] and not port["upstream"]):
            return e["host"], node, port
    return None


def training(data, link):
    """Returns host and command that trains the link again, None if it is not possible."""
    found = near_end(data, link)
    if not found or not found[2]["speeds"]:
        return None
    host, node, port = found
    return host, {"operation": "retrain", "device": node["id"], "uuid": node["uuid"],
                  "adapter": port["adapter"], "speed": port["target_speed"] or max(port["speeds"])}


def behind(data, link):
    """Returns the devices that are disconnected when the link is, what to call them and their links."""
    hosts = {h["name"]: h for h in data["hosts"] if h["online"]}
    found = {}
    for d in link["peers"] or [link["device"]]:
        nodes = hosts[d["host"]]["nodes"] if d["host"] in hosts else []
        names = [d["device"]]
        # The list grows when there are more behind these.
        for name in names:
            names += [n["id"] for n in nodes if n["parent"] == name]
        found.update({(d["host"], n["id"], n["uuid"]): {"name": f"{d['host']} {n['id']}", "link": n["link"]}
                      for n in nodes if n["id"] in names})
    return found


def around(data, names, same_boot=True):
    """Returns everything that is connected to the hosts the same way as behind().

    The other hosts see these too, so what they have of them is included. UUIDs of the hosts are
    left out if these are not from the same boot, some of them have a new one after each.
    """
    def uuid(n):
        return n["uuid"] if same_boot or n["route"] and n["kind"] != "xdomain" else None

    hosts = {h["name"]: h for h in data["hosts"] if h["online"]}
    seen = {(e["host"], e["node"]) for ends in data["connections"] if any(e["host"] in names for e in ends)
            for e in ends}
    return {(name, n["id"], uuid(n)): {"name": f"{name} {n['id']}", "title": n["name"], "link": n["link"]}
            for name, h in hosts.items() for n in h["nodes"] if name in names or (name, n["id"]) in seen}


def compare(found, expected, before=()):
    """Returns how what is connected is different from what it should be, these are from around().

    The same place can have another device, so their names are told too.
    """
    def name(device):
        return f"{device['name']} ({device['title']})" if device["title"] else device["name"]

    by_name = sorted(expected.items(), key=lambda e: e[1]["name"])
    return [
        *(f"{name(d)} is {'still ' if key in before else ''}there"
          for key, d in sorted(found.items(), key=lambda e: e[1]["name"]) if key not in expected),
        *(f"{name(d)} is not there" for key, d in by_name if key not in found),
        *(f"link of {name(d)} is slower than before" for key, d in by_name
          if key in found and is_slower(found[key]["link"], d["link"])),
    ]


def is_slower(link, before):
    """Lanes can be moved from one direction to the other, that does not make it slower."""
    if not link or not before or None in link.values() or None in before.values():
        return False
    return any(link[k] < before[k] for k in ("rx_speed", "tx_speed")) or (
        link["rx_lanes"] + link["tx_lanes"] < before["rx_lanes"] + before["tx_lanes"])


def link_speed(link):
    """Returns bits in a second, None if it is not the same to both directions."""
    if not link or None in link.values():
        return None
    rx, tx = (link[f"{side}_speed"] * link[f"{side}_lanes"] for side in ("rx", "tx"))
    return rx * 1e9 if rx == tx else None
