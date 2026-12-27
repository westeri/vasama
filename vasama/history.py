"""Finds out what has changed on the hosts and keeps history of it."""

import collections
import json
import os

MAX_EVENTS = 1000
MAX_FILE = 4 << 20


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


def tunnel_changes(old, new):
    # There can be many with the same ends.
    def tunnels(host):
        return collections.Counter((t["kind"], t["src"], t["dst"]) for t in host["tunnels"])

    old, new = tunnels(old), tunnels(new)
    for action, found in (("removed", old - new), ("added", new - old)):
        for kind, src, dst in found.elements():
            yield action, f"{kind} tunnel", f"{src} to {dst}"


class History:
    """History in a file, one event on each line."""

    def __init__(self, path):
        self.path = path
        self.events = collections.deque(maxlen=MAX_EVENTS)
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    try:
                        self.events.append(json.loads(line))
                    except ValueError:
                        # Was not written completely.
                        pass
        except FileNotFoundError:
            pass
        # Always start with a complete line.
        self.write()

    def write(self):
        name = f"{self.path}.new"
        with open(name, "w", encoding="utf-8") as f:
            f.writelines(json.dumps(e) + "\n" for e in self.events)
        os.replace(name, self.path)

    def add(self, time, host, changes):
        events = [
            {"time": round(time, 1), "host": host, "action": action, "what": what, "details": details}
            for action, what, details in changes
        ]
        if not events:
            return
        self.events.extend(events)
        with open(self.path, "a", encoding="utf-8") as f:
            f.writelines(json.dumps(e) + "\n" for e in events)
            size = f.tell()
        if size > MAX_FILE:
            self.write()

    def last(self, count):
        """Returns last events, the newest first."""
        return list(reversed(self.events))[:count]
