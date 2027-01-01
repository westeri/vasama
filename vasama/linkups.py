# SPDX-License-Identifier: MIT
"""How the links have come up, from the history. Only the collector uses this."""

import bisect
import re
import statistics

DEVICE = re.compile(r"(.*) \(([0-9]+)-([0-9a-f]+)\)")
SWITCH = re.compile(r"Connect port (.+) of (.+)|Disconnect (.+)")
SPEED = re.compile(r"(\d+) Gb/s x(\d+)")
COME_UP = 30  # Seconds after something was done
GO_DOWN = 30  # It can take this long until the driver knows that the switch was disconnected
BONDED = 10  # The lanes can be bonded after the link came up
DROPPED = 8  # It takes longer to connect the cable again by hand
DISTURBED = 10  # The link can go down this much later
LATEST = 30  # Shown one by one


def parent_of(route):
    """Returns route of the parent and adapter that the device is connected to."""
    shift = (route.bit_length() - 1) // 8 * 8
    return route & (1 << shift) - 1, route >> shift


def find_place(host, what):
    """Returns host, router and adapter where the device is connected, None if this is not such a device."""
    device = DEVICE.fullmatch(what)
    if not device or not int(device[3], 16):
        return None
    parent, adapter = parent_of(int(device[3], 16))
    return host, f"{device[2]}-{parent:x}", adapter


def rank(speed):
    """Both directions together, so that the asymmetric links are not slower."""
    found = [int(s) * int(lanes) for s, lanes in SPEED.findall(speed)]
    return found[0] * 2 if len(found) == 1 else sum(found)


class Cables:
    """Which port of the switches is connected, and the links that go through them."""

    def __init__(self, events, runs):
        # The tests do not tell each time they use the switch.
        self.tests = sorted((r["time"], r["title"]) for r in runs)
        self.ports, self.used, self.links = {}, {}, {}
        # When the switches were used and the links went down, and the ones that did that together.
        self.changes, self.removed, self.behind, used = {}, {}, set(), {}
        ports = {}
        for time, host, action, what, _ in events:
            found = action == "done" and SWITCH.fullmatch(what)
            if found:
                name = found[2] or found[3]
                # Nothing happens if the same port is connected again.
                if name in ports and ports[name] == found[1]:
                    continue
                ports[name], used[name] = found[1], time
                self.changes.setdefault(name, []).append(time)
            elif action == "removed":
                place = find_place(host, what)
                self.removed.setdefault(place, []).append(time)
                self.behind.update((place, name) for name, when in used.items() if time - when <= GO_DOWN)

    def change(self, time, what):
        found = SWITCH.fullmatch(what)
        if found:
            name = found[2] or found[3]
            self.ports[name], self.used[name] = found[1], time

    def is_behind(self, time, link, name):
        """Others can come up at the same time, so the link must also go down with the switch."""
        def after(times):
            i = bisect.bisect_right(times, time)
            return times[i] if i < len(times) else None

        used, down = after(self.changes[name]), after(self.removed.get(link, []))
        if used is not None and (down is None or down > used + GO_DOWN):
            return False
        return (link, name) in self.behind

    def find(self, time, link):
        """Returns the switch and its port when the link came up, None if it does not go through any."""
        while self.tests and self.tests[0][0] <= time:
            title = self.tests.pop(0)[1]
            for name in self.ports:
                if title.endswith(f" of {name}"):
                    self.ports[name] = self.used[name] = None
        recent = [name for name, used in self.used.items()
                  if used is not None and self.ports[name] and 0 <= time - used <= COME_UP
                  and self.is_behind(time, link, name)]
        if len(recent) == 1:
            self.links[link] = recent[0]
        name = self.links.get(link)
        if name and not self.is_behind(time, link, name):
            del self.links[link]
            return None
        return (name, self.ports[name]) if name and self.ports[name] else None


def find(events, resets, runs, since=0, peers=None):
    """Returns how each link has come up, the ones that were used the most first.

    Events are time, host, action, what and details, and resets are time, host, device and adapter. All
    of these are from the oldest to the newest. Peers have names of the other hosts, by time, host and
    device. They usually tell the same name about themselves.
    """
    cables, links, best = Cables(events, runs), {}, {}
    down, last, reset = {}, {}, {}
    names, titles = {}, {}  # What is or was there, and the name that the history has
    resets = list(resets)
    # Things that take the link down, also in the other host.
    disturbed = sorted([e[0] for e in events if is_disturbing(*e[2:4])] + [r[0] for r in resets])
    for time, host, action, what, details in events:
        while resets and resets[0][0] <= time:
            when, *place = resets.pop(0)
            reset[tuple(place)] = when
        if action == "done":
            cables.change(time, what)
            continue
        place = find_place(host, what)
        if not place or action not in ("added", "removed", "changed"):
            continue
        title, *device = DEVICE.fullmatch(what).groups()
        if action == "added":
            names[place, title] = (peers or {}).get((time, host, "-".join(device)), title)
        link = *place, names.get((place, title), title)
        titles[link] = title
        if action == "removed":
            down[link] = time
        elif action == "changed" and details.startswith("link ") and " to " in details:
            up = last.get(link)
            speed = details.rpartition(" to ")[2]
            if up and time - up["time"] <= BONDED and rank(speed) > rank(up["speed"]):
                up["speed"] = speed
                best[link] = max(best[link], rank(speed))
        elif action == "added":
            cable = cables.find(time, place)
            up = last[link] = {"time": time, "speed": details, "reset": None, "connect": None, "dropped": False}
            # Also from the time that is left out, the link can have been slow since then.
            best[link] = max(best.get(link, 0), rank(details))
            gone = down.pop(link, None)
            if place in reset and time - reset[place] <= COME_UP:
                up["reset"] = time - reset.pop(place)
            elif cable and cables.used[cable[0]] is not None and time - cables.used[cable[0]] <= COME_UP:
                up["connect"] = time - cables.used[cable[0]]
            elif gone is not None and time - gone <= DROPPED:
                i = bisect.bisect_left(disturbed, gone - DISTURBED)
                up["dropped"] = not (i < len(disturbed) and disturbed[i] <= time) and not any(
                    r["time"] <= time and gone <= (r["end"] or time) + DISTURBED for r in runs)
            if time >= since:
                links.setdefault((link, cable), []).append(up)
    return sorted(({**summarize(link, cable, ups, best[link]), "title": titles[link]} for (link, cable), ups in links.items()),
                  key=lambda s: (-s["times"], s["host"], s["device"], s["adapter"]))


def is_disturbing(action, what):
    """The driver is loaded again if the host router goes away."""
    return (action in ("requested", "done", "failed", "booted") or what == "Agent"
            or action in ("added", "removed") and what.endswith("-0)"))


def summarize(link, cable, ups, best):
    speeds = {}
    for up in ups:
        speeds[up["speed"]] = speeds.get(up["speed"], 0) + 1

    def usual(key):
        found = [u[key] for u in ups if u[key] is not None]
        return round(statistics.median(found), 1) if found else None

    host, device, adapter, name = link
    return {
        "host": host, "device": device, "adapter": adapter, "name": name,
        "cable": cable and f"{cable[0]} port {cable[1]}", "times": len(ups),
        "speeds": [{"speed": s, "count": n} for s, n in sorted(speeds.items(), key=lambda i: (-rank(i[0]), i[0]))],
        # Compared to the best one with any of the cables. It is zero if the speed was not known.
        "slower": sum(0 < rank(u["speed"]) < best for u in ups),
        "dropped": sum(u["dropped"] for u in ups), "reset": usual("reset"), "connect": usual("connect"),
        "last": ups[-1]["time"],
        "latest": [{"time": u["time"], "speed": u["speed"], "share": round(rank(u["speed"]) / best, 2) if best else 0,
                    "dropped": u["dropped"]} for u in ups[-LATEST:]],
    }
