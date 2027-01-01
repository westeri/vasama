# SPDX-License-Identifier: MIT
"""Checks that the monitors come back."""

import collections
import time

from .. import links, suspend
from ..links import Refused
from ..runs import BACK_TIME, SETTLE, Choice, Failure, Fatal, HostRun, Number
from .hibernate import HibernateTest
from .suspend import SuspendTest

RESET = "reset"
HIBERNATE_TIME = 180  # Everything must be on the disk before this
READY = "Time until the monitors are ready"
GOOD = 2  # The tunnel can go away soon after it came up


def find_monitors(data, names):
    """Returns the monitors that have a tunnel. The tunnel can start from another adapter the next time."""
    return {(h["name"], t["dst"]): t for h in data["hosts"] if h["name"] in names and h["online"]
            for t in h["tunnels"] if t["kind"] == "DisplayPort"}


def find_displays(data, names):
    """Returns how many there are of each monitor and mode, by host. None if the host does not tell them.

    The tunnels are always connected to DisplayPort. The monitor can have another connector the next time.
    """
    return {h["name"]: None if h["displays"] is None else collections.Counter(
                (d["monitor"] or "unknown monitor", d["mode"]) for d in h["displays"] if d["connector"].startswith("DP-"))
            for h in data["hosts"] if h["name"] in names}


def compare_displays(host, before, now):
    """Returns what is wrong with the monitors that were on before."""
    if before is None:
        return []
    if now is None:
        return [f"modes of the monitors of {host} are not known"]
    problems, others = [], now - before
    for (monitor, mode), count in sorted((before - now).items(), key=str):
        for _ in range(count if mode else 0):
            other = next((key for key in others.elements() if key[0] == monitor), None)
            if other:
                others[other] -= 1
            state = "is not connected" if not other else f"has mode {other[1]}, it was {mode}" if other[1] else "is not on"
            problems.append(f"{monitor} of {host} {state}")
    return problems


def monitor_name(key):
    host, end = key
    return "the monitor in {} {} adapter {}".format(host, *end.split(":"))


def find_bandwidth(tunnel):
    """Returns the bandwidth in Mb/s and as text, and if the graphics driver allocates it. None if it is not known."""
    details = tunnel["details"] or {}
    if details.get("allocated"):
        return details["allocated"], f"{details['allocated'] / 1000:g} Gb/s", True
    rate, lanes = details.get("link_rate"), details.get("lanes")
    return (rate * lanes, f"{rate / 1000:g} Gb/s x{lanes}", False) if rate and lanes else None


def compare_bandwidth(name, old, new):
    """Returns what is wrong with the bandwidth, None if it is fine or was not known before."""
    before, now = find_bandwidth(old), find_bandwidth(new)
    if not before:
        return None
    if now and before[2] and not now[2]:
        return f"bandwidth allocation mode of {name} is not used anymore"
    # These two are not comparable.
    if not now or now[2] == before[2] and now[0] < before[0]:
        return f"bandwidth of {name} is {now[1] if now else 'not known'}, it was {before[1]}"
    return None


def find_port(data, name, tunnel):
    """Returns the port that is reset to disconnect the monitor, None if it is not possible.

    The GPU can be in a device too. It stays connected if there is a link that only the monitor is behind.
    """
    host = next(h for h in data["hosts"] if h["name"] == name)
    parents = {n["id"]: n["parent"] for n in host["nodes"]}

    def to_host(device):
        found = []
        while device:
            found.append(device)
            device = parents.get(device)
        return found

    gpu, monitor = (to_host(tunnel[end].split(":")[0]) for end in ("src", "dst"))
    # The closest to the host is the last one.
    device = next((d for devices, others in ((monitor, gpu), (gpu, monitor)) for d in reversed(devices) if d not in others),
                  monitor[0])
    if not parents.get(device):
        return None
    found = links.near_end(data, links.find_link(data, name, device))
    return found and (found[0], found[1]["id"], found[1]["uuid"], found[2]["adapter"])


def leave_outer(data, ports):
    """Returns the ports that are not behind the others, everything behind them is disconnected too."""
    parents = {(h["name"], n["id"]): (n["parent"], n["parent_adapter"]) for h in data["hosts"] for n in h["nodes"]}
    used = {(host, device, adapter) for host, device, _, adapter in ports}

    def is_behind(host, device):
        while device:
            device, adapter = parents.get((host, device), (None, None))
            if (host, device, adapter) in used:
                return True
        return False

    return sorted({p for p in ports if not is_behind(*p[:2])})


class DisplayTest(HostRun):
    """The devices can all be there even if the monitor is black."""

    name, title, button = "display", "Test monitors of", "Monitors"
    help = "reset the links or suspend hosts, and check that the monitors come back"
    text = ("Resets the links that have monitors behind them, or suspends the host, many times. Checks each time that all the "
            "monitors have a DisplayPort tunnel again with at least the same bandwidth as before, and that they are on with the "
            "same mode. If the GPU is in a device that is disconnected too, its PCIe tunnel may need to be authorized again.")
    danger = True
    settings = (
        Number("count", "Times", 5, ("-n", "--count"), "how many times, 5 by default", 1, 10000,
               [(1, "Once"), *((n, f"{n} times") for n in (5, 10, 20, 50, 100))]),
        Choice("after", "After", [(RESET, "Reset of the links"), ("s2idle", "Suspend to idle"), ("deep", "Suspend, deep (S3)"),
                                  (suspend.HIBERNATE, "Hibernation (S4)")],
               ("-a", "--after"), "what is done before the monitors are checked, reset by default",
               {RESET: RESET, **{s: s for s in suspend.STATES}, "hibernate": suspend.HIBERNATE}),
        Number("seconds", "Sleep", 20, ("-t", "--time"),
               f"how long to sleep, 20 by default. Hibernation takes at least {HIBERNATE_TIME}",
               suspend.MIN_SECONDS, suspend.MAX_SECONDS,
               [(10, "10 seconds"), (20, "20 seconds"), (60, "1 minute"), (300, "5 minutes")], metavar="SECONDS"),
        Number("pause", "Pause", 5, ("-p", "--pause"), "seconds between these, 5 by default", 0, 3600,
               [(0, "None"), (5, "5 seconds"), (30, "30 seconds"), (60, "1 minute")], metavar="SECONDS"),
    )

    @classmethod
    def check(cls, data, host):
        if not find_monitors(data, [host["name"]]):
            raise Refused(f"there are no monitors behind the links of {host['name']}")
        if not host["refreshable"] or not (host["changeable"] or host["suspendable"]):
            raise Refused(f"changes are not allowed on {host['name']}, or the agent is too old")
        if host["tracing"]:
            raise Refused(f"stop tracing {host['name']} first, the monitors cannot be read during it")

    def __init__(self, collector, data, names, settings, who):
        super().__init__(collector, data, names, settings, who)
        self.after = settings["after"]
        self.ports, self.unknown, self.displays = [], [], {}
        if self.after == RESET:
            found = [find_port(data, key[0], tunnel) for key, tunnel in find_monitors(data, names).items()]
            if None in found:
                raise Refused("the port that the monitor is behind cannot be reset")
            self.ports = leave_outer(data, found)
        else:
            for h in data["hosts"]:
                if h["name"] in names:
                    (HibernateTest if self.after == suspend.HIBERNATE else SuspendTest).check(data, h)
        self.results["done"] = 0

    def execute(self):
        count = self.settings["count"]
        self.show("Checking the monitors…", 0)
        data = self.read_monitors()
        expected = find_monitors(data, self.names)
        self.displays = find_displays(data, self.names)
        if not expected:
            raise Failure("the monitors were disconnected before this started")
        self.unknown = [monitor_name(key) for key, tunnel in sorted(expected.items(), key=lambda e: e[0]) if not find_bandwidth(tunnel)]
        for number in self.repeat(count):
            if number > 1:
                self.wait(self.settings["pause"])
            with self.attempt(f"time {number} of {count}"):
                begin = self.disturb(f"Time {number} of {count}, ", (number - 1) / count, (number - .5) / count)
                self.show(f"Time {number} of {count}, waiting for the monitors…", (number - .5) / count)
                ready = self.wait_monitors(expected)
                self.measure_tunnels(expected, begin)
                self.add_value(READY, round(ready - begin, 1), "s")
                with self.lock:
                    self.results["done"] += 1

    def disturb(self, text, part, following):
        """Returns when the monitors can start to come back."""
        if self.after != RESET:
            seconds = self.settings["seconds"]
            if self.after == suspend.HIBERNATE:
                seconds = max(seconds, HIBERNATE_TIME)
            self.show(f"{text}{' and '.join(self.names)} sleeping for {seconds} seconds…", part, following, seconds)
            self.suspend(self.after, seconds)
            return time.time()
        self.show(f"{text}resetting the link…", part)
        begin = time.time()
        for host, device, uuid, adapter in self.ports:
            result = self.change(host, {"operation": "reset-port", "device": device, "uuid": uuid, "adapter": adapter})
            if not result["done"]:
                raise Failure(result["message"])
        return begin

    def read_monitors(self):
        self.read_again(time.time())
        data = self.collector.topology()
        # These would be from before it was started.
        traced = [h["name"] for h in data["hosts"] if h["name"] in self.names and h["tracing"]]
        if traced:
            raise Fatal(f"the monitors cannot be read because somebody is tracing {' and '.join(traced)}")
        return data

    def wait_monitors(self, expected):
        """Returns when everything was fine. It can have been that even 10 seconds earlier, reading takes time.

        The speed can change until the monitor is ready, so everything is read each time.
        """
        end, good = time.monotonic() + BACK_TIME, []
        while len(good) < GOOD:
            self.wait(SETTLE)
            problems = self.find_problems(expected, self.read_monitors())
            good = [] if problems else [*good, time.time()]
            if problems and time.monotonic() > end:
                raise Failure(", ".join(problems))
        return good[0]

    def find_problems(self, expected, data):
        found, problems = find_monitors(data, self.names), []
        for key, old in sorted(expected.items(), key=lambda e: e[0]):
            if key not in found:
                plugged = self.is_plugged(data, *key)
                reason = {True: ", it is connected but there is no tunnel", False: ", it is not detected"}.get(plugged, "")
                problems.append(f"{monitor_name(key)} did not come back{reason}")
            elif problem := compare_bandwidth(monitor_name(key), old, found[key]):
                problems.append(problem)
        if problems:
            return problems  # The monitor cannot be on without the tunnel
        now = find_displays(data, self.names)
        for host, before in self.displays.items():
            problems += compare_displays(host, before, now[host])
        return problems

    @staticmethod
    def is_plugged(data, name, end):
        device, adapter = end.split(":")
        node = links.find_node(next(h for h in data["hosts"] if h["name"] == name), device)
        return next((a["plugged"] for a in node["adapters"] if a["adapter"] == int(adapter)), None) if node else None

    def measure_tunnels(self, expected, begin):
        """The tunnels do not always go away during suspend, and then there is nothing to measure."""
        returned = []
        for host in sorted({host for host, _ in expected}):
            ends, there = {end for name, end in expected if name == host}, True
            for changed, topology in self.collector.database.topologies_after(host, begin):
                before, there = there, ends <= {t["dst"] for t in topology["tunnels"]}
                if there and not before:
                    returned.append(changed)
        if returned:
            self.add_value("Time until the tunnels are back", round(max(returned) - begin, 1), "s")

    def find_warnings(self):
        # Somebody can have turned them off, or there is no graphics driver.
        unknown = [host for host, found in self.displays.items() if not found]
        dark = [f"{monitor} of {host}" for host, found in self.displays.items()
                for monitor, mode in sorted((found or collections.Counter()).elements(), key=str) if not mode]
        return [*(f"bandwidth of {name} was not known, so it is not checked" for name in self.unknown),
                *(f"modes of the monitors of {host} were not known, so they are not checked" for host in unknown),
                *(f"{name} was not on, so that is not checked" for name in dark)]

    def summarize(self):
        text = f"{self.results['done']} of {self.settings['count']} times"
        values = [v["value"] for v in self.results["values"] if v["label"] == READY]
        return f"{text}, monitors ready in {min(values):.1f} – {max(values):.1f} s" if values else text
