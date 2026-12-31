# SPDX-License-Identifier: MIT
"""Changes what is connected while the host is suspended."""

import time

from .. import suspend
from ..links import Refused
from ..runs import BACK_TIME, INTERVAL, SETTLE, Choice, Failure, Flag, Number, Ports, SwitchRun

QUIET = 10  # Nothing more comes after this


class SwapTest(SwitchRun):
    """Checks that the host finds out after the resume that everything behind the switch is different."""

    name, title, button = "swap", "Test swap of", "Swap"
    help = "change the port while the host is suspended, and check that it has the right devices after that"
    text = ("Connects each port first to see what is there. Then suspends the host, changes the port during the sleep, "
            "and checks after the resume that the earlier devices are gone and the ones in the other port are there. "
            "The clock of the host wakes it up. If it does not, somebody has to go there.")
    danger = True
    settings = (
        Number("count", "Times", 5, ("-n", "--count"), "how many times, 5 by default", 1, 10000,
               [(1, "Once"), *((n, f"{n} times") for n in (5, 10, 20, 50, 100))]),
        Ports("ports", "Ports", ("--ports",), "ports to use in this order, all that have something by default"),
        Number("seconds", "Sleep", 20, ("-t", "--time"), "how long to sleep, 20 by default", 10, suspend.MAX_SECONDS,
               [(10, "10 seconds"), (20, "20 seconds"), (60, "1 minute"), (300, "5 minutes")], metavar="SECONDS"),
        Choice("state", "State", [("s2idle", "Suspend to idle"), ("deep", "Deep (S3)")],
               ("-s", "--state"), "s2idle by default", {s: s for s in suspend.STATES}),
        Flag("no_wake", "Fail if this wakes up the host", ("--no-wake",),
             "fail if changing the port wakes up the host"),
    )

    @classmethod
    def check(cls, data, switch):
        super().check(data, switch)
        if not switch["place"]:
            raise Refused(f"it is not known where {switch['name']} is, connect a port that has something first")
        host = next(h for h in data["hosts"] if h["name"] == switch["place"]["host"])
        if not host["suspendable"] or not host["refreshable"]:
            raise Refused(f"changes are not allowed on {host['name']}, or the agent is too old")

    def __init__(self, collector, data, switch, settings, who):
        self.ports = switch["ports"] if settings["ports"] is None else settings["ports"]
        unknown = [p for p in self.ports if p not in switch["ports"]]
        if unknown:
            raise Refused(f"there is no port {unknown[0]} in {switch['name']}")
        if len(self.ports) < 2:
            raise Refused("this needs at least two ports")
        super().__init__(collector, data, switch, settings, who)
        self.first = self.current = switch["port"]
        self.results.update(done=0, woken=0, empty=[])

    def execute(self):
        try:
            expected = self.find_devices()
            count = self.settings["count"]
            for number in self.repeat(count):
                old, new = (self.ports[n % len(self.ports)] for n in (number - 1, number))
                with self.attempt(f"swap {number} of {count}, port {old} to {new}"):
                    self.swap(f"Swap {number} of {count}, ", (number - 1) / count, .5 / count, old, new, expected)
        finally:
            if self.current != self.first:
                self.select(self.first)

    def find_devices(self):
        """Returns what is behind each port. The first one is connected after this."""
        expected = {}
        for port in (*self.ports[1:], self.ports[0]):
            self.show(f"Finding what is behind port {port}…", 0)
            self.select(port)
            expected[port] = self.wait_settled(QUIET)
        if all(e.keys() == expected[self.ports[0]].keys() for e in expected.values()):
            raise Failure("the same devices are there with all the ports")
        always = set.intersection(*(set(e) for e in expected.values()))
        for port in list(self.ports):
            if expected[port].keys() == always:
                found = self.find_late(port, set().union(*expected.values()))
                if found:
                    expected[port] = found
                else:
                    self.leave_out(port)
        if len(self.ports) < 2:
            raise Failure(f"only port {self.ports[0]} has something behind it")
        return expected

    def leave_out(self, port):
        """The ports that were asked for must have something, but some can be free if all of them are used."""
        if self.settings["ports"] is not None:
            raise Failure(f"nothing was found behind port {port}")
        self.ports = [p for p in self.ports if p != port]
        with self.lock:
            self.results["empty"].append(port)

    def find_late(self, port, known):
        """Sometimes it takes long until the link is up. It would come in the middle of the test.

        Returns None if nothing comes.
        """
        self.show(f"Nothing behind port {port} yet, waiting…", 0)
        self.select(port)
        end = time.monotonic() + BACK_TIME
        while self.connected(self.collector.topology()).keys() <= known:
            if time.monotonic() > end:
                return None
            self.wait(INTERVAL)
        return self.wait_settled(QUIET)

    def swap(self, text, part, half, old, new, expected):
        if self.current != old:  # The previous one failed
            self.select(old)
        self.wait_connected(expected[old])
        seconds = self.settings["seconds"]
        self.show(f"{text}{' and '.join(self.names)} sleeping for {seconds} seconds…", part, part + half, seconds)
        slept = self.suspend(self.settings["state"], seconds, lambda: self.select(new))
        resumed = time.time()
        self.show(f"{text}checking the devices…", part + half)
        self.wait(SETTLE)
        self.read_again(resumed)
        self.wait_connected(expected[new], expected[old])
        added = [self.collector.database.added_at(host, device, resumed)
                 for host, device, _ in expected[new].keys() - expected[old].keys()]
        if any(added):
            self.add_value("Time until the new devices are there", round(max(filter(None, added)) - resumed, 1), "s")
        woken = [name for name, sleep in slept.items() if sleep["woken"]]
        with self.lock:
            self.results["done"] += 1
            self.results["woken"] += bool(woken)
        if woken and self.settings["no_wake"]:
            raise Failure(f"changing the port woke up {' and '.join(woken)}")

    def select(self, port):
        self.current = None
        super().select(port)
        self.current = port

    def summarize(self):
        woken, empty = self.results["woken"], self.results["empty"]
        return f"{self.results['done']} of {self.settings['count']} swaps" + (
            f", {woken} of them woke up the host" if woken else "") + (
            f", nothing behind port {' and '.join(empty)}" if empty else "")
