# SPDX-License-Identifier: MIT
"""Suspends the hosts many times."""

import time

from .. import suspend
from ..links import Refused
from ..runs import SETTLE, Choice, Failure, HostRun, Number

BACK_TIME = 60
INTERVAL = 0.5


class SuspendTest(HostRun):
    """Checks that the hosts resume, and that everything connected to them is there after that."""

    name, title, button = "suspend", "Test suspend of", "Test suspend"
    help = "suspend and resume hosts, and check that everything connected to them comes back"
    text = ("Suspends the host many times, and checks after each resume that all the devices and the links to other "
            "hosts are there, and as fast as before. The clock of the host wakes it up. If it does not, somebody "
            "has to go there.")
    danger = True
    settings = (
        Number("count", "Times", 5, ("-n", "--count"), "how many times, 5 by default", 1, 10000,
               [(1, "Once"), *((n, f"{n} times") for n in (5, 10, 20, 50, 100))]),
        Number("seconds", "Sleep", 20, ("-t", "--time"), "how long to sleep, 20 by default",
               suspend.MIN_SECONDS, suspend.MAX_SECONDS,
               [(10, "10 seconds"), (20, "20 seconds"), (60, "1 minute"), (300, "5 minutes")], metavar="SECONDS"),
        Choice("state", "State", [("s2idle", "Suspend to idle"), ("deep", "Deep (S3)")],
               ("-s", "--state"), "s2idle by default", {s: s for s in suspend.STATES}),
        Number("pause", "Pause", 5, ("-p", "--pause"), "seconds between these, 5 by default", 0, 3600,
               [(0, "None"), (5, "5 seconds"), (30, "30 seconds"), (60, "1 minute")], metavar="SECONDS"),
    )

    @classmethod
    def check(cls, data, host):
        if not host["suspendable"] or not host["refreshable"]:
            raise Refused(f"changes are not allowed on {host['name']}, or the agent is too old")

    def __init__(self, collector, data, names, settings, who):
        super().__init__(collector, data, names, settings, who)
        self.expected = self.connected(data)
        # The agent of the other ones may be too old.
        self.read = [h["name"] for h in data["hosts"] if h["name"] in self.hosts and h["refreshable"]]
        self.results["done"] = 0

    def execute(self):
        count, seconds = self.settings["count"], self.settings["seconds"]
        for number in self.repeat(count):
            if number > 1:
                self.wait(self.settings["pause"])
            text = f"Suspend {number} of {count}, "
            self.show(f"{text}{' and '.join(self.names)} sleeping for {seconds} seconds…",
                      (number - 1) / count, (number - .5) / count, seconds)
            with self.attempt(f"suspend {number} of {count}"):
                self.suspend()
                resumed = time.time()
                self.show(f"{text}checking the devices…", (number - .5) / count)
                self.wait(SETTLE)
                self.read_again(resumed)
                self.wait_back(resumed)
                with self.lock:
                    self.results["done"] += 1

    def suspend(self):
        command = {"operation": "suspend", "state": self.settings["state"], "seconds": self.settings["seconds"]}
        problems = []
        for name, result in self.change_all({name: command for name in self.names}).items():
            if not result["done"]:
                problems.append(f"{name}: {result['message']}")
                continue
            sleep = result["sleep"]
            if sleep["woken"]:
                problems.append(f"{name} woke up after {sleep['seconds']:.0f} s because of {sleep['woken']}")
                continue
            self.add_value(f"Resume of {name}", sleep["resume"], "s")
            if sleep["hardware"] is not None:
                self.add_value(f"Time in the lowest power state, {name}", sleep["hardware"], "%")
        if problems:
            raise Failure("; ".join(problems))

    def read_again(self, resumed):
        """What there is from before the suspend tells nothing."""
        end = time.monotonic() + BACK_TIME
        asked = set()
        while True:
            hosts = {h["name"]: h for h in self.collector.topology()["hosts"]}
            # Only what is connected is known during tracing.
            asked.update(name for name in self.read if hosts[name]["tracing"])
            for name in set(self.read) - asked:
                try:
                    self.collector.read_topology(name)
                    asked.add(name)
                except Refused:
                    pass  # The network may not work yet
            # The time has only full seconds.
            old = [n for n in self.read if n not in asked or not hosts[n]["tracing"] and (
                not hosts[n]["complete"] or (hosts[n]["time"] or 0) < resumed - 1)]
            if not old:
                return
            if time.monotonic() > end:
                raise Failure(f"{' and '.join(old)} did not tell what is connected after the resume")
            self.wait(INTERVAL)

    def wait_back(self, resumed):
        end = time.monotonic() + BACK_TIME
        while problems := self.missing(self.expected):
            if time.monotonic() > end:
                raise Failure(", ".join(problems))
            self.wait(INTERVAL)
        # The devices that stayed connected do not have this.
        returned = [self.collector.database.added_at(host, device, resumed) for host, device, _ in self.expected]
        if any(returned):
            self.add_value("Time until everything is back", round(max(filter(None, returned)) - resumed, 1), "s")

    def summarize(self):
        text = f"{self.results['done']} of {self.settings['count']} suspends"
        values = [v["value"] for v in self.results["values"] if v["label"].startswith("Resume of ")]
        return f"{text}, resumed in {min(values):.1f} – {max(values):.1f} s" if values else text
