# SPDX-License-Identifier: MIT
"""Suspends the hosts many times."""

import time

from .. import suspend
from ..links import Refused
from ..runs import BACK_TIME, INTERVAL, SETTLE, Choice, Failure, HostRun, Number, spec_setting
from ..spec import packets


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
        spec_setting("sleep"),
    )

    @classmethod
    def check(cls, data, host):
        if not host["suspendable"] or not host["refreshable"]:
            raise Refused(f"changes are not allowed on {host['name']}, or the agent is too old")

    def __init__(self, collector, data, names, settings, who):
        super().__init__(collector, data, names, settings, who)
        self.expected = self.connected(data)
        self.results["done"] = 0

    def execute(self):
        count, seconds = self.settings["count"], self.settings["seconds"]
        for number in self.repeat(count):
            if number > 1:
                self.wait(self.settings["pause"])
            text = f"Suspend {number} of {count}, "
            self.show(f"{text}{' and '.join(self.names)} sleeping for {seconds} seconds…",
                      (number - 1) / count, (number - .5) / count, seconds)
            with (self.attempt(f"suspend {number} of {count}"),
                  self.traced(self.names, packets.check_sleep)):
                self.suspend(self.settings["state"], seconds)
                resumed = time.time()
                self.show(f"{text}checking the devices…", (number - .5) / count)
                self.wait(SETTLE)
                self.read_again(resumed)
                self.wait_back(resumed)
                with self.lock:
                    self.results["done"] += 1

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
