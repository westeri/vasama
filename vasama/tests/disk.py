# SPDX-License-Identifier: MIT
"""Reads disks through the PCIe and USB 3 tunnels."""

from .. import disks
from ..links import Refused
from ..runs import Failure, HostRun, Number

STEP = 10  # How long the disks are read with one request


class DiskTest(HostRun):
    """Checks that the data does not change on the way, and that the disks stay there."""

    name, title, button = "disk", "Test tunneled disks of", "Disks"
    help = "read disks that are behind PCIe and USB 3 tunnels, and check that the data is right"
    text = ("Reads all the disks that are connected through PCIe and USB 3 tunnels at the same time. Everything is "
            "read twice and compared. Nothing is written to the disks. They must not be mounted.")
    settings = (
        Number("seconds", "Time", 60, ("-t", "--time"), "how long to read, 60 by default", 1, 7 * 24 * 3600,
               [(10, "10 seconds"), (60, "1 minute"), (600, "10 minutes"), (3600, "1 hour"), (12 * 3600, "12 hours")],
               metavar="SECONDS"),
        Number("pause", "Pause", 0, ("-p", "--pause"),
               f"seconds to be idle after each {STEP} seconds, so that the link can go to low power, 0 by default",
               0, 3600, [(0, "None"), (5, "5 seconds"), (30, "30 seconds"), (60, "1 minute")], metavar="SECONDS"),
    )

    @classmethod
    def check(cls, data, host):
        if not host["disk_readable"]:
            raise Refused(f"changes are not allowed on {host['name']}, or the agent is too old")
        if not host.get("buses") or not disks.behind_tunnels(host["buses"]):
            raise Refused(f"{host['name']} does not have disks behind tunnels")

    def __init__(self, collector, data, names, settings, who):
        super().__init__(collector, data, names, settings, who)
        self.found = {}  # Disks of each host in the first step
        self.results["read"] = 0

    def execute(self):
        total = self.settings["seconds"]
        count = -(-total // STEP)
        for number in self.repeat(count):
            if number > 1:
                self.wait(self.settings["pause"])
            seconds = min(STEP, total - (number - 1) * STEP)
            self.show(f"Reading disks of {' and '.join(self.names)}…", (number - 1) / count, number / count, seconds)
            with self.attempt(f"step {number} of {count}"):
                self.read_disks(seconds)

    def read_disks(self, seconds):
        problems = []
        command = {"operation": "read-disks", "seconds": seconds}
        for name, result in self.change_all({name: command for name in self.names}).items():
            if not result["done"]:
                problems.append(f"{name}: {result['message']}")
                continue
            found = {(d["device"], d["name"]) for d in result["disks"] if d["name"]}
            # They can have other names if they were disconnected.
            for device, disk in sorted(self.found.setdefault(name, found) - found):
                problems.append(f"{disk} ({device}) of {name} is not there any more")
            for d in result["disks"]:
                title = f"{d['name']} ({d['device']}) of {name}" if d["name"] else f"{d['device']} of {name}"
                with self.lock:
                    self.results["read"] += d["read"]
                if d["wrong"]:
                    problems.append(f"{title} returned different data {d['wrong']} "
                                    f"time{'s' if d['wrong'] > 1 else ''}")
                if d["problem"]:
                    problems.append(f"{title}: {d['problem']}")
                elif d["read"]:
                    self.add_value(f"Speed of {title}", round(d["rate"] / 1e9, 2), "Gb/s")
                else:
                    problems.append(f"nothing could be read from {title}")
        if problems:
            raise Failure("; ".join(problems))

    def summarize(self):
        text = f"{self.results['read'] / 1e9:.1f} GB read"
        values = super().summarize()
        return f"{text}, {values}" if values else text
