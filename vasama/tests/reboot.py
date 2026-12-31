# SPDX-License-Identifier: MIT
"""Reboots the hosts many times."""

import time

from ..links import Refused
from ..runs import INTERVAL, Failure, HostRun, Number


class RebootTest(HostRun):
    """Checks that the hosts start again, and that everything connected to them is there after that."""

    name, title, button = "reboot", "Test reboot of", "Test reboot"
    help = "reboot hosts, and check that everything connected to them comes back"
    text = ("Reboots the host many times, and checks after each boot that all the devices and the links to other "
            "hosts are there, and as fast as before. The host must start the same system and the agent without "
            "anybody there. PCIe tunnels may need to be authorized again after this.")
    danger = True
    same_boot = False
    what = "Reboot"
    back = "rebootable"  # What the host can do again when the agent has started
    settings = (
        Number("count", "Times", 5, ("-n", "--count"), "how many times, 5 by default", 1, 10000,
               [(1, "Once"), *((n, f"{n} times") for n in (5, 10, 20, 50, 100))]),
        Number("limit", "Time limit", 300, ("-t", "--time"), "how long one boot can take, 300 by default", 30, 3600,
               [(120, "2 minutes"), (300, "5 minutes"), (600, "10 minutes")], metavar="SECONDS"),
        Number("pause", "Pause", 5, ("-p", "--pause"), "seconds between these, 5 by default", 0, 3600,
               [(0, "None"), (5, "5 seconds"), (30, "30 seconds"), (60, "1 minute")], metavar="SECONDS"),
    )

    @classmethod
    def check(cls, data, host):
        if not host["rebootable"] or not host["refreshable"]:
            raise Refused(f"changes are not allowed on {host['name']}, or the agent is too old")

    def __init__(self, collector, data, names, settings, who):
        super().__init__(collector, data, names, settings, who)
        self.expected = self.connected(data)
        self.results["done"] = 0

    def execute(self):
        count = self.settings["count"]
        for number in self.repeat(count):
            if number > 1:
                self.wait(self.settings["pause"])
            text = f"{self.what} {number} of {count}, "
            self.show(f"{text}waiting for {' and '.join(self.names)}…", (number - 1) / count)
            with self.attempt(f"{self.what.lower()} {number} of {count}"):
                begin = time.time()
                self.restart()
                self.show(f"{text}checking the devices…", (number - .5) / count)
                self.read_again(time.time())
                self.wait_back(self.expected)
                self.add_value("Time until everything is back", round(time.time() - begin, 1), "s")
                with self.lock:
                    self.results["done"] += 1

    def restart(self):
        """Returns when all the hosts have started again."""
        begin = time.time()
        results = self.change_all({name: {"operation": "reboot"} for name in self.names})
        problems = [f"{name}: {r['message']}" for name, r in results.items() if not r["done"]]
        self.wait_started([name for name, r in results.items() if r["done"]], begin, problems)

    def wait_started(self, names, begin, problems=()):
        """Waits until these have started after the given time."""
        waiting, problems = set(names), list(problems)
        end = time.monotonic() + self.settings["limit"]
        while waiting:
            hosts = {h["name"]: h for h in self.collector.topology()["hosts"]}
            now = time.time()
            for name in sorted(waiting):
                # It can look like it is online for a while after it went down.
                if (hosts[name]["online"] and hosts[name][self.back]
                        and self.collector.database.boot_time(name, now) > begin):
                    waiting.remove(name)
                    self.add_value(f"{self.what} of {name}", round(now - begin, 1), "s")
            if waiting and time.monotonic() > end:
                problems.append(f"{' and '.join(sorted(waiting))} did not start again in "
                                f"{self.settings['limit']} seconds")
                break
            if waiting:
                self.wait(INTERVAL)
        if problems:
            raise Failure("; ".join(problems))

    def summarize(self):
        text = f"{self.results['done']} of {self.settings['count']} {self.what.lower()}s"
        values = [v["value"] for v in self.results["values"] if v["label"].startswith(f"{self.what} of ")]
        return f"{text}, started in {min(values):.0f} – {max(values):.0f} s" if values else text
