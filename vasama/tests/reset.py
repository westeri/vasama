# SPDX-License-Identifier: MIT
"""Resets a port many times."""

import time

from .. import links
from ..links import Refused
from ..runs import Failure, Number, Run, spec_setting
from ..spec import packets

INTERVAL = 0.3
BACK_TIME = 60  # Hubs can have many devices behind them
UNSEEN_TIME = 15  # The agent does not see it if the link is back before it reads the topology


class ResetTest(Run):
    """Checks that everything comes back after the port is reset."""

    name, title, button = "reset", "Test reset of link", "Test reset"
    help = "reset the port and check that everything behind it comes back"
    text = ("Resets the port many times, and checks that everything behind it comes back each time. PCIe "
            "tunnels may need to be authorized again after this.")
    danger = True
    settings = (
        Number("count", "Resets", 10, ("-n", "--count"), "how many times, 10 by default", 1, 10000,
               [(n, f"{n} times") for n in (10, 20, 50, 100, 500)]),
        Number("pause", "Pause", 5, ("-p", "--pause"), "seconds between the resets, 5 by default", 0, 3600,
               [(0, "None"), (5, "5 seconds"), (30, "30 seconds"), (60, "1 minute")], metavar="SECONDS"),
        spec_setting("reset"),
    )

    @classmethod
    def check(cls, data, link):
        if not links.near_end(data, link):
            raise Refused("the port of this link cannot be reset, or changes are not allowed on the host")

    def __init__(self, collector, data, link, settings, who):
        super().__init__(collector, data, link, settings, who)
        self.host, node, port = links.near_end(data, link)
        self.command = {"operation": "reset-port", "device": node["id"], "uuid": node["uuid"],
                        "adapter": port["adapter"]}
        self.expected = links.behind(data, link)
        # The driver disables lane 1 if only one is used.
        speed = link["link"]
        self.lanes = 2 if speed and max(speed["rx_lanes"], speed["tx_lanes"]) > 1 else 1
        self.port = (node["domain"], node["route"]), port["adapter"]
        self.results["done"] = 0

    def execute(self):
        count = self.settings["count"]
        for number in self.repeat(count):
            if number > 1:
                self.wait(self.settings["pause"])
            self.show(f"Reset {number} of {count}, waiting for the link…", (number - 1) / count)
            with self.attempt(f"reset {number} of {count}"), self.traced([self.host], self.check_packets):
                before = self.count_removed()
                self.disconnects += 1
                result = self.change(self.host, self.command)
                if not result["done"]:
                    raise Failure(result["message"])
                self.wait_back(before, result["time"])
                with self.lock:
                    self.results["done"] += 1

    def check_packets(self, trace, nodes):
        return packets.check_reset(trace, nodes, *self.port, self.lanes)

    def count_removed(self):
        device = next(d for d in self.link["peers"] or [self.link["device"]] if d["host"] == self.host)
        return self.collector.database.removed(self.host, device["device"], self.time)

    def wait_back(self, before, begin):
        while True:
            problems = self.missing(self.expected)
            past = time.time() - begin
            if not problems:
                if self.count_removed() > before:
                    self.add_value("Time until everything is back", round(past, 1), "s")
                    return
                if past > UNSEEN_TIME:
                    return
            elif past > BACK_TIME:
                raise Failure(", ".join(problems))
            self.wait(INTERVAL)

    def summarize(self):
        text = f"{self.results['done']} of {self.settings['count']} resets"
        values = [v["value"] for v in self.results["values"]]
        return f"{text}, back in {min(values):.1f} – {max(values):.1f} s" if values else text
