# SPDX-License-Identifier: MIT
"""Unplugs and plugs the cable many times with a switch."""

import time

from ..links import Refused
from ..runs import Failure, Number, SwitchRun

INTERVAL = 0.3
GONE_TIME = 15
BACK_TIME = 60  # Hubs can have many devices behind them


class PlugTest(SwitchRun):
    """Checks that everything comes back after the cable is plugged again."""

    name, title, button = "plug", "Test plug of", "Test plug"
    help = "unplug and plug with a switch, and check that everything comes back"
    text = ("Disconnects what is behind the switch and connects it again many times, and checks that everything "
            "comes back each time and is as fast as before. This is the same as unplugging the cable.")
    danger = True
    settings = (
        Number("count", "Times", 10, ("-n", "--count"), "how many times, 10 by default", 1, 10000,
               [(1, "Once"), *((n, f"{n} times") for n in (10, 20, 50, 100, 500))]),
        Number("seconds", "Unplugged", 3, ("-t", "--time"), "how long it is unplugged, 3 by default", 0, 3600,
               [(0, "As short as possible"), (3, "3 seconds"), (10, "10 seconds"), (30, "30 seconds")],
               metavar="SECONDS"),
        Number("pause", "Pause", 5, ("-p", "--pause"), "seconds between these, 5 by default", 0, 3600,
               [(0, "None"), (5, "5 seconds"), (30, "30 seconds"), (60, "1 minute")], metavar="SECONDS"),
    )

    def __init__(self, collector, data, switch, settings, who):
        super().__init__(collector, data, switch, settings, who)
        self.port = switch["port"]
        self.expected = self.connected(data)
        self.results["done"] = 0

    def execute(self):
        count = self.settings["count"]
        for number in self.repeat(count):
            if number > 1:
                self.wait(self.settings["pause"])
            self.show(f"Unplug {number} of {count}…", (number - 1) / count)
            with self.attempt(f"unplug {number} of {count}"):
                try:
                    self.select(None)
                    self.wait_gone()
                    self.wait(self.settings["seconds"])
                finally:
                    # Also when this is stopped.
                    self.select(self.port)
                self.show(f"Plug {number} of {count}, waiting for the devices…", (number - .5) / count)
                self.wait_back(time.time())
                self.check_kernel()
                with self.lock:
                    self.results["done"] += 1

    def select(self, port):
        try:
            self.collector.set_switch(self.switch, port, self.who, self)
        except Refused as err:
            raise Failure(str(err)) from None

    def wait_gone(self):
        end = time.monotonic() + GONE_TIME
        while not self.missing(self.expected):
            if time.monotonic() > end:
                raise Failure(f"nothing was disconnected from {' and '.join(self.names)}, "
                              "run this again if the switch was moved")
            self.wait(INTERVAL)

    def wait_back(self, begin):
        while problems := self.missing(self.expected):
            if time.time() - begin > BACK_TIME:
                raise Failure(", ".join(problems))
            self.wait(INTERVAL)
        self.add_value("Time until everything is back", round(time.time() - begin, 1), "s")

    def summarize(self):
        text = f"{self.results['done']} of {self.settings['count']} plugs"
        values = [v["value"] for v in self.results["values"]]
        return f"{text}, back in {min(values):.1f} – {max(values):.1f} s" if values else text
