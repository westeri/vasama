# SPDX-License-Identifier: MIT
"""Cuts the power of the hosts many times."""

import time

from ..links import Refused
from ..runs import Failure, Number
from .reboot import RebootTest


class PowerCutTest(RebootTest):
    """Same as reboot but the host does not know about it, and everything really starts from the beginning."""

    name, title, button = "power-cut", "Test power cut of", "Test power cut"
    help = "turn the outlets of the hosts off and on, and check that everything connected to them comes back"
    text = ("Turns the outlet of the host off and on many times, and checks after each boot that all the devices and "
            "the links to other hosts are there, and as fast as before. The host is not shut down first, so files "
            "can be damaged if it does not run from RAM. The firmware must be set to start the host when the power "
            "comes back.")
    what, back = "Power cut", "refreshable"
    settings = (
        *RebootTest.settings,
        Number("off", "Time without power", 10, ("-o", "--off"), "seconds without power, 10 by default", 1, 3600,
               [(5, "5 seconds"), (10, "10 seconds"), (30, "30 seconds"), (60, "1 minute"), (300, "5 minutes")],
               metavar="SECONDS"),
    )

    @classmethod
    def check(cls, data, host):
        if not host.get("outlet"):
            raise Refused(f"{host['name']} is not in any outlet that can be turned off")
        if not host["online"] or not host["refreshable"]:
            raise Refused(f"{host['name']} is offline, or the agent is too old")

    def __init__(self, collector, data, names, settings, who):
        super().__init__(collector, data, names, settings, who)
        self.outlets = {h["name"]: h["outlet"] for h in data["hosts"] if h["name"] in names}

    def restart(self):
        problems = []
        try:
            for name in self.names:
                self.turn(name, "off")
            self.wait(self.settings["off"])
        finally:
            # They must not be left without power whatever happened.
            begin = time.time()
            for name in self.names:
                try:
                    self.turn(name, "on")
                except Failure as err:
                    problems.append(str(err))
        if problems:
            raise Failure("; ".join(problems))
        self.wait_started(self.names, begin)

    def turn(self, name, action):
        outlet = self.outlets[name]
        try:
            self.collector.set_outlet(outlet["strip"], outlet["outlet"], action, self.who, self)
        except Refused as err:
            raise Failure(f"{name}: {err}") from None
