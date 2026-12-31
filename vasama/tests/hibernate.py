# SPDX-License-Identifier: MIT
"""Hibernates the hosts many times."""

from .. import suspend
from ..links import Refused
from ..runs import Number
from .suspend import SuspendTest


class HibernateTest(SuspendTest):
    """The same as suspend, but the hosts are without power and everything is read from the disk after that."""

    name, title, button = "hibernate", "Test hibernation of", "Test hibernation"
    help = "hibernate and resume hosts (S4), and check that everything connected to them comes back"
    text = ("Hibernates the host (S4) many times, and checks after each resume that all the devices and the links to "
            "other hosts are there, and as fast as before. The host needs swap that is large enough, and resume= in "
            "the kernel command line. The clock of the host wakes it up. If it does not, somebody has to go there.")
    what, needed, state = "hibernation", "hibernatable", suspend.HIBERNATE
    same_boot = False  # The firmware starts in between
    # The control packets are not checked, the trace has only what was there before the memory was saved.
    settings = (
        Number("count", "Times", 5, ("-n", "--count"), "how many times, 5 by default", 1, 10000,
               [(1, "Once"), *((n, f"{n} times") for n in (5, 10, 20, 50, 100))]),
        Number("seconds", "Wake up after", 180, ("-t", "--time"),
               "from the start until the clock wakes it up, 180 by default. Everything must be on the disk before that",
               suspend.MIN_HIBERNATE, suspend.MAX_SECONDS,
               [(120, "2 minutes"), (180, "3 minutes"), (300, "5 minutes"), (600, "10 minutes")], metavar="SECONDS"),
        Number("pause", "Pause", 5, ("-p", "--pause"), "seconds between these, 5 by default", 0, 3600,
               [(0, "None"), (5, "5 seconds"), (30, "30 seconds"), (60, "1 minute")], metavar="SECONDS"),
    )

    @classmethod
    def check(cls, data, host):
        super().check(data, host)
        # The earlier agents tell this only when it is tried.
        if host["hibernation"] and not host["hibernation"]["possible"]:
            raise Refused(f"{host['name']}: {host['hibernation']['details']}")
