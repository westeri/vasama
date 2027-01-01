# SPDX-License-Identifier: MIT
import unittest

from vasama import linkups

FAST, SLOW = "20 Gb/s x2", "10 Gb/s x2"


def up(time, name="Hub (0-1)", speed=FAST, host="a"):
    return time, host, "added", name, speed


def down(time, name="Hub (0-1)", host="a"):
    return time, host, "removed", name, ""


def use(time, port=None):
    return time, "", "done", f"Connect port {port} of Switch" if port else "Disconnect Switch", "by me"


class LinkUps(unittest.TestCase):
    def find(self, *events, resets=(), runs=(), since=0):
        return linkups.find(list(events), list(resets), list(runs), since)

    def test_parent(self):
        for route, parent, adapter in (0x1, 0, 1), (0x703, 0x3, 7), (0x30703, 0x703, 3), (0x10, 0, 16):
            self.assertEqual(linkups.parent_of(route), (parent, adapter))

    def test_speeds(self):
        (found,) = self.find(up(1), down(50), up(100, speed=SLOW), down(150), up(200), (201, "a", "added", "Host (0-0)", ""),
                             (202, "a", "added", "DMA tunnel", "0-0:1 to 0-0:2"))
        self.assertEqual([(u["time"], u["speed"], u["share"], u["dropped"]) for u in found.pop("latest")],
                         [(1, FAST, 1, False), (100, SLOW, .5, False), (200, FAST, 1, False)])
        self.assertEqual(found, {
            "host": "a", "device": "0-0", "adapter": 1, "name": "Hub", "title": "Hub", "cable": None, "times": 3, "slower": 1, "dropped": 0,
            "speeds": [{"speed": FAST, "count": 2}, {"speed": SLOW, "count": 1}], "reset": None, "connect": None, "last": 200})
        # The earlier ones are left out.
        self.assertEqual(self.find(up(1), down(50), up(100), since=60)[0]["times"], 1)
        # It was faster before that.
        (found,) = self.find(up(1), down(50), up(100, speed=SLOW), since=60)
        self.assertEqual((found["times"], found["slower"], found["latest"][0]["share"]), (1, 1, .5))
        # These are as fast, and it is fine if the speed is not known.
        (found,) = self.find(up(1, speed="40 Gb/s x2"), up(100, speed="RX 40 Gb/s x1, TX 40 Gb/s x3"), up(200, speed="unknown speed"))
        self.assertEqual((found["slower"], [u["share"] for u in found["latest"]]), (0, [1, 1, 0]))
        (found,) = self.find(*(up(t) for t in range(100)))
        self.assertEqual([u["time"] for u in found["latest"]], list(range(70, 100)))

    def test_peers(self):
        """The other hosts can all have the same name."""
        peers = {(1, "a", "0-1"): "lab2", (100, "a", "0-1"): "lab3", (200, "a", "0-1"): "lab2"}
        found = linkups.find([up(1), down(50), up(100), down(150), up(200), down(250), up(300)], [], [], 0, peers)
        self.assertEqual([(f["name"], f["title"], f["times"]) for f in found], [("lab2", "Hub", 2), ("lab3", "Hub", 1), ("Hub", "Hub", 1)])
        # The same one went down and came back.
        (found,) = linkups.find([up(1), down(50), up(53)], [], [], 0, {(1, "a", "0-1"): "lab2", (53, "a", "0-1"): "lab2"})
        self.assertEqual(found["dropped"], 1)

    def test_bonded(self):
        def changed(time):
            return time, "a", "changed", "Hub (0-1)", "link 20 Gb/s x1 to 20 Gb/s x2"

        self.assertEqual(self.find(up(1, speed="20 Gb/s x1"), changed(3))[0]["speeds"], [{"speed": FAST, "count": 1}])
        self.assertEqual(self.find(up(1, speed="20 Gb/s x1"), changed(60))[0]["speeds"], [{"speed": "20 Gb/s x1", "count": 1}])

    def test_dropped(self):
        def dropped(*events, **values):
            return self.find(up(1), down(100), up(103), *events, **values)[0]["dropped"]

        self.assertEqual(dropped(), 1)
        self.assertEqual(self.find(up(1), down(100), up(120))[0]["dropped"], 0)
        # There was a reason.
        for other in ((98, "b", "done", "Port reset", ""), (100, "b", "removed", "Host (0-0)", ""),
                      (101, "b", "removed", "Agent", "offline")):
            events = sorted([up(1), down(100), up(103), other], key=lambda e: e[0])
            self.assertEqual(self.find(*events)[0]["dropped"], 0, other)
        self.assertEqual(dropped(runs=[{"time": 90, "end": 110, "title": "Test"}]), 0)
        self.assertEqual(dropped(runs=[{"time": 20, "end": 30, "title": "Test"}]), 1)
        (found,) = self.find(up(1), down(100), up(103), resets=[(99.5, "a", "0-0", 1)])
        self.assertEqual((found["dropped"], found["reset"]), (0, 3.5))

    def test_cables(self):
        events = [use(10, 1), up(18), use(50), down(51), use(100, 2), up(110, speed=SLOW), down(140), up(145, speed=SLOW), use(150), down(151),
                  up(300)]  # Without the switch
        one, two, direct = sorted(self.find(*events), key=lambda f: f["cable"] or "z")
        self.assertEqual((one["cable"], one["times"], one["slower"], one["connect"]), ("Switch port 1", 1, 0, 8))
        # It came up again with the same cable. This is slower than with the other one.
        self.assertEqual((two["cable"], two["times"], two["slower"], two["connect"]), ("Switch port 2", 2, 2, 10))
        self.assertEqual((direct["cable"], direct["times"]), (None, 1))

    def test_not_behind_switch(self):
        """The other one came up at the same time but stays there."""
        other = "Dock (0-3)"
        found = self.find(use(10, 1), up(18), up(20, other), use(50), down(51), use(100, 1), up(108), use(150), down(151),
                          down(200, other))
        self.assertEqual({f["name"]: f["cable"] for f in found}, {"Hub": "Switch port 1", "Dock": None})

    def test_same_port_again(self):
        (found,) = self.find(use(10, 1), up(18), use(60, 1), use(100), down(101))
        self.assertEqual((found["cable"], found["connect"]), ("Switch port 1", 8))

    def test_tests_use_switch(self):
        """It is not known what they left connected."""
        found = self.find(use(10, 1), up(18), use(50), down(51), use(60, 1), up(70), down(210), up(220),
                          runs=[{"time": 200, "end": 230, "title": "Test plug of Switch"}])
        self.assertEqual({f["cable"]: f["times"] for f in found}, {"Switch port 1": 2, None: 1})
