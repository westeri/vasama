# SPDX-License-Identifier: MIT
"""Checks of the control packets against the USB4 specification."""

import unittest

from vasama.spec import packets

HOST, HUB, DISK = "0", "3", "703"
VERSIONS = {HOST: "1.0", HUB: "2.0", DISK: "1.0"}
NODES = [{"kind": "router", "domain": 0, "route": int(r, 16), "usb4_version": v} for r, v in VERSIONS.items()]
EVENT_CODES = {7: "HP_ACK", 33: "ROP_CMPLT"}

READY = 3  # Event Info when it is ready for the sleep


class Trace:
    """Trace that is not real, each packet comes 1 ms after the previous one."""

    def __init__(self):
        self.now, self.lost = 1000, 0
        self.entries, self.registers = [], []

    def add(self, sent, type, route, adapter=None, name=None, offset=None, **values):
        self.now += 0.001
        fields = [{"name": k, "value": v, "text": EVENT_CODES.get(v) if k == "Event Code" else None}
                  for k, v in values.get("fields", {}).items()]
        self.entries.append({"time": self.now, "sent": sent, "type": type, "dropped": False, "domain": 0,
                             "route": route, "adapter": adapter, "registers": []})
        if fields:
            self.entries[-1]["registers"].append([offset, len(self.registers)])
            self.registers.append({"name": name, "value": 0, "fields": fields})

    # The offset only needs to be different for each register.
    def read(self, route, adapter, name, offset=None, **fields):
        self.add(True, "Read Request", route, adapter)
        self.add(False, "Read Response", route, adapter, name, offset or hash(name), fields=convert(fields))

    def write(self, route, adapter, name, offset=None, **fields):
        self.add(True, "Write Request", route, adapter, name, offset or hash(name), fields=convert(fields))
        self.add(False, "Write Response", route, adapter)

    def event(self, route, adapter, unplug=False, acked=True):
        self.add(False, "Hot Plug Event Packet", route, adapter,
                 fields={"Adapter Num": adapter, "UPG": int(unplug)})
        if acked:
            self.add(True, "Notification Packet", route, adapter,
                     fields={"Event Code": 7, "Event Info": adapter, "PG": 3 if unplug else 2})

    def notify(self, route, info):
        self.add(False, "Notification Packet", route, None, fields={"Event Code": 33, "Event Info": info})

    def contents(self):
        return {"entries": self.entries, "registers": self.registers, "lost": self.lost}


def convert(fields):
    return {k.replace("_", " "): v for k, v in fields.items()}


def find(results, function):
    (result,) = [r for r in results if r["rule"] == function.title]
    return result["checked"], result["failed"], result["problems"]


class Reset(unittest.TestCase):
    def setUp(self):
        self.trace = Trace()
        self.trace.write(HOST, 3, "PORT_CS_19", **{"Downstream Port Reset": 1})

    def check(self, function, lanes=2):
        return find(packets.check_reset(self.trace.contents(), NODES, (0, 0), 3, lanes), function)

    def connect(self):
        self.trace.event(HOST, 3, True)
        self.trace.event(HOST, 3)
        self.trace.event(HOST, 4)

    def test_good(self):
        self.connect()
        self.trace.read(HUB, None, "ROUTER_CS_3", TopologyID_Valid=0)
        # Lane 1 is not used after the lanes are bonded.
        self.trace.event(HOST, 4, True)
        results = packets.check_reset(self.trace.contents(), NODES, (0, 0), 3, 2)
        self.assertEqual([(r["checked"], r["failed"]) for r in results], [(1, 0), (2, 0), (2, 0), (1, 0)])

    def test_nothing_was_reset(self):
        results = packets.check_reset(self.trace.contents(), NODES, (0, 0), 1, 2)
        self.assertEqual([r["checked"] for r in results], [0] * 4)

    def test_no_unplug_event(self):
        self.assertEqual(self.check(packets.unplug_event), (1, 1, ["0-0 adapter 3: there was no unplug event"]))
        # Nothing can be told about these then.
        self.assertEqual(self.check(packets.plug_event), (0, 0, []))
        self.trace.event(HOST, 3)
        self.assertEqual(self.check(packets.default_values), (0, 0, []))

    def test_no_plug_event(self):
        self.trace.event(HOST, 3, True)
        self.trace.event(HOST, 3)
        self.assertEqual(self.check(packets.plug_event), (
            2, 1, ["0-0 adapter 4: there was no plug event after the unplug event"]))
        self.assertEqual(self.check(packets.plug_event, 1), (1, 0, []))

    def test_two_events_in_a_row(self):
        self.connect()
        self.trace.now += 0.1
        self.trace.event(HOST, 3)
        self.assertEqual(self.check(packets.alternating_events), (
            2, 1, ["0-0 adapter 3: there were two plug events in a row"]))

    def test_event_is_sent_again(self):
        self.trace.event(HOST, 3, True, acked=False)
        self.trace.now += 0.3
        self.trace.event(HOST, 3, True)
        self.assertEqual(self.check(packets.alternating_events), (1, 0, []))

    def test_events_after_router_is_back(self):
        """The router does not know that there was an event before it was disconnected."""
        self.trace.event(DISK, 13)
        self.trace.now += 0.1
        self.connect()
        self.trace.event(DISK, 13)
        self.assertEqual(self.check(packets.alternating_events), (3, 0, []))

    def test_default_values(self):
        self.connect()
        self.trace.read(HUB, None, "ROUTER_CS_3", TopologyID_Valid=1)
        self.trace.read(DISK, 1, "LANE_ADP_CS_1", **{"CL1 Enable": 1, "CL2 Enable": 0})
        self.trace.read(DISK, 1, "PATH_CS_0", 16, Valid=1)
        self.assertEqual(self.check(packets.default_values), (2, 2, [
            "0-3: TopologyID Valid in ROUTER_CS_3 is 1",
            "0-703: CL1 Enable in LANE_ADP_CS_1 of adapter 1 is 1, Valid in PATH_CS_0 of adapter 1 is 1"]))

    def test_values_that_were_written(self):
        self.connect()
        self.trace.write(HUB, None, "ROUTER_CS_3", TopologyID_Valid=1)
        self.trace.read(HUB, None, "ROUTER_CS_3", TopologyID_Valid=1)
        # This is for the control packets.
        self.trace.read(HUB, 1, "PATH_CS_0", 1, Valid=1)
        # The others were not reset.
        self.trace.read(HOST, None, "ROUTER_CS_3", TopologyID_Valid=1)
        self.assertEqual(self.check(packets.default_values)[1], 0)


class Sleep(unittest.TestCase):
    def setUp(self):
        self.trace = Trace()

    def check(self, function):
        return find(packets.check_sleep(self.trace.contents(), NODES), function)

    def sleep(self, route, ready=True, notify=True, wakes=1):
        self.trace.write(route, 1, "PORT_CS_19", **{"USB4 Port is Configured": 1, "Enable Wake on Disconnect": wakes})
        self.trace.write(route, None, "ROUTER_CS_5", **{"Enter Sleep": 1, "Enable Wake on USB3": 1})
        self.trace.read(route, None, "ROUTER_CS_6", **{"Sleep Ready": 0})
        if ready:
            self.trace.read(route, None, "ROUTER_CS_6", **{"Sleep Ready": 1})
        if notify:
            self.trace.notify(route, READY)

    def wake(self, route, slept=True, configured=0, usb3=0, **status):
        self.trace.now += 10
        if route != HOST:  # The driver does not read these
            self.trace.read(route, None, "ROUTER_CS_6", **{"Sleep Ready": int(not slept)})
            self.trace.read(route, None, "ROUTER_CS_5", **{"Enter Sleep": int(not slept), "Enable Wake on USB3": usb3})
        self.trace.read(route, 1, "PORT_CS_18", **{"Wake on Connect Status": 0, **status})
        self.trace.read(route, 1, "PORT_CS_19", **{"USB4 Port is Configured": configured, "Enable Wake on USB4 Wake": 1})
        self.trace.write(route, 1, "PORT_CS_19", **{"USB4 Port is Configured": 1, "Enable Wake on Disconnect": 0})

    def test_good(self):
        for _ in range(2):
            self.sleep(HUB)
            self.sleep(HOST)
            self.wake(HOST, **{"Wake on Disconnect Status": 1})
            self.wake(HUB)
        results = packets.check_sleep(self.trace.contents(), NODES)
        # The host has the first version.
        self.assertEqual([(r["checked"], r["failed"]) for r in results], [(4, 0), (2, 0), (4, 0), (4, 0)])

    def test_not_ready(self):
        self.sleep(HUB, ready=False)
        self.assertEqual(self.check(packets.sleep_ready), (0, 0, []))
        self.trace.now += 0.05
        self.trace.read(HUB, None, "ROUTER_CS_6", **{"Sleep Ready": 0})
        self.assertEqual(self.check(packets.sleep_ready), (
            1, 1, ["0-3: Sleep Ready was not set in 55.0 ms, the limit is 50 ms"]))
        self.trace.read(HUB, None, "ROUTER_CS_6", **{"Sleep Ready": 1})
        _, failed, (problem,) = self.check(packets.sleep_ready)
        self.assertEqual(failed, 1)
        self.assertRegex(problem, r"^0-3: Sleep Ready was set after 5\d\.\d ms, the limit is 50 ms$")

    def test_thunderbolt3(self):
        """These have more time if a link is not USB4."""
        def nodes(mode):
            link = {"mode": mode}
            return [{**n, "id": f"0-{n['route']:x}", "parent": p, "link": p and link}
                    for n, p in zip(NODES, (None, "0-0", "0-3"))]
        self.assertEqual(packets.compatible_routers(nodes("usb4")), set())
        self.assertEqual(packets.compatible_routers(nodes("tbt3")), {(0, 0), (0, 3), (0, 0x703)})
        self.sleep(HUB, ready=False)
        self.trace.now += 0.06
        self.trace.read(HUB, None, "ROUTER_CS_6", **{"Sleep Ready": 0})
        for mode, failed in (("usb4", 1), ("tbt3", 0)):
            rule = packets.check_sleep(self.trace.contents(), nodes(mode))[0]
            self.assertEqual(rule["failed"], failed)

    def test_slow_driver(self):
        """The router was ready but it was not asked."""
        self.sleep(HUB, ready=False)
        self.trace.now += 0.2
        self.trace.read(HUB, None, "ROUTER_CS_6", **{"Sleep Ready": 1})
        self.assertEqual(self.check(packets.sleep_ready), (1, 0, []))

    def test_no_notification(self):
        self.sleep(HUB, notify=False)
        # The driver may have stopped receiving before it came.
        self.assertEqual(self.check(packets.sleep_notification), (0, 0, []))
        self.trace.now += 0.1
        self.sleep(HOST)
        self.assertEqual(self.check(packets.sleep_notification), (1, 1, ["0-3: there was no notification"]))

    def test_not_default(self):
        self.sleep(HUB)
        self.sleep(HOST)
        self.wake(HOST, configured=1)
        self.wake(HUB, usb3=1)
        self.assertEqual(self.check(packets.values_after_sleep), (2, 2, [
            "0-3: Enable Wake on USB3 in ROUTER_CS_5 is 1",
            "0-0: USB4 Port is Configured in PORT_CS_19 of adapter 1 is 1"]))

    def test_wrong_wake(self):
        self.sleep(HUB, wakes=0)
        self.wake(HUB, **{"Wake on Disconnect Status": 1})
        self.assertEqual(self.check(packets.wake_status), (
            1, 1, ["0-3 adapter 1: Wake on Disconnect Status is set but Enable Wake on Disconnect was not"]))

    def test_did_not_sleep(self):
        """The values are the old ones then."""
        self.sleep(HUB, wakes=0)
        self.sleep(HOST, wakes=0)
        self.wake(HOST, configured=1, **{"Wake on Disconnect Status": 1})
        self.wake(HUB, slept=False, configured=1, **{"Wake on Disconnect Status": 1})
        for function in packets.values_after_sleep, packets.wake_status:
            self.assertEqual(self.check(function), (0, 0, []))

    def test_only_usb4_routers(self):
        self.sleep("5")
        self.assertEqual(self.check(packets.sleep_ready), (0, 0, []))


class Results(unittest.TestCase):
    def test_add(self):
        first = [{"rule": "x", "section": "1", "target": "port", "checked": 2, "failed": 1, "problems": ["a"]}]
        second = [{**first[0], "failed": 2, "problems": ["a", "b"]}]
        self.assertEqual(packets.add([], first), first)
        self.assertEqual(packets.add(first, second), [{**first[0], "checked": 4, "failed": 3, "problems": ["a", "b"]}])

    def test_sections(self):
        for function in packets.RULES["reset"] + packets.RULES["sleep"]:
            self.assertRegex(function.section, r"^\d+(\.\d+)+$")
            self.assertFalse(function.title.endswith("."))
