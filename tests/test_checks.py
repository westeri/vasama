# SPDX-License-Identifier: MIT
"""Tests of the checks with made up registers and packets."""

import json
import time
import unittest
from unittest import mock

import tbtools

from vasama import agent, checks, spec

from . import test_network
from .test_topology import device

BE = 1 << 8
TCM = 1 << 9
CG3 = 1 << 20
CG4 = 1 << 21

TRAINING = 1 << 26
CL0 = 2 << 26
CLD = 7 << 26
LD = 1 << 14

GEN2_X2 = CL0 | 2 << 20 | 8 << 16
GEN3_X1 = CL0 | 1 << 20 | 4 << 16
GEN3_X2 = CL0 | 2 << 20 | 4 << 16
GEN4_X2 = CL0 | 2 << 20 | 2 << 16

# Supported speeds and widths.
GEN2_SINGLE = 1 << 20 | 8 << 16
GEN3_SINGLE = 1 << 20 | 0xc << 16
GEN3_DUAL = 3 << 20 | 0xc << 16
GEN4_DUAL = 3 << 20 | 0xe << 16


def register(offset, relative_offset, cap_id, value):
    return {"offset": offset, "relative_offset": relative_offset, "cap_id": cap_id, "value": value}


def check(devices, **values):
    # This kernel does not show the DROM, the routers here do not have it.
    state = tbtools.State.parse(json.dumps({
        "format": 1, "tbtools": "0.8.0", "kernel": "6.13.0", "time": 1, "boot_time": 1000,
        "errors": [], "devices": devices, **values,
    }))
    return checks.from_state("host", state)


class InterDomain(unittest.TestCase):
    """Another host behind port 7 of router 703."""

    UUID, PROPERTIES, ERROR = (0xc, 2), (3, 4), (None, 1)

    def setUp(self):
        self.time, self.lines = 1, []

    def packet(self, function, kind, packet_type, sequence, dropped=False, uuid=0x0ed738b6):
        sent = function == "tb_tx"
        self.lines.append(
            f"     kworker/0:1-10      [000] .....    {self.time:.6f}: {function}: type=TB_CFG_PKG_XDOMAIN_{kind},"
            f"{'' if sent else f' dropped={int(dropped)},'} size=8, domain=0, route=70703, data=[{0 if sent else 1 << 31:#010x},"
            f" 0x00070703, {sequence << 27 | 5:#010x}, {uuid:#010x}, 0xbb40ff42, 0xe290c297, 0x07ffb2c0, {packet_type:#010x}]")
        self.time += 0.001

    def request(self, message, answer=True, sequence=0, answered=0, **values):
        self.packet("tb_tx", "REQ", message[0], sequence)
        if answer:
            self.packet("tb_rx", "RESP", message[1], answered, **values)
        self.time += 2

    def check(self):
        self.time += 5
        # Something else that comes later.
        self.packet("tb_tx", "RESP", 6, 0)
        found = check([], trace=self.lines)["findings"]
        self.assertTrue(all((f["node"], f["adapter"]) == ("0-703", 7) for f in found))
        return [(f["severity"], f["message"]) for f in found]

    def test_good(self):
        # It was not ready at first.
        for _ in range(4):
            self.request(self.UUID, answer=False)
        self.request(self.UUID)
        self.request((self.PROPERTIES[0], self.ERROR[1]))
        self.request(self.PROPERTIES)
        self.request(self.PROPERTIES, answer=False)
        self.assertEqual(self.check(), [])

    def test_no_answer(self):
        self.request(self.UUID)
        for _ in range(3):
            self.request(self.PROPERTIES, answer=False)
        self.assertEqual(self.check(), [
            ("error", "Properties Read was sent 3 times to the other host but there was no answer")])

    def test_dropped(self):
        for i in range(3):
            self.request(self.PROPERTIES, sequence=i, answered=i + 1, dropped=True)
        self.assertEqual(self.check(), [
            ("error", "Properties Read was sent 3 times to the other host but the driver dropped all of the"
                      " answers, they have a wrong sequence number"),
            ("note", "The other host does not copy sequence numbers of the requests to the answers")])

    def test_some_dropped(self):
        for i in range(4):
            self.request(self.UUID, answer=i > 1, dropped=True)
        self.assertEqual(self.check(), [
            ("error", "UUID was sent 4 times to the other host but the driver dropped 2 of the answers")])

    def test_other_protocol(self):
        for _ in range(3):
            self.packet("tb_tx", "REQ", 3, 0, uuid=0x798f589e)
        self.assertEqual(self.check(), [])

    def test_still_waiting(self):
        for _ in range(3):
            self.request(self.UUID, answer=False)
        self.time -= 2
        self.assertEqual(check([], trace=self.lines)["findings"], [])


class Links(unittest.TestCase):
    """Link from adapter 7 of 0-1 to adapter 1 of 0-701."""

    def setUp(self):
        # The routers have only the registers that are needed here.
        self.enterContext(mock.patch.object(spec, "RULES", []))
        self.versions = [2, 2]
        self.supported = [GEN4_DUAL, GEN4_DUAL]
        self.target_speed = 0xe
        self.lane0 = self.lane1 = GEN4_X2
        self.port_cs_18 = 0x10 | BE | CG3 | CG4

    def router(self, end, name, route, lane0):
        def lane(number, lane_adp_cs_1):
            registers = [register(2, 2, 0, 1), register(0x36, 0, 1, self.supported[end]),
                         register(0x37, 1, 1, lane_adp_cs_1 | self.target_speed)]
            if number == lane0 and self.versions[end]:
                registers.append(register(0xd2, 0x12, 6, self.port_cs_18))
            return {"adapter": number, "registers": registers}

        version = self.versions[end]
        return device(name, "device", route,
                      usb4_version={"major": version, "minor": 0} if version else None,
                      registers=[register(1, 1, 0, 1 << 8)],
                      adapters=[lane(lane0, self.lane0), lane(lane0 + 1, self.lane1)])

    def findings(self):
        report = check([self.router(0, "0-1", 1, 7), self.router(1, "0-701", 0x701, 1)])
        for f in report["findings"]:
            self.assertEqual((f["host"], f["node"], f["adapter"]), ("host", "0-1", 7))
        return [(f["severity"], f["message"]) for f in report["findings"]]

    def test_mode(self):
        message = "Link to USB4 router 701 is in TBT3-Compatible mode, according to the router the cable"
        # Both ends support Gen 4 but not in this mode.
        self.lane0 = self.lane1 = GEN3_X2
        for cable, text in (0x01, "does not support USB4"), (0x20, "supports USB4"):
            self.port_cs_18 = TCM | BE | CG3 | cable
            self.assertEqual(self.findings(), [("warning", f"{message} {text}")])
        # Always the case with older routers.
        self.versions[1] = 0
        self.assertEqual(self.findings(), [])

    def test_speed(self):
        def runs_at(severity, current, supported, reason=""):
            self.assertEqual(self.findings(), [(
                severity,
                f"Link to router 701 runs at {current} Gb/s but both ends support {supported} Gb/s{reason}",
            )])

        self.assertEqual(self.findings(), [])
        self.lane0 = self.lane1 = GEN3_X2
        runs_at("warning", 20, 40)
        self.port_cs_18 &= ~CG4
        runs_at("note", 20, 40, ", according to the router the cable does not support more")
        # Slower than the cable too.
        self.lane0 = self.lane1 = GEN2_X2
        runs_at("warning", 10, 40)
        self.target_speed = 0x8
        runs_at("note", 10, 40, ", the target link speed is limited")
        # The other end does not support more.
        self.supported[1] = GEN2_SINGLE
        self.assertEqual(self.findings(), [])

    def test_older_routers(self):
        self.supported = [GEN3_DUAL, GEN3_DUAL]
        self.versions = [1, 1]
        # These do not know what the cable supports.
        self.port_cs_18 = 0x10 | BE
        self.lane0 = self.lane1 = GEN3_X2
        self.assertEqual(self.findings(), [])
        self.lane0 = self.lane1 = GEN2_X2
        self.assertEqual(len(self.findings()), 1)
        # Lane 0 is just leaving a low power state.
        self.lane0 = GEN2_X2 & ~CL0 | TRAINING
        self.assertEqual(len(self.findings()), 1)
        routers = [self.router(0, "0-1", 1, 7), self.router(1, "0-701", 0x701, 1)]
        self.assertEqual(check(routers)["readable"], ["0-1", "0-701"])
        # The link is not up, so it is not known if there still is the problem.
        self.lane1 = self.lane0
        self.assertEqual(self.findings(), [])
        routers = [self.router(0, "0-1", 1, 7), self.router(1, "0-701", 0x701, 1)]
        self.assertEqual(check(routers)["readable"], ["0-1"])

    def test_width(self):
        def uses_one(severity, reason):
            self.assertEqual(self.findings(), [(
                severity, f"Link to router 701 uses one lane but both ends support two, {reason}")])

        self.supported = [GEN3_DUAL, GEN3_DUAL]
        self.lane0 = self.lane1 = GEN3_X1
        uses_one("warning", "the lanes are not bonded")
        self.lane1 = CLD
        uses_one("warning", "lane 1 is not up")
        # Single lane device that has support for two lanes in the registers.
        self.port_cs_18 &= ~BE
        self.assertEqual(self.findings(), [])
        self.lane1 = CLD | LD
        uses_one("note", "lane 1 is disabled")
        self.supported[1] = GEN3_SINGLE
        self.assertEqual(self.findings(), [])


ROUTER_CS_5, ROUTER_CS_6 = 5, 6
LANE_ADP_CS_1, PORT_CS_1, PORT_CS_18, PORT_CS_19 = 0x37, 0x9d, 0xae, 0xaf
CONFIGURED = 1 << 3
WAKE_ON_DISCONNECT = DISCONNECTED = 1 << 17
WAKE_ON_USB4 = 1 << 18


HOST_ROUTER = device(
    "0-0", "device", 0,
    registers=[register(ROUTER_CS_5, ROUTER_CS_5, 0, 0), register(ROUTER_CS_6, ROUTER_CS_6, 0, 0)],
    adapters=[{"adapter": 3, "registers": [
        register(2, 2, 0, 1), register(LANE_ADP_CS_1, 1, 1, 0), register(PORT_CS_1, 1, 6, 0),
        register(PORT_CS_18, 0x12, 6, 0), register(PORT_CS_19, 0x13, 6, 0),
    ]}],
)


@unittest.skipUnless(hasattr(tbtools.State, "port_operations"), "tbtools is too old")
class Trace(unittest.TestCase):
    """Host router that has a device router behind lane adapter 3."""

    def setUp(self):
        self.lines = []
        self.ms = 0

    def packet(self, write, route, space, adapter, offset, data):
        function = ("tb_tx: type=TB_CFG_PKG_WRITE," if write
                    else "tb_rx: type=TB_CFG_PKG_READ, dropped=0,")
        address = space << 25 | adapter << 19 | 1 << 13 | offset
        self.lines.append(
            f"     kworker/0:1-10      [000] .....    {self.ms // 1000}.{self.ms % 1000:03}000:"
            f" {function} size=4, domain=0, route={route:x}, offset={offset:#x}, len=1,"
            f" port={adapter}, config={space:#x}, seq=0,"
            f" data=[0x00000000, {route:#010x}, {address:#010x}, {data:#010x}]")

    def device(self):
        """The device router answers."""
        self.packet(False, 3, 2, 1, 0, 0x0b268087)

    def sleep(self, port_cs_19):
        self.packet(True, 0, 1, 3, PORT_CS_19, port_cs_19)
        self.packet(True, 0, 2, 0, ROUTER_CS_5, 1)
        self.packet(False, 0, 2, 0, ROUTER_CS_6, 1)
        self.ms += 60_000
        # This is lost in the sleep.
        self.packet(False, 0, 1, 3, PORT_CS_19, WAKE_ON_USB4)

    def wake_status(self, value):
        self.packet(False, 0, 1, 3, PORT_CS_18, value)

    def lane(self, state, ms):
        for _ in range(ms // 100):
            self.packet(False, 0, 1, 3, LANE_ADP_CS_1, state)
            self.ms += 100

    def check(self):
        report = check([HOST_ROUTER], trace=self.lines)
        self.assertEqual(report["skipped"], [])
        return report["findings"]

    def test_survives_sleep(self):
        self.device()
        self.sleep(CONFIGURED | WAKE_ON_USB4)
        self.lane(TRAINING, 100)
        self.lane(CL0, 100)
        self.device()
        self.ms += 10_000
        self.device()
        self.assertEqual(self.check(), [])

    def test_not_configured(self):
        # For example another host.
        self.device()
        self.sleep(0)
        self.ms += 10_000
        self.device()
        self.assertEqual(self.check(), [])

    def test_training(self):
        self.device()
        self.sleep(CONFIGURED | WAKE_ON_USB4)
        self.wake_status(0)
        self.lane(CLD, 100)
        self.lane(TRAINING, 900)
        self.ms += 3100
        self.device()
        (f,) = self.check()
        self.assertEqual(f["message"], "Router 3 was lost in sleep and came back 4100.000 ms after"
                                       " the wake up, the link did not finish training")
        self.assertEqual((f["severity"], f["node"], f["adapter"]), ("warning", "0-0", 3))
        self.assertEqual((f["timestamp"], f["time"]), (60, 1060))

    def test_unplugged(self):
        for port_cs_19, port_cs_18, severity, reason in (
            (WAKE_ON_DISCONNECT, DISCONNECTED, "note", "it was disconnected during the sleep"),
            (WAKE_ON_DISCONNECT, 0, "warning", "there was no disconnect"),
            # The status does not tell anything if the wake is not enabled.
            (0, 0, "note", "this is normal if it was unplugged"),
        ):
            with self.subTest(reason=reason):
                self.setUp()
                self.device()
                self.sleep(CONFIGURED | port_cs_19)
                self.lane(CLD, 500)
                self.ms += 5000
                self.wake_status(port_cs_18)
                (f,) = self.check()
                self.assertEqual((f["severity"], f["message"]), (
                    severity, f"Router 3 was lost in sleep and did not come back, {reason}"))

    def test_sleeps_again(self):
        # The router did not have time to answer.
        self.device()
        self.sleep(CONFIGURED)
        self.ms += 100
        self.sleep(0)
        self.assertEqual(self.check(), [])

    def test_child_route(self):
        self.assertEqual(checks.child_route(0, 3), 3)
        self.assertEqual(checks.child_route(3, 5), 0x503)
        self.assertEqual(checks.child_route(0x503, 1), 0x10503)

    def operation(self, opcode, ms, done=False):
        """Port operation of the first retimer that is polled this long."""
        value = int.from_bytes(opcode, "little")
        self.packet(True, 0, 1, 3, PORT_CS_1 + 1, value)
        self.packet(True, 0, 1, 3, PORT_CS_1, 0x81120408)
        self.packet(False, 0, 1, 3, PORT_CS_1, 0x01120408)
        for i in range(ms // 5):
            self.ms += 5
            self.packet(True, 0, 1, 3, PORT_CS_1, 0x80120408)
            self.packet(False, 0, 1, 3, PORT_CS_1, 0x00120408)
            self.packet(False, 0, 1, 3, PORT_CS_1 + 1, 0 if done and i == ms // 5 - 1 else value)

    def test_operations(self):
        self.operation(b"GNSS", 50, done=True)
        self.assertEqual(self.check(), [])
        self.operation(b"GNSS", 500)
        self.operation(b"GNSS", 495)
        (f,) = self.check()
        self.assertEqual((f["severity"], f["node"], f["adapter"], f["retimer"]), ("error", "0-0", 3, 1))
        self.assertEqual(f["message"],
                         "GET_NVM_SECTOR_SIZE did not complete in 500.000 ms, happened 2 times")

    def test_overwritten(self):
        self.device()
        report = check([device("0-0", "device", 0)],
                       trace=["# entries-in-buffer/entries-written: 1/10   #P:4", *self.lines])
        self.assertIn({"check": "Older part of the trace", "reason": "9 entries were overwritten"},
                      report["skipped"])

    def test_no_trace(self):
        report = check([device("0-0", "device", 0)])
        self.assertEqual(report["findings"], [])
        # The rest only need the registers.
        self.assertEqual([s["reason"] for s in report["skipped"]], ["no trace"] * 3)


@unittest.skipUnless(hasattr(tbtools.State, "port_operations"), "tbtools is too old")
def messages(*lines):
    return [{"time": 1000 + t, "timestamp": t, "level": 4, "text": text} for t, text in lines]


class Options(unittest.TestCase):
    def find(self, line):
        lines = messages((0, "Linux version"), (1, f"Kernel command line: {line}"), (2, "WARNING: x"))
        return [f["message"].split(" is in ")[0] for f in checks.option_findings("host", lines)]

    def test_options(self):
        self.assertEqual(self.find("root=/dev/sda2 quiet thunderbolt.dyndbg=+p thunderbolt.clx=1 pcie_aspm=force"), [])
        self.assertEqual(self.find("quiet pcie_aspm=off thunderbolt.clx=0 thunderbolt.host-reset=n intel_idle.max_cstate=1"),
                         ["pcie_aspm=off", "thunderbolt.clx=0", "thunderbolt.host-reset=n", "intel_idle.max_cstate=1"])
        # The last one is used, and init gets the ones that are after the dashes.
        self.assertEqual(self.find("thunderbolt.clx=0 thunderbolt.clx=1 -- pcie_aspm=off"), [])
        self.assertEqual(checks.option_findings("host", []), [])

    def test_order(self):
        result = {"host": "host", "findings": ["registers"]}
        lines = messages((1, "Kernel command line: pcie_aspm=off"), (2, "WARNING: x"))
        first, second, third = checks.add_kernel(result, lines)["findings"]
        self.assertEqual((first["message"], third), ("WARNING: x", "registers"))
        self.assertEqual((second["severity"], second["host"], second["time"], second["node"]), ("note", "host", 1001, None))
        # This is not something that the kernel reports.
        self.assertEqual(len(checks.kernel_findings("host", lines)), 1)


class Kernel(unittest.TestCase):
    def find(self, *lines):
        return [(f["severity"], f["timestamp"], f["count"], f["message"])
                for f in checks.kernel_findings("host", messages(*lines))]

    def test_warnings(self):
        where = "drivers/foo/bar.c:12 at foo_bar+0x7c/0xb0 [foo]"
        self.assertEqual(self.find(
            (1, "------------[ cut here ]------------"),
            (1, f"WARNING: {where}, CPU#3: kworker/u16:4/705"),
            (2, f"WARNING: {where}, CPU#0: python3/813"),
            (3, "WARNING: drivers/foo/bar.c:15 at foo_bar+0x8c/0xb0 [foo], CPU#0: python3/813"),
            (4, "WARNING: CPU: 1 PID: 12 at kernel/foo.c:1 foo+0x1/0x2"),
            (5, "WARNING: possible circular locking dependency detected"),
            (6, f"WARNING: {where}, CPU#2: python3/813"),
            (7, "foo 0-1: failed to read, DEBUG: 1"),
            (8, "WARNING: kernel stack frame pointer at 0000000000000001 in foo:0 has bad value 0"),
        ), [
            ("warning", 6, 3, f"WARNING: {where}"),
            ("warning", 5, 1, "WARNING: possible circular locking dependency detected"),
            ("warning", 4, 1, "WARNING: kernel/foo.c:1 foo+0x1/0x2"),
            ("warning", 3, 1, "WARNING: drivers/foo/bar.c:15 at foo_bar+0x8c/0xb0 [foo]"),
        ])

    def test_crashes(self):
        # Only the first line of each crash.
        self.assertEqual(self.find(
            (1, "BUG: kernel NULL pointer dereference, address: 0000000000000010"),
            (1.1, "Oops: Oops: 0000 [#1] SMP"),
            (1.2, "Kernel panic - not syncing: Fatal exception"),
            (200, "INFO: task foo:12 blocked for more than 120 seconds."),
            (300, "watchdog: BUG: soft lockup - CPU#1 stuck for 26s! [foo:12]"),
            (330, "watchdog: BUG: soft lockup - CPU#1 stuck for 52s! [foo:12]"),
            (350, "watchdog: CPU3: Watchdog detected hard LOCKUP on cpu 3"),
            (400, "rcu: INFO: rcu_preempt detected stalls on CPUs/tasks:"),
        ), [
            ("error", 400, 1, "rcu: INFO: rcu_preempt detected stalls on CPUs/tasks:"),
            ("error", 350, 1, "watchdog: CPU3: Watchdog detected hard LOCKUP on cpu 3"),
            ("error", 330, 2, "watchdog: BUG: soft lockup - CPU#1 stuck for 52s! [foo:12]"),
            ("error", 200, 1, "INFO: task foo:12 blocked for more than 120 seconds."),
            ("error", 1, 1, "BUG: kernel NULL pointer dereference, address: 0000000000000010"),
        ])


class Live(test_network.Network):
    """The collector checks what it has saved."""

    def setUp(self):
        super().setUp()
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        self.database = self.server.collector.database

    def send_state(self, **values):
        contents = {"format": 1, "tbtools": "0.8.0", "kernel": "7.4.0", "time": 1, "boot_time": 1000,
                    "errors": [], "devices": [HOST_ROUTER], **values}
        self.assertEqual(self.client.post("/agent/full-state", json.dumps(contents).encode()), 204)

    def add_trace(self, when):
        """Adds a trace where the port operation starts ten seconds before the end."""
        trace = Trace()
        trace.setUp()
        trace.operation(b"GNSS", 500)
        trace.ms = 10_000
        trace.device()
        return self.database.add_trace(when, "lab2", {
            "entries": [{"time": when - 1}], "raw": "\n".join(trace.lines)})

    def checks(self, when=None):
        shown = json.loads(self.get("/api/lab" if when is None else f"/api/lab?time={when:.1f}")[1])
        self.sequence = shown["sequence"]
        (found,) = shown["checks"]
        return found

    def is_changed(self):
        collector = self.server.collector
        return collector.sequence() != self.sequence

    def boot(self, name, when):
        self.database.add_log("lab2", name, [
            {"seq": 0, "time": when + 5, "timestamp": 5, "level": 6, "text": "hello"}])

    def test_from_topology(self):
        """These are shown right away, but are in the history only if they last."""
        what, message = "Access to alpha", "Could not read: Connection timed out"
        broken = test_network.host(errors=["0-0: Connection timed out"])
        collector, notified = self.server.collector, []

        def events():
            return [(e["action"], e["what"], e["details"]) for e in self.database.events(100) if e["action"] in ("found", "gone")][::-1]

        with (unittest.mock.patch("vasama.history.title", lambda node: "alpha"),
              unittest.mock.patch.object(collector.notifier, "send", lambda *args: notified.append(args[:2]))):
            self.send(self.client, broken)
            (finding,) = self.checks()["findings"]
            self.assertEqual((finding["severity"], finding["message"], finding["node"], finding["host"]),
                             ("error", message, "0-0", "lab2"))
            self.assertEqual((events(), notified), ([], []))
            agent, = collector.agents
            with unittest.mock.patch("vasama.collector.SETTLED", 0):
                collector.update_lasting(agent)
                self.assertTrue(self.is_changed())
                self.send(self.client, {**broken, "time": 2})
                self.assertEqual(events(), [("found", what, message)])
                self.assertEqual(notified, [("problem", f"{what} of lab2")])
            # The collector does not remember after it is started again, but the history does.
            collector.since.clear()
            self.send(self.client, test_network.host(time=3))
            self.assertEqual(events(), [("found", what, message), ("gone", what, message)])
            self.assertEqual(self.checks()["findings"], [])
            # Went away too soon.
            self.send(self.client, {**broken, "time": 4})
            self.send(self.client, test_network.host(time=5))
            with unittest.mock.patch("vasama.collector.SETTLED", 0):
                collector.update_lasting(agent)
            self.assertEqual((len(events()), len(notified)), (2, 1))

    def test_checks(self):
        self.send(self.client, test_network.host())
        found = self.checks()
        self.assertEqual((found["findings"], found["trace"]), ([], None))
        self.assertEqual(found["skipped"], [
            {"check": "Everything", "reason": "state of the host was not saved"}])

        self.send_state()
        self.assertTrue(self.is_changed())
        found = self.checks()
        self.assertEqual([s["reason"] for s in found["skipped"]], ["no trace"] * 3)

        # The registers can be different even if the topology is not.
        self.send_state()
        self.assertTrue(self.is_changed())
        # Nothing new was found.
        self.send(self.client, test_network.host(nodes=[]))
        self.checks()
        self.send_state()
        self.checks()
        self.server.collector.update_problems("lab2")
        self.assertFalse(self.is_changed())

        now = time.time()
        number = self.add_trace(now)
        found = self.checks()
        (f,) = found["findings"]
        self.assertEqual((f["host"], f["severity"], f["retimer"]), ("lab2", "error", 1))
        self.assertAlmostEqual(f["time"], now - 11, places=3)
        self.assertEqual((found["trace"], found["skipped"]), (number, []))
        self.assertEqual(self.checks(now + 1)["findings"], [f])
        # The one that is saved without a trace does not hide it.
        topology = self.database.last_topology("lab2")[0]
        contents = json.dumps({"format": 1, "tbtools": "0.8.0", "kernel": "7.4.0", "time": 1,
                               "errors": [], "devices": [HOST_ROUTER]}).encode()
        self.database.add_state(time.time() + 1, "lab2", topology, "saved", contents)
        self.assertEqual(self.checks()["trace"], number)

    def test_problems_in_history(self):
        found, skipped, readable = [], [], ["0-0", "0-1"]

        def check(name, contents, trace, settled):
            return {"host": name, "findings": list(found), "skipped": list(skipped), "rules": None, "drom": {},
                    "readable": list(readable)}

        def send(host, age=0):
            self.client.post("/agent/state", json.dumps(host).encode(), age)
            self.client.post("/agent/full-state", b'{"format": 1, "devices": []}', age)

        def events(show="found"):
            return [(e["action"], e["what"], e["details"]) for e in reversed(self.database.events(100, show))]

        def problem(message, adapter=None, severity="warning", **values):
            return {**checks.finding(severity, message, 0, 0, adapter), "node": "0-0", "time": None, **values}

        notified = []
        self.server.collector.notifier.send = lambda *values: notified.append(values[:2])
        (router,) = test_network.host()["nodes"]
        device = {**router, "id": "0-1", "route": 1, "uuid": test_network.PEER_UUID, "name": "Hub", "parent": "0-0",
                  "parent_adapter": 1}
        both, alone = test_network.host(nodes=[router, device]), test_network.host()
        first, error, link = ("found", "Problem in 0001:0001 (0-0) adapter 3", "a"), (
            "found", "Problem in 0001:0001 (0-0)", "b"), ("found", "Problem in Hub (0-1)", "slow")
        found += [problem("a", 3), problem("slow", 1, link_to=1), problem("in the trace", timestamp=5)]
        with unittest.mock.patch("vasama.checks.from_contents", check):
            send(both)
            self.assertEqual(events(), [])  # Something can still change
            with unittest.mock.patch("vasama.collector.SETTLED", 0):
                send(both)
                self.assertEqual(events(), [first, link])
                self.assertEqual(notified, [])
                # The same ones are not told again.
                found.append(problem("b", severity="error"))
                send(both)
                self.assertEqual(events(), [first, link, error])
                self.assertEqual(notified, [("problem", "Problem in 0001:0001 (0-0) of lab2")])
                # The device went away, its problems did not.
                del found[:]
                found += [problem("a", 3), problem("b", severity="error")]
                readable.remove("0-1")
                send(alone)
                self.assertEqual(len(events()), 3)
                # Nothing is known about these.
                del found[:], readable[:]
                send(alone)
                readable.append("0-0")
                skipped.append({"check": "Contents of the DROM", "reason": "why"})
                send(alone)
                self.assertEqual(len(events()), 3)
                # There usually is no trace.
                skipped[0]["check"] = "Operations that do not complete"
                send(alone)
                gone = [("gone", *e[1:]) for e in (first, error)]
                self.assertEqual(events(), [first, link, error, *gone])
                # It came back, one of them did not.
                found.append(problem("a", 3))
                readable.append("0-1")
                send(both)
                self.assertEqual(events()[5:], [("gone", *link[1:]), first])
                self.assertEqual(self.database.open_problems("lab2"), [first[1:]])
        self.assertEqual(len(notified), 1)
        # These states stay, so that the page can show what was wrong.
        times = {t for t, in self.database.connection.execute("SELECT time FROM states")}
        self.assertLessEqual({e["time"] for e in self.database.events(100, "found")}, times)
        self.assertEqual(self.get("/api/events?show=found")[0], 200)
        offline = self.database.events(1)[0]["time"] + 1
        self.database.add_events(offline, "lab2", [("removed", "Agent", "offline")])
        self.database.add_events(offline + 1, "lab2", [("found", "Problem", "x")])
        self.assertEqual(self.database.offline_since("lab2", offline + 2), offline)

    def test_boot(self):
        now = time.time()
        self.send(self.client, test_network.host())
        self.send_state()
        self.boot("a", now - 100)
        self.add_trace(now - 50)
        self.assertEqual(len(self.checks()["findings"]), 1)
        # This is from the previous one.
        self.boot("b", now - 20)
        self.assertEqual(self.checks()["findings"], [])
        self.add_trace(now - 10)
        self.assertEqual(len(self.checks()["findings"]), 1)

    def test_trace_in_state(self):
        trace = Trace()
        trace.setUp()
        trace.operation(b"GNSS", 500)
        self.send(self.client, test_network.host())
        self.send_state(trace=trace.lines)
        found = self.checks()
        self.assertEqual((found["findings"][0]["time"], found["trace"]), (1000, None))
        # The last one is used.
        self.add_trace(time.time() - 60)
        self.assertEqual(self.checks()["trace"], None)
        number = self.add_trace(time.time())
        self.assertEqual(self.checks()["trace"], number)
        self.boot("a", time.time())
        found = self.checks()
        self.assertEqual(found["findings"], [])
        self.assertEqual([s["reason"] for s in found["skipped"]], ["no trace"] * 3)

    def test_invalid_state(self):
        self.send(self.client, test_network.host())
        self.assertEqual(self.client.post("/agent/full-state", b'{"format": 1, "devices": []}'), 204)
        found = self.checks()
        self.assertEqual(found["findings"], [])
        self.assertEqual(found["skipped"][0]["check"], "Everything")

    def test_tbtools_panics(self):
        """A state can have anything, and everything else must still work."""
        self.send(self.client, test_network.host())
        self.send_state()
        before = self.database.state_at("lab2", time.time())["id"]
        (adapter,) = HOST_ROUTER["adapters"]
        self.send_state(devices=[{**HOST_ROUTER, "adapters": [{**adapter, "paths": [register(0x10, 1, 0, 0), register(0x11, 2, 0, 0)]}]}])
        (skipped,) = self.checks()["skipped"]
        self.assertEqual(skipped["check"], "Everything")
        self.assertIn("tbtools could not read the state: ", skipped["reason"])
        after = self.database.state_at("lab2", time.time())["id"]
        for path, status in (("search?text=adapter", 200), (f"report?host=lab2&time={time.time():.1f}", 200),
                             (f"compare?before={before}&after={after}", 400),
                             (f"registers?state={after}&device=0-0&uuid={HOST_ROUTER['unique_id']}&adapter=3&space=path", 400)):
            with self.subTest(path):
                self.assertEqual(self.get(f"/api/{path}")[0], status)

    def test_kernel(self):
        def send(boot, seq, text, level=4):
            now = time.time()
            body = {"boot": boot, "now": now, "messages": [
                {"seq": seq, "time": now, "timestamp": 100 + seq, "level": level, "text": text}]}
            self.assertEqual(self.client.request("/agent/log", json.dumps(body).encode())[0], 200)

        def crashes(query=""):
            return json.loads(self.get(f"/api/crashes{query}")[1])

        notified = []
        self.server.collector.notifier.send = lambda *values: notified.append(values[:2])
        self.send(self.client, test_network.host())
        send("a", 0, "thunderbolt 0-1: new device found", 6)
        self.assertEqual(self.checks()["findings"], [])
        before = crashes()
        self.assertEqual(before["findings"], [])
        send("a", 1, "something failed")
        self.assertFalse(self.is_changed())
        for i in (2, 3):
            send("a", i, f"WARNING: foo.c:1 at foo+0x1/0x2, CPU#{i}: foo/{i}")
            self.assertTrue(self.is_changed())
            # This works without the state too.
            (found,) = self.checks()["findings"]
            self.assertEqual((found["count"], found["node"], found["severity"]), (i - 1, None, "warning"))
            self.assertEqual((found["first"]["timestamp"], found["timestamp"]), (102, 100 + i))
        found = crashes(f"?after={before['last']}")
        self.assertEqual([(f["host"], f["count"]) for f in found["findings"]], [("lab2", 2)])
        self.assertEqual(crashes(f"?after={found['last']}")["findings"], [])
        self.assertEqual(self.get("/api/crashes?after=x")[0], 400)
        self.assertEqual(notified, [])
        for i in (4, 5):
            send("a", i, "BUG: foo")
        self.assertEqual(notified, [("crash", "Kernel of lab2 crashed")])
        # Each of them is in the history only once.
        def events():
            return [(e["action"], e["what"], e["details"])
                    for e in json.loads(self.get("/api/lab")[1])["history"] if e["what"] in ("Kernel", "Host")]
        found = [("error", "Kernel", "BUG: foo"), ("warning", "Kernel", "WARNING: foo.c:1 at foo+0x1/0x2")]
        self.assertEqual(events(), found)
        (event,) = json.loads(self.get("/api/events?show=problems&count=1")[1])
        self.assertEqual(event["details"], "BUG: foo")
        (event,) = json.loads(self.get(
            f"/api/events?show=problems&before={event['time']}&before_id={event['id']}")[1])
        self.assertEqual(event["details"], "WARNING: foo.c:1 at foo+0x1/0x2")
        self.assertEqual(json.loads(self.get("/api/events?show=notes&around=5")[1]), [])
        for query in ("show=x", "before=x", "foo=1", "count=-1"):
            self.assertEqual(self.get(f"/api/events?{query}")[0], 400)
        # These were before the boot.
        when = time.time()
        time.sleep(0.2)
        body = {"boot": "b", "now": time.time(), "messages": [
            {"seq": 0, "time": time.time(), "timestamp": 0, "level": 6, "text": "hello"}]}
        self.client.request("/agent/log", json.dumps(body).encode())
        self.assertEqual(self.checks()["findings"], [])
        self.assertEqual(len(self.checks(when)["findings"]), 2)
        self.assertEqual(events(), [("booted", "Host", ""), *found])

    def test_crash(self):
        def message(when, timestamp, text):
            return {"time": when, "timestamp": timestamp, "level": 4, "text": text}

        def events():
            return [(e["action"], e["details"]) for e in json.loads(self.get("/api/lab")[1])["history"]]

        self.send(self.client, test_network.host())
        now = time.time()
        # The last ones were not sent before it crashed.
        self.database.add_log("lab2", "a", [{"seq": 7, **message(now - 100, 50, "WARNING: x")}])
        self.database.add_log("lab2", "b", [{"seq": 0, **message(now - 20, 1, "hello")}])
        crash = [message(now - 99, 50, "WARNING: x"), message(now - 98, 51, "BUG: y")]
        for _ in range(2):  # The same is sent each time
            agent.send_crashes(self.client, [crash])
            self.assertEqual(events(), [("error", "BUG: y")])
        self.assertEqual(self.database.next_message("lab2", "a"), 9)
        self.assertEqual(self.checks()["findings"], [])
        found = checks.kernel_findings("lab2", self.database.warnings("lab2", now - 50))
        self.assertEqual([(f["message"], f["count"]) for f in found], [("BUG: y", 1), ("WARNING: x", 1)])
        # The command line is found from the current boot only.
        for boot, option in (("c", "quiet"), ("d", "pcie_aspm=off")):
            self.database.add_log("lab2", boot, [{"seq": 0, **message(now - 10 + (boot == "d"), 1, f"Kernel command line: {option}"), "level": 5}])
            self.assertEqual(len(checks.option_findings("lab2", self.database.warnings("lab2", now))), int(boot == "d"))
        # Nothing is known about this one.
        agent.send_crashes(self.client, [[message(now - 5000, 60, "BUG: z")]])
        self.assertEqual(events(), [("error", "BUG: y"), ("error", "BUG: z")])
        for body in (b"{}", b'{"now": 1, "messages": []}'):
            self.assertEqual(self.client.post("/agent/crash", body), 400)


# These are run already.
for _name in dir(test_network.Network):
    if _name.startswith("test_") and _name not in vars(Live):
        setattr(Live, _name, None)


if __name__ == "__main__":
    unittest.main()
