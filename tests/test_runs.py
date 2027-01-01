# SPDX-License-Identifier: MIT
"""Runs the tests of the collector on two hosts that are not real."""

import argparse
import contextlib
import io
import json
import pathlib
import sqlite3
import tempfile
import threading
import time
import unittest
import unittest.mock

from vasama import changes, client, collector, lab, links, runs, states, streams, strips, switches, tests, traces
from vasama.tests import display as display_test, link as link_test, plug as plug_test, powercut, reset as reset_test
from vasama.tests import reboot as reboot_test, suspend as suspend_test, swap as swap_test

from . import test_packets
from .test_page import BUSES
from .test_topology import HOST_UUID, PEER_UUID

LINK = {"mode": "USB4", "rx_speed": 20, "rx_lanes": 2, "tx_speed": 20, "tx_lanes": 2}
RETRAIN, MARGINING = "retrain", "margining"
STATE = json.dumps({"format": 1, "devices": []})
LATENCY = {"count": 5, "typical": 10.5, "slow": 12, "worst": 40, "pause": 80}


def port(adapter, **values):
    return {"adapter": adapter, "state": None, "upstream": False, "route": None, "speeds": [2, 3],
            "target_speed": 3, "lanes": 2, "credits": None, "cl_states": None, **values}


def node(name, uuid, **values):
    return {
        "id": name, "kind": "router", "domain": 0, "route": 0, "uuid": uuid, "vendor_id": 1,
        "device_id": 1, "vendor": None, "name": None, "generation": 4, "usb4_version": 1,
        "nvm_version": None, "authorized": None, "link": None, "ports": [], "adapters": [],
        "parent": None, "parent_adapter": None, "retimers": [], **values,
    }


def retimer(adapter, index):
    return {"id": f"0-0:{adapter}.{index}", "adapter": adapter, "index": index, "vendor_id": 1,
            "device_id": 2, "vendor": None, "nvm_version": None, "margins": None}


def peer(name, uuid, adapter):
    return node(name, uuid, kind="xdomain", route=int(name[2:]), link=LINK, parent="0-0",
                parent_adapter=adapter)


def device(name, uuid, parent="0-0", adapter=1):
    return node(name, uuid, route=int(name[2:]), link=LINK, parent=parent, parent_adapter=adapter)


def host(uuid, *nodes, adapter=1, retimers=()):
    return {
        "name": "", "complete": True, "kernel": "7.4.0", "time": 1, "errors": [], "tunnels": [],
        "nodes": [node("0-0", uuid, ports=[port(adapter)], retimers=list(retimers)), *nodes],
    }


def margin(value=50, **values):
    return {"lane": 0, "margin": "low", "eye": None, "value": value, "unit": "mV", "exceeds": False,
            "limit": 100, "speed": 3, "ber": 1e-6, **values}


class Runs(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = collector.Store(pathlib.Path(directory.name))
        self.store.write(self.store.agents, {"a": {"name": "lab1"}, "b": {"name": "lab2"}})
        self.collector = self.start_collector()
        self.commands = []  # Host and command
        self.ended = False
        self.growth, self.reads = {}, {}
        self.now = {}  # What is sent after the host is asked to read the topology
        # What the agents tell each time they wait for a request, the tests can remove some of these.
        self.allowed = {agent: ["registers", "changes", "data", "suspend", "hibernate", "reboot", "refresh",
                                "trace", "disks"] for agent in "ab"}
        self.addCleanup(setattr, self, "ended", True)
        self.answer = lambda name, command: {}
        for name, value in (("SETTLE", 0.01), ("LINK_WAIT", 0.3), ("LOG_WAIT", 0)):
            patch = unittest.mock.patch.object(runs, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def start_collector(self):
        started = collector.Collector(self.store)
        self.addCleanup(started.database.close)
        return started

    def later(self, delay, function, *args):
        timer = threading.Timer(delay, function, args)
        timer.start()
        self.addCleanup(timer.join)  # It needs the database

    def connect(self, first=None, second=None):
        self.hosts = {
            "a": first or host(HOST_UUID, peer("0-1", PEER_UUID, 1)),
            "b": second or host(PEER_UUID, peer("0-3", HOST_UUID, 3), adapter=3),
        }
        for agent in self.hosts:
            self.send(agent)
            threading.Thread(target=self.serve, args=(agent,), daemon=True).start()
        for _ in range(100):
            if all(h["changeable"] for h in self.collector.lab()["hosts"]):
                return
            time.sleep(0.01)
        self.fail("the agents do not wait for requests")

    def send(self, agent, data=None):
        self.collector.is_approved(agent, "", "")
        self.collector.update(agent, json.loads(json.dumps(data or self.hosts[agent])))

    def serve(self, agent):
        name = {"a": "lab1", "b": "lab2"}[agent]
        while not self.ended:
            request = self.collector.take_request(agent, self.allowed[agent])
            if not request:
                return
            command = request["command"]
            if command == lab.REFRESH:
                # The earlier one can be less than a second old, and that is accepted too.
                self.send(agent, {**(self.now.get(agent) or self.hosts[agent]), "time": time.time()})
                self.collector.set_result(agent, {"id": request["id"], "done": True, "message": "", "margins": []})
                continue
            if traces.is_read(command):
                self.collector.set_result(agent, {"id": request["id"], "done": True, "message": "", "trace": self.trace})
                continue
            if states.is_read(command):
                self.collector.set_result(agent, {"id": request["id"], "done": True, "message": "", "state": STATE})
                continue
            if command["operation"] == "registers":
                self.collector.set_result(agent, self.counters(name, request["id"]))
                continue
            self.commands.append((name, command))
            result = {"id": request["id"], "done": True, "message": "", "margins": []}
            if command["operation"] == MARGINING:
                result["margins"] = [margin()]
            if streams.is_test(command):
                result["data"] = [self.data(e, command) for e in command["ends"]] if command["step"] in (
                    "latency", "run") else []
            self.collector.set_result(agent, {**result, **self.answer(name, command)})

    def counters(self, name, number):
        """Returns the error counters of the port. They grow each time they are read."""
        self.reads[name] = self.reads.get(name, -1) + 1
        values = [base + step * self.reads[name] for base, step in self.growth.get(name, ((5, 0),) * 3)]
        return {"id": number, "done": True, "message": "", "registers": [
            {"offset": i, "name": register, "place": None, "values": [value], "fields": []}
            for i, (register, value) in enumerate(zip(("ADP_CS_6", "ADP_CS_7", "ADP_CS_8"), values), 6)]}

    @staticmethod
    def data(e, command, **values):
        latency = command["step"] == "latency"
        return {"device": e["device"], "sent": 0, "received": 0 if latency else 1000, "errors": 0,
                "lost": 0, "wrong": 0, "send_rate": None, "rate": 0 if latency else 30e9, "problem": "",
                "latency": LATENCY if latency and e["send"] else None, **values}

    def start(self, test="link", name="lab1", device="0-0", adapter=1, hosts=None, switch=None, **settings):
        target = {"hosts": hosts} if hosts else {"switch": switch} if switch else {
            "host": name, "device": device, "adapter": adapter}
        if test in ("reset", "suspend"):
            settings = {"spec": False, **settings}  # Only some of these need the traces
        return self.collector.start_run({"test": test, **target, "settings": settings}, "me")["id"]

    def wait(self, number):
        for _ in range(1000):
            (run,) = self.collector.runs(number)
            if "progress" not in run:
                return run
            time.sleep(0.01)
        self.fail("the test does not end")

    def run_test(self, *args, **settings):
        return self.wait(self.start(*args, **settings))

    def log(self, agent, text, level=4):
        self.sequence = getattr(self, "sequence", 0) + 1
        self.collector.add_log(agent, {"boot": "1", "now": time.time(), "messages": [
            {"seq": self.sequence, "time": time.time(), "timestamp": float(self.sequence), "level": level,
             "text": text}]})

    def operations(self):
        return [c["operation"] for _, c in self.commands]

    # Links

    def test_links(self):
        self.connect()
        data = self.collector.lab()
        (link,) = links.links(data)
        self.assertEqual(link["name"], "lab1 0-0 port 1 – lab2 0-0 port 3")
        self.assertEqual([p["device"] for p in link["peers"]], ["0-1", "0-3"])
        for args in (("lab1", "0-0", 1), ("lab1", "0-1"), ("lab2", "0-0", 3), ("lab2", "0-3")):
            self.assertEqual(links.find_link(data, *args), link)
        for args in (("lab1", "0-0", 3), ("lab1", "0-3"), ("lab1", "0-0"), ("lab3", "0-1")):
            with self.assertRaises(links.Refused):
                links.find_link(data, *args)
        self.assertEqual([r["name"] for r in links.receivers(data, link)],
                         ["lab1 0-0 port 1", "lab2 0-0 port 3"])

    def test_retimers(self):
        # Both hosts see both of them.
        self.connect(host(HOST_UUID, peer("0-1", PEER_UUID, 1), retimers=[retimer(1, 1), retimer(1, 2)]),
                     host(PEER_UUID, peer("0-3", HOST_UUID, 3), adapter=3,
                          retimers=[retimer(3, 1), retimer(3, 2)]))
        data = self.collector.lab()
        self.assertEqual([r["name"] for r in links.receivers(data, links.links(data)[0])],
                         ["lab1 0-0 port 1", "lab1 0-0 port 1 retimer 1",
                          "lab2 0-0 port 3 retimer 1", "lab2 0-0 port 3"])

    def test_device(self):
        # Not another host.
        device = node("0-1", "x", route=1, link=LINK, parent="0-0", parent_adapter=1,
                      ports=[port(2, upstream=True)])
        self.connect(host(HOST_UUID, device))
        run = self.run_test(margins=["voltage"], device="0-1", adapter=None)
        self.assertEqual((run["outcome"], run["hosts"]), ("passed", ["lab1"]))
        self.assertEqual([(c["device"], c["adapter"]) for _, c in self.commands], [("0-0", 1), ("0-1", 2)])
        with self.assertRaisesRegex(links.Refused, "two hosts"):
            self.start("data")

    def test_same_host(self):
        self.connect(host(HOST_UUID, peer("0-1", HOST_UUID, 1)))
        run = self.run_test("data")
        self.assertEqual((run["outcome"], len(run["results"]["ends"])), ("passed", 1))
        (e,) = self.commands[-1][1]["ends"]
        self.assertEqual((e["in_hopid"], e["send"], e["receive"]), (e["out_hopid"], True, True))

    # Link test

    def test_link(self):
        self.connect()
        run = self.run_test(trainings=2)
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(self.operations(), [MARGINING] * 4 + ([RETRAIN] + [MARGINING] * 4) * 2)
        self.assertEqual(run["results"]["trainings"], 2)
        self.assertEqual(run["results"]["kernels"], {"lab1": "7.4.0", "lab2": "7.4.0"})
        self.assertEqual(run["results"]["builds"], {"lab1": None, "lab2": None})
        self.assertEqual(self.collector.compare_kernels()["tests"][0]["kernels"][0]["runs"], [run["id"]])
        self.assertEqual(self.collector.find_trends(), [])  # There is only one
        for r in run["results"]["receivers"]:
            self.assertEqual([(m["training"], m["test"]) for m in r["runs"]],
                             [(i, test) for i in range(3) for test in ("voltage", "time")])
        self.assertIn("lowest 50 mV", run["summary"])
        # Only one line of the whole test, but the results are where they have always been.
        self.assertEqual([(e["action"], e["what"]) for e in self.collector.lab()["history"]
                          if "link" in e["what"]], [("done", run["title"])])
        self.assertEqual(len(self.collector.database.margins(HOST_UUID, 1, None)), 6)
        (listed,) = self.collector.runs()
        self.assertNotIn("results", listed)
        self.assertEqual(listed["outcome"], "passed")

    def test_cannot_be_measured(self):
        self.connect()
        self.answer = lambda name, c: {"done": False, "message": "no time", "margins": []} if (
            c.get("test") == "time" or name == "lab2") else {}
        run = self.run_test(trainings=1)
        self.assertEqual(run["outcome"], "passed")
        self.assertEqual([r["failed"] for r in run["results"]["receivers"]],
                         [{"time": "no time"}, {"voltage": "no time", "time": "no time"}])
        self.assertEqual(run["reason"].count("could not be measured: no time"), 3)
        # Not tried again after the training.
        self.assertEqual(self.operations(), [MARGINING] * 4 + [RETRAIN, MARGINING])
        self.assertEqual(self.run_test(strict=True)["outcome"], "failed")
        for message in "margining is not supported", "time margining would cause errors on the link":
            self.answer = lambda name, c: {"done": False, "message": message, "margins": []} if name == "lab2" else {}
            run = self.run_test(strict=True)
            self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))

        self.answer = lambda name, c: {"done": False, "message": "broken", "margins": []}
        run = self.run_test(trainings=1)
        self.assertEqual((run["outcome"], run["reason"]), ("failed", "none of the receivers could be measured"))

    def test_errors_without_offset(self):
        """The link does not work well if there are errors in the middle of the eye."""
        self.connect()
        message = f"lane 0 {changes.HAS_ERRORS}"
        self.answer = lambda name, c: {"done": False, "message": message, "margins": []} if (
            name == "lab2" and c["operation"] == MARGINING) else {}
        run = self.run_test(trainings=2)
        self.assertEqual(run["outcome"], "failed")
        self.assertRegex(run["reason"], f"^[^;,]+: {message} \\(the first measurement\\)$")
        self.assertNotIn(RETRAIN, self.operations())
        self.assertTrue(run["results"]["receivers"][0]["runs"])
        run = self.run_test(trainings=2, keep_going=True)
        self.assertEqual((run["outcome"], run["results"]["trainings"]), ("failed", 2))

    def test_known_margins(self):
        """What is known to fail is not tried."""
        def connect(port_margins, retimer_margins):
            hosts = (host(HOST_UUID, peer("0-1", PEER_UUID, 1), retimers=[{**retimer(1, 1), "margins": retimer_margins}]),
                     host(PEER_UUID, peer("0-3", HOST_UUID, 3), adapter=3))
            for h in hosts:
                h["nodes"][0]["ports"][0]["margins"] = port_margins
            self.connect(*hosts)
            self.commands.clear()

        connect(["voltage", "time"], ["voltage"])
        run = self.run_test()
        self.assertEqual(run["outcome"], "passed")
        self.assertEqual([list(r["failed"]) for r in run["results"]["receivers"]], [[], ["time"], []])
        self.assertEqual(self.operations(), [MARGINING] * 5)
        connect(["voltage", "time"], [])
        self.assertEqual(len(self.run_test()["results"]["receivers"]), 2)
        connect(["voltage"], None)
        self.assertEqual(self.run_test(margins=["time"])["outcome"], "passed")  # Not known from the retimer
        connect(["voltage"], ["voltage"])
        with self.assertRaisesRegex(links.Refused, "none of the receivers has time margining"):
            self.start("link", margins=["time"])

    def test_impossible(self):
        self.connect()
        values = iter([101, 60, 101, 102])
        self.answer = lambda name, c: {"margins": [margin(next(values))]}
        run = self.run_test(margins=["voltage"])
        first, second = run["results"]["receivers"]
        self.assertEqual(first["runs"][0]["margins"][0]["value"], 60)
        self.assertEqual((second["runs"], list(second["failed"])), ([], ["voltage"]))

    def fail_training(self, *numbers):
        def answer(name, command):
            count = self.operations().count(RETRAIN)
            if command["operation"] == RETRAIN and count in numbers:
                return {"done": False, "message": "the link is Gen 2 now"}
            return {}
        self.answer = answer

    def test_training_fails(self):
        self.connect()
        self.fail_training(2)
        run = self.run_test(trainings=4)
        self.assertEqual((run["outcome"], run["reason"]),
                         ("failed", "the link is Gen 2 now (training 2 of 4)"))
        self.assertEqual((run["results"]["trainings"], self.operations().count(RETRAIN)), (1, 2))

    def test_keep_going(self):
        self.connect()
        self.fail_training(2, 3)
        run = self.run_test(trainings=4, keep_going=True)
        self.assertEqual((run["outcome"], run["reason"]), (
            "failed", "2 failed, the first one was training 2 of 4: the link is Gen 2 now"))
        self.assertEqual((run["results"]["trainings"], self.operations().count(RETRAIN)), (2, 4))

    def test_measuring_fails_after_training(self):
        self.connect()
        self.answer = lambda name, c: {"done": False, "message": "no", "margins": []} if (
            RETRAIN in self.operations() and c["operation"] == MARGINING) else {}
        run = self.run_test(trainings=2)
        self.assertEqual(run["reason"], "lab1 0-0 port 1: no (training 1 of 2)")
        self.assertEqual(self.operations(), [MARGINING] * 4 + [RETRAIN] + [MARGINING] * link_test.TRIES)

    def test_link_stays_down(self):
        self.connect()

        def answer(name, command):
            if command["operation"] != RETRAIN:
                return {}
            self.send("b", host(PEER_UUID, adapter=3))
            return {"done": False, "message": "no link"}
        self.answer = answer
        run = self.run_test(trainings=5, keep_going=True)
        self.assertEqual(run["outcome"], "failed")
        self.assertIn("the link stayed down", run["reason"])
        self.assertEqual(self.operations().count(RETRAIN), 1)

    def test_drops(self):
        self.connect()

        def answer(name, command):
            # Down and up again.
            if command["operation"] == RETRAIN or len(self.commands) == 1:
                self.send("a", host(HOST_UUID))
                self.send("a")
            return {}
        self.answer = answer
        run = self.run_test(trainings=2)
        self.assertEqual((run["outcome"], run["reason"], run["results"]["drops"]),
                         ("failed", "the link went down 1 time", 1))

    def test_kernel(self):
        self.connect()

        def report(agent, text):
            def answer(name, command):
                if len(self.commands) == 1:
                    self.log(agent, text)
                return {}
            self.commands.clear()
            self.answer = answer
        warning = "WARNING: CPU: 1 PID: 2 at drivers/x.c:3 x+0x1/0x2"
        report("a", warning)
        run = self.run_test()
        self.assertEqual((run["outcome"], run["reason"]), ("passed", "the kernel of lab1 reported warnings"))
        self.assertEqual(len(run["results"]["kernel"]), 1)
        report("b", warning)
        self.assertEqual(self.run_test(strict=True)["outcome"], "failed")
        # These were there already.
        report("a", "all is well")
        self.assertEqual(self.run_test(strict=True)["outcome"], "passed")

        report("b", "BUG: kernel NULL pointer dereference, address: 0000000000000000")
        run = self.run_test(trainings=3, keep_going=True)
        self.assertEqual((run["outcome"], run["reason"]), ("failed", "the kernel of lab2 crashed"))
        self.assertEqual(len(self.commands), 1)

    def test_stop(self):
        self.connect()
        started, go = threading.Event(), threading.Event()

        def answer(name, command):
            started.set()
            go.wait(5)
            return {}
        self.answer = answer
        number = self.start(trainings=5)
        started.wait(5)
        self.assertEqual([r["id"] for r in self.collector.lab()["running"]], [number])
        reset = {"operation": "reset-port", "device": "0-0", "uuid": PEER_UUID, "adapter": 3}
        with self.assertRaisesRegex(links.Refused, "running a test: Test link"):
            self.collector.change("lab2", reset, "me")
        with self.assertRaisesRegex(links.Refused, "running a test"):
            self.start("data")
        self.collector.stop_run(number)
        (run,) = self.collector.runs(number)
        self.assertTrue(run["progress"]["stopping"])
        go.set()
        run = self.wait(number)
        self.assertEqual((run["outcome"], len(self.commands)), ("stopped", 1))
        with self.assertRaises(links.Refused):
            self.collector.stop_run(number)
        self.assertTrue(self.collector.change("lab2", reset, "me")["done"])

    def test_interrupted(self):
        self.connect()
        go = threading.Event()
        self.addCleanup(go.set)
        self.answer = lambda name, command: go.wait(5) and {}
        number = self.start()
        again = self.start_collector()
        (run,) = again.runs(number)
        self.assertEqual((run["outcome"], run["reason"]), ("interrupted", "the collector was restarted"))
        self.assertEqual(again.database.events(1)[0]["what"], run["title"])
        self.assertEqual(self.start_collector().database.interrupt_runs(), [])
        go.set()
        self.wait(number)

        self.assertIsNotNone(run["end"])

    def test_database_fails(self):
        """Nothing is done if it cannot be saved, and the host can be used after that."""
        self.connect()
        reset = {"operation": "reset-port", "device": "0-0", "uuid": HOST_UUID, "adapter": 1}
        with (unittest.mock.patch.object(self.collector.database, "add_change", side_effect=sqlite3.OperationalError("full")),
              self.assertRaises(sqlite3.Error)):
            self.collector.change("lab1", reset, "me")
        self.assertEqual(self.commands, [])
        self.assertTrue(self.collector.change("lab1", reset, "me")["done"])
        # The results are saved when that is possible again.
        real, tries = self.collector.database.update_run, []

        def update(contents):
            tries.append(contents)
            if len(tries) < 3:
                raise sqlite3.OperationalError("locked")
            real(contents)
        with (unittest.mock.patch.object(self.collector.database, "update_run", update),
              unittest.mock.patch.object(collector, "SAVE_PAUSE", 0), contextlib.redirect_stderr(io.StringIO())):
            self.assertEqual(self.run_test(trainings=1)["outcome"], "passed")
        self.assertEqual(self.collector.database.runs(1)[0]["outcome"], "passed")

    def test_state_is_saved(self):
        self.connect()
        self.now["b"] = host(PEER_UUID, adapter=3)
        with unittest.mock.patch.object(self.collector, "save_tested", return_value=None) as save:
            self.assertEqual(self.suspend()["outcome"], "failed")
        self.assertEqual(sorted(c.args[0] for c in save.call_args_list), ["lab1", "lab2"])

    def test_compare_to_passed(self):
        """States of a test that failed are compared to the ones from when it passed the last time."""
        self.allowed["a"].append("state")  # The other host cannot do this
        self.connect()
        slept = {"sleep": {"seconds": 21.5, "resume": 1.5, "hardware": 90, "woken": None}}

        def suspend(fails):
            self.answer = lambda name, command: {"done": False, "message": "no"} if fails else slept
            return self.run_test("suspend", hosts=["lab1"], count=1, pause=0)

        def reasons():
            return [r for r, in self.collector.database.connection.execute("SELECT reason FROM states ORDER BY id")]

        with (unittest.mock.patch.multiple(runs, INTERVAL=0.01, BACK_TIME=0.3),
              unittest.mock.patch.object(suspend_test, "SETTLE", 0)):
            run = suspend(True)
            self.assertEqual((run["outcome"], run["compare"]), ("failed", []))
            first = suspend(False)
            self.assertEqual((first["outcome"], first["compare"]), ("passed", []))
            self.assertEqual(reasons(), ["failed", "passed"])
            # Only the last one is kept.
            second = suspend(False)
            self.assertEqual(reasons(), ["failed", "change", "passed"])
            failed = suspend(True)
            third = suspend(False)
            self.assertEqual(reasons(), ["failed", "change", "passed", "failed", "passed"])
        self.assertEqual(failed["compare"], [{
            "host": "lab1", "before": second["results"]["states"]["lab1"], "after": failed["results"]["states"]["lab1"]}])
        self.assertEqual(list(third["results"]["states"]), ["lab1"])
        # It is not there any more.
        with self.collector.database.connection as db:
            db.execute("DELETE FROM states WHERE id = ?", (second["results"]["states"]["lab1"]["id"],))
        self.assertEqual(self.collector.runs(failed["id"])[0]["compare"], [])

    def test_states_cannot_be_released(self):
        """The hosts must be free after the test even if the database is broken."""
        self.connect()
        with unittest.mock.patch.object(self.collector, "earlier_runs", side_effect=sqlite3.OperationalError("disk is full")), \
                contextlib.redirect_stderr(io.StringIO()) as output:
            self.assertEqual(self.run_test()["outcome"], "passed")
        self.assertEqual(self.collector.running, {})
        self.assertIn("disk is full", output.getvalue())
        self.assertEqual(self.run_test()["outcome"], "passed")

    def test_state_is_not_saved(self):
        """States of the earlier one are used if the last one that passed does not have them."""
        self.allowed["a"].append("state")
        self.connect()

        def reasons():
            return [r for r, in self.collector.database.connection.execute("SELECT reason FROM states ORDER BY id")]

        first = self.run_test()
        with unittest.mock.patch.object(self.collector, "save_tested", return_value=None):
            self.assertEqual(self.run_test()["results"]["states"], {})
        self.assertEqual(reasons(), ["passed"])
        with unittest.mock.patch.object(link_test.LinkTest, "measure", side_effect=runs.Failure("x")):
            failed = self.run_test()
        self.assertEqual([c["before"] for c in failed["compare"]], [first["results"]["states"]["lab1"]])

    def test_state_of_what_was_allowed_to_fail(self):
        """The state is from when the test failed, not from a change that is fine to fail."""
        self.allowed["a"].append("state")
        self.connect()
        self.answer = lambda name, c: {"done": False, "message": "no time", "margins": []} if (
            c.get("test") == "time" and name == "lab1") else {}
        with unittest.mock.patch.object(runs.Run, "count_drops", return_value=1):
            run = self.run_test()
        self.assertEqual((run["outcome"], run["reason"]), ("failed", "the link went down 1 time"))
        rows = self.collector.database.connection.execute("SELECT id FROM states ORDER BY id").fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual(run["results"]["states"]["lab1"]["id"], rows[-1][0])

    def test_trace_is_stopped_later(self):
        """The host may not have connected yet after it resumed."""
        self.trace = self.packets()
        self.connect()
        self.sleep = {"seconds": 21.5, "resume": 1.5, "hardware": 90, "woken": None}
        stops = []

        def answer(name, command):
            if command == {"operation": "trace", "enabled": False}:
                stops.append(name)
                if len(stops) < 3:
                    return {"done": False, "message": "not yet"}
            return {"sleep": self.sleep} if command["operation"] == "suspend" else {}
        self.answer = answer
        with (unittest.mock.patch.multiple(runs, INTERVAL=0.01, BACK_TIME=0.3, SETTLE=0),
              unittest.mock.patch.object(suspend_test, "SETTLE", 0)):
            run = self.run_test("suspend", hosts=["lab1"], count=1, pause=0, spec=True)
        self.assertEqual(stops, ["lab1"] * 3)
        self.assertNotIn("could not stop tracing", run["reason"])

    def test_collector_fails(self):
        self.connect()
        with (unittest.mock.patch.object(link_test.LinkTest, "measure", side_effect=KeyError("x")),
              unittest.mock.patch("traceback.print_exc")):
            run = self.run_test()
        self.assertEqual(run["outcome"], "failed")
        self.assertEqual(self.collector.running, {})

    # Reset test

    def reset(self, *lost):
        """The link goes down and comes back, except the given times."""
        def answer(name, command):
            self.assertEqual((name, command["operation"], command["adapter"]), ("lab1", "reset-port", 1))
            number = len(self.commands)
            self.send("a", host(HOST_UUID))
            if number not in lost:
                self.later(0.05, self.send, "a")
            return {}
        self.answer = answer

    def test_reset(self):
        self.connect()
        self.reset()
        with unittest.mock.patch.object(reset_test, "INTERVAL", 0.01):
            run = self.run_test("reset", count=3, pause=0)
        self.assertEqual((run["outcome"], run["reason"], run["results"]["done"]), ("passed", "", 3))
        self.assertEqual([(v["label"], v["unit"]) for v in run["results"]["values"]],
                         [("Time until everything is back", "s")] * 3)
        self.assertIn("3 of 3 resets, back in 0.", run["summary"])

    def test_reset_fails(self):
        self.connect()
        self.reset(2)
        with (unittest.mock.patch.object(reset_test, "INTERVAL", 0.01),
              unittest.mock.patch.object(reset_test, "BACK_TIME", 0.3)):
            run = self.run_test("reset", count=3, pause=0)
        self.assertEqual((run["outcome"], run["reason"]), (
            "failed", "lab1 0-1 did not come back (reset 2 of 3)"))

    def test_reset_checks_everything_behind(self):
        hub = node("0-1", "x", route=1, link=LINK, parent="0-0", parent_adapter=1)
        disk = node("0-301", "y", route=0x301, link=LINK, parent="0-1", parent_adapter=3)
        other = node("0-3", "z", route=3, link=LINK, parent="0-0", parent_adapter=3)
        self.connect(host(HOST_UUID, hub, disk, other))
        data = self.collector.topology()
        self.assertEqual([d["name"] for d in links.behind(data, links.find_link(data, "lab1", "0-1")).values()],
                         ["lab1 0-1", "lab1 0-301"])

        def answer(name, command):
            self.send("a", host(HOST_UUID, other))
            self.send("a", host(HOST_UUID, hub, other))
            return {}
        self.answer = answer
        with (unittest.mock.patch.object(reset_test, "INTERVAL", 0.01),
              unittest.mock.patch.object(reset_test, "BACK_TIME", 0.1)):
            run = self.run_test("reset", count=1)
        self.assertIn("lab1 0-301 did not come back", run["reason"])

    # Checks of the control packets

    def packets(self, *events, lost=0):
        """Trace where the port of the first host is reset, events are lane adapter and is it unplug."""
        trace = test_packets.Trace()
        trace.write("0", 1, "PORT_CS_19", 100, **{"Downstream Port Reset": 1})
        for adapter, unplug in events:
            trace.event("0", adapter, unplug)
        for e in trace.entries:
            e.update(space=None, offset=None, name=None, task="x")
            e["registers"] = [[offset or 0, i] for offset, i in e["registers"]]
        return {**trace.contents(), "lost": lost, "raw": ""}

    def reset_traced(self, trace, **settings):
        node = host(HOST_UUID, peer("0-1", PEER_UUID, 1))
        node["nodes"][0]["usb4_version"] = "2.0"
        self.connect(node)
        self.trace = trace

        def answer(name, command):
            if command["operation"] == "reset-port":
                self.send("a", host(HOST_UUID))
                self.later(0.05, self.send, "a")
            return {}
        self.answer = answer
        with unittest.mock.patch.object(reset_test, "INTERVAL", 0.01):
            return self.run_test("reset", pause=0, spec=True, **settings)

    GOOD = (1, True), (1, False), (2, False)

    def test_packets(self):
        run = self.reset_traced(self.packets(*self.GOOD), count=2)
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(self.operations(), ["trace", "reset-port", "trace"] * 2)
        spec = run["results"]["spec"]
        self.assertEqual([(r["checked"], r["failed"]) for r in spec["rules"]], [(2, 0), (4, 0), (4, 0), (0, 0)])
        # These are not needed if there is nothing wrong.
        self.assertEqual(self.collector.database.traces("lab1"), [])
        self.assertIn("USB4 spec 6.3.1: Routers have the default values after they were disconnected: not checked",
                      client.report(run))

    def test_packets_fail(self):
        run = self.reset_traced(self.packets(*self.GOOD[:2]), count=2)
        self.assertEqual((run["outcome"], run["reason"]), ("failed", "1 rule of the USB4 specification failed"))
        # All of them were done because the link works.
        self.assertEqual(run["results"]["done"], 2)
        self.assertEqual(len(self.collector.database.traces("lab1")), 2)
        self.assertIn("    0-0 adapter 2: there was no plug event after the unplug event", client.report(run))

    def test_packets_are_lost(self):
        run = self.reset_traced(self.packets(lost=5), count=1)
        self.assertEqual((run["outcome"], run["results"]["spec"]), ("passed", {"rules": [], "skipped": 1, "untraced": {}}))
        self.assertIn("1 of the traces did not have all the packets", client.report(run))

    def test_tracing_is_stopped(self):
        with unittest.mock.patch.object(reset_test.ResetTest, "wait_back", side_effect=runs.Failure("x")):
            run = self.reset_traced(self.packets(*self.GOOD), count=1)
        self.assertEqual(run["reason"], "x (reset 1 of 1)")
        self.assertEqual(self.commands[-1], ("lab1", {"operation": "trace", "enabled": False}))
        # What was traced is there even if the link did not come back.
        self.assertEqual(run["results"]["spec"]["rules"][0]["checked"], 1)

    def test_tracing_does_not_start(self):
        """The test is done without it."""
        self.connect()

        def answer(name, command):
            if command["operation"] == "trace":
                return {"done": False, "message": "tracing is on already"}
            self.send("a", host(HOST_UUID))
            self.later(0.05, self.send, "a")
            return {}
        self.answer = answer
        with unittest.mock.patch.object(reset_test, "INTERVAL", 0.01):
            run = self.run_test("reset", count=2, pause=0, spec=True)
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        # Somebody else has started it so it must not be stopped either.
        self.assertEqual(self.operations(), ["trace", "reset-port", "reset-port"])
        self.assertIn("USB4 spec was not checked on lab1: tracing is on already", client.report(run))

    def reset_untraced(self, message):
        """The answer can be late or lost, and then it must be stopped too."""
        self.connect()

        def answer(name, command):
            if command["operation"] == "trace":
                return {"done": False, "message": message} if command["enabled"] else {}
            self.send("a", host(HOST_UUID))
            self.later(0.05, self.send, "a")
            return {}
        self.answer, self.trace = answer, self.packets()
        with unittest.mock.patch.object(reset_test, "INTERVAL", 0.01):
            run = self.run_test("reset", count=2, pause=0, spec=True)
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(run["results"]["spec"]["untraced"], {"lab1": message})
        self.assertEqual(self.operations(), ["trace", "trace", "reset-port", "reset-port"])
        self.assertFalse(self.commands[1][1]["enabled"])

    def test_tracing_answer_is_late(self):
        self.reset_untraced(lab.NO_ANSWER)

    def test_tracing_answer_is_lost(self):
        self.reset_untraced(lab.NO_RESULT)

    def test_tracing_is_stopped_after_crash(self):
        """The crash can be from before the tracing was started."""
        self.connect()
        self.trace = self.packets()

        def answer(name, command):
            if command == {"operation": "trace", "enabled": True}:
                self.log("a", "BUG: unable to handle page fault", 1)
            return {}
        self.answer = answer
        run = self.run_test("reset", count=1, spec=True)
        self.assertIn("the kernel of lab1 crashed", run["reason"])
        self.assertEqual([c["enabled"] for _, c in self.commands], [True, False])

    def test_packets_are_checked_by_default(self):
        for test in "reset", "suspend":
            (setting,) = [s for s in tests.TESTS[test].all_settings() if s.name == "spec"]
            self.assertTrue(setting.default)
            self.assertEqual(len(setting.describe()["rules"]), 4)
            parser = argparse.ArgumentParser()
            setting.add_option(parser)
            self.assertEqual([parser.parse_args(a).spec for a in ([], ["--no-spec"])], [True, False])

    def test_suspend_packets(self):
        self.trace = self.packets()
        self.connect()
        run = self.suspend(count=1, spec=True)
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(self.operations(), ["trace", "suspend", "trace"])
        self.assertEqual([r["checked"] for r in run["results"]["spec"]["rules"]], [0] * 4)

    def test_packets_of_many(self):
        """The routers have the same names in all the hosts."""
        self.trace = self.packets()
        self.connect()
        for hosts, problem in ((["lab1"], "0-0: x"), (["lab1", "lab2"], "lab1 0-0: x")):
            found = [{"rule": "r", "section": "1", "target": "router", "checked": 1, "failed": 1, "problems": ["0-0: x"]}]
            with unittest.mock.patch.object(suspend_test.packets, "check_sleep", return_value=found):
                run = self.suspend(*hosts, count=1, spec=True)
            self.assertIn(problem, run["results"]["spec"]["rules"][0]["problems"])
            self.assertEqual(len(run["results"]["spec"]["rules"][0]["problems"]), len(hosts))

    # Suspend test

    def suspend(self, *hosts, **values):
        """Settings are given to the test. The hosts sleep as long as they are asked to."""
        self.sleep = {"seconds": 21.5, "resume": 1.5, "hardware": 90, "woken": None}
        self.answer = lambda name, command: {"sleep": self.sleep}
        with (unittest.mock.patch.multiple(runs, INTERVAL=0.01, BACK_TIME=0.3),
              unittest.mock.patch.object(suspend_test, "SETTLE", 0)):
            return self.run_test("suspend", hosts=list(hosts or ["lab1"]), pause=0, **values)

    def test_suspend(self):
        self.connect()
        run = self.suspend(count=2)
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(run["summary"], "2 of 2 suspends, resumed in 1.5 – 1.5 s")
        self.assertEqual(self.commands, [("lab1", {"operation": "suspend", "state": "s2idle", "seconds": 20})] * 2)
        self.assertEqual([(v["label"], v["value"]) for v in run["results"]["values"]], [
            ("Resume of lab1", 1.5), ("Time in the lowest power state, lab1", 90)] * 2)

    def test_suspend_many(self):
        self.connect()
        run = self.suspend("lab2", "lab1", count=1, state="deep")
        self.assertEqual((run["title"], run["link"]), ("Test suspend of lab2 and lab1", None))
        self.assertEqual(sorted(n for n, _ in self.commands), ["lab1", "lab2"])

    def test_suspend_refused(self):
        self.connect()
        for hosts, reason in ((["lab3"], "no host called lab3"), (["lab1", "lab1"], "once"), ([], "a test of hosts")):
            with self.assertRaisesRegex((links.Refused, ValueError), reason):
                self.start("suspend", hosts=hosts)
        with self.assertRaisesRegex(ValueError, "a test of a link"):
            self.start("reset", hosts=["lab1"])
        self.allowed["b"].remove("suspend")
        with self.assertRaisesRegex(links.Refused, "not allowed on lab2"):
            self.start("suspend", hosts=["lab1", "lab2"])

    def test_suspend_all_ports(self):
        # Everything of the host is checked, also what is not connected to the other host.
        def device(uuid):
            return node("0-3", uuid, route=3, link=LINK, parent="0-0", parent_adapter=3)

        self.connect(host(HOST_UUID, peer("0-1", PEER_UUID, 1), device("x")),
                     host(PEER_UUID, peer("0-3", HOST_UUID, 3), node("0-5", "y", route=5, parent="0-0"), adapter=3))
        # The other devices of the other host have nothing to do with this.
        self.now["b"] = host(PEER_UUID, peer("0-3", HOST_UUID, 3), adapter=3)
        self.assertEqual(self.suspend(count=1)["outcome"], "passed")
        self.now["a"] = host(HOST_UUID, peer("0-1", PEER_UUID, 1))
        run = self.suspend(count=1)
        self.assertEqual((run["reason"], run["hosts"]),
                         ("lab1 0-3 did not come back (suspend 1 of 1)", ["lab1", "lab2"]))

    def test_suspend_nothing_connected(self):
        self.connect(host(HOST_UUID))
        run = self.suspend(count=1)
        self.assertEqual((run["outcome"], run["hosts"]), ("passed", ["lab1"]))

    def test_suspend_keep_going(self):
        self.connect()
        self.now["b"] = host(PEER_UUID, adapter=3)
        run = self.suspend(count=2, keep_going=True)
        self.assertEqual(len(run["results"]["failures"]), 2)

    def test_suspend_wakes_up_early(self):
        self.connect()
        with unittest.mock.patch.object(suspend_test.SuspendTest, "read_again"):
            self.sleep = None
            early = {"seconds": 3.2, "resume": None, "hardware": 1, "woken": "interrupt 9 (acpi)"}
            with unittest.mock.patch.object(
                    suspend_test.SuspendTest, "change_all", return_value={"lab1": {"done": True, "sleep": early}}):
                run = self.suspend(count=3)
        self.assertEqual(run["reason"], "lab1 woke up after 3 s because of interrupt 9 (acpi) (suspend 1 of 3)")

    def test_suspend_link_is_lost(self):
        self.connect()
        self.now["b"] = host(PEER_UUID, adapter=3)
        run = self.suspend()
        self.assertEqual(run["reason"], "lab2 0-3 did not come back (suspend 1 of 5)")

    def test_suspend_link_is_slower(self):
        self.connect()
        slow = peer("0-1", PEER_UUID, 1)
        slow["link"] = {**LINK, "rx_lanes": 1, "tx_lanes": 1}
        self.now["a"] = host(HOST_UUID, slow)
        run = self.suspend()
        self.assertIn("link of lab1 0-1 is 20 Gb/s x1, it was 20 Gb/s x2", run["reason"])
        # Gen 4 can have more lanes to one direction.
        self.assertFalse(links.is_slower({**LINK, "rx_lanes": 1, "tx_lanes": 3}, LINK))
        self.assertTrue(links.is_slower({**LINK, "rx_speed": 10}, LINK))

    def test_suspend_time_until_back(self):
        self.connect()
        with unittest.mock.patch.object(suspend_test.SuspendTest, "read_again", lambda test, resumed: (
                self.send("a", host(HOST_UUID)), self.send("a"))):
            run = self.suspend(count=1)
        self.assertEqual(run["outcome"], "passed")
        self.assertEqual(run["results"]["values"][-1]["label"], "Time until everything is back")

    def test_long_suspend(self):
        # The collector waits longer for this one.
        self.connect()
        self.answer = lambda name, command: time.sleep(0.3) or {"sleep": {
            "seconds": 5, "resume": 0, "hardware": None, "woken": None}}
        command = {"operation": "suspend", "state": "s2idle", "seconds": 5}
        with unittest.mock.patch.object(collector, "RESULT_TIMEOUT", 0.05):
            self.assertTrue(self.collector.change("lab1", command, "me")["done"])

    def test_suspend_boots(self):
        # There is no need to wait for the result after this.
        self.connect()
        self.log("a", "hello")

        def boot(name, command):
            self.boot("a")
            time.sleep(1)
            return {}
        self.answer = boot
        command = {"operation": "suspend", "state": "s2idle", "seconds": 5}
        result = self.collector.change("lab1", command, "me")
        self.assertEqual((result["done"], result["message"]), (False, "the host started again instead of resuming"))

    # Hibernation test

    def test_hibernate(self):
        self.connect()
        # The host has a new UUID after the firmware has started.
        self.now = {"a": host("new", peer("0-1", PEER_UUID, 1)), "b": host(PEER_UUID, peer("0-3", "new", 3), adapter=3)}
        self.sleep = {"seconds": 200, "resume": 20, "hardware": None, "woken": None}
        self.answer = lambda name, command: {"sleep": self.sleep}
        with (unittest.mock.patch.multiple(runs, INTERVAL=0.01, BACK_TIME=0.3),
              unittest.mock.patch.object(suspend_test, "SETTLE", 0)):
            run = self.run_test("hibernate", hosts=["lab1"], count=2, pause=0)
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(run["summary"], "2 of 2 hibernations, resumed in 20.0 – 20.0 s")
        self.assertEqual(self.commands, [("lab1", {"operation": "suspend", "state": "disk", "seconds": 180})] * 2)
        self.send("a", {**self.now["a"], "hibernation": {"possible": False, "details": "there is no swap"}})
        with self.assertRaisesRegex(links.Refused, "lab1: there is no swap"):
            self.start("hibernate", hosts=["lab1"])
        self.allowed["a"].remove("hibernate")
        with self.assertRaisesRegex(links.Refused, "not allowed on lab1"):
            self.start("hibernate", hosts=["lab1"])
        with self.assertRaisesRegex(links.Refused, "too old"):
            self.collector.change("lab1", self.commands[0][1], "me")

    # Monitors

    def monitors(self, rate=8100, lanes=4, src="0-0:5", plugged=True, tunnel=True, details=True, allocated=None,
                 mode="1920x1200@60", displays=True):
        """Host that has a dock with a monitor."""
        out = {"adapter": 11, "kind": "DisplayPort OUT", "state": "Enabled", "plugged": plugged, "errors": None}
        shown = [{"card": "card0", "connector": "DP-2", "monitor": "Screen", "mode": mode}]
        return {**host(HOST_UUID, {**device("0-1", "x"), "adapters": [out]}), "displays": shown if displays else None, "tunnels": [{
            "kind": "DisplayPort", "src": src, "dst": "0-1:11", "route": ["0-0", "0-1"], "paths": [],
            "details": {"group": 1, "estimated": 20000, "allocated": allocated, "requested": 0} if allocated is not None else
                       {"link_rate": rate, "lanes": lanes} if details else None}] if tunnel else []}

    def run_display(self, found=(), **settings):
        """Found is what there is after each time."""
        self.sleep = {"seconds": 20, "resume": 1, "hardware": None, "woken": None}
        found = list(found)

        def answer(name, command):
            if found:
                self.now["a"] = found.pop(0)
            return {"sleep": self.sleep} if command["operation"] == "suspend" else {}
        self.answer = answer
        with (unittest.mock.patch.multiple(runs, INTERVAL=0.01, BACK_TIME=0.3),
              unittest.mock.patch.multiple(display_test, SETTLE=0.01, BACK_TIME=0.1)):
            return self.run_test("display", hosts=["lab1"], **{"count": 2, "pause": 0, **settings})

    def test_display(self):
        self.connect(self.monitors())
        self.assertIn("display", self.collector.lab()["available"]["lab1"])
        self.assertNotIn("display", self.collector.lab()["available"]["lab2"])
        run = self.run_display()
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(self.commands, [("lab1", {"operation": "reset-port", "device": "0-0", "uuid": HOST_UUID, "adapter": 1})] * 2)
        # It is fine if it is faster or comes from another adapter.
        for after in self.monitors(rate=10000), self.monitors(src="0-0:6"), self.monitors(rate=16200, lanes=2):
            self.now["a"] = self.monitors()
            self.assertEqual(self.run_display([after])["outcome"], "passed")

    def test_display_sleep(self):
        self.connect(self.monitors())
        for after, state, seconds in ("s2idle", "s2idle", 20), ("deep", "deep", 20), ("disk", "disk", 180):
            self.commands.clear()
            self.assertEqual(self.run_display(after=after, count=1)["outcome"], "passed")
            self.assertEqual(self.commands, [("lab1", {"operation": "suspend", "state": state, "seconds": seconds})])

    def test_display_fails(self):
        self.connect(self.monitors())
        name = "the monitor in lab1 0-1 adapter 11"
        for after, reason in (
                (self.monitors(tunnel=False), f"{name} did not come back, it is connected but there is no tunnel"),
                (self.monitors(tunnel=False, plugged=False), f"{name} did not come back, it is not detected"),
                (host(HOST_UUID), f"{name} did not come back"),
                (self.monitors(rate=5400), f"bandwidth of {name} is 5.4 Gb/s x4, it was 8.1 Gb/s x4"),
                (self.monitors(lanes=2), f"bandwidth of {name} is 8.1 Gb/s x2, it was 8.1 Gb/s x4"),
                (self.monitors(details=False), f"bandwidth of {name} is not known, it was 8.1 Gb/s x4")):
            self.now["a"] = self.monitors()
            self.send("a")
            run = self.run_display([after])
            self.assertEqual((run["outcome"], run["reason"]), ("failed", f"{reason} (time 1 of 2)"))

    def test_display_allocated(self):
        """The graphics driver tells how much it needs."""
        self.connect(self.monitors(allocated=8500))
        name = "the monitor in lab1 0-1 adapter 11"
        for after, reason in (
                (self.monitors(allocated=8500), ""), (self.monitors(allocated=9000), ""),
                (self.monitors(allocated=8250), f"bandwidth of {name} is 8.25 Gb/s, it was 8.5 Gb/s (time 1 of 1)"),
                (self.monitors(allocated=0), f"bandwidth of {name} is not known, it was 8.5 Gb/s (time 1 of 1)"),
                (self.monitors(), f"bandwidth allocation mode of {name} is not used anymore (time 1 of 1)")):
            self.now["a"] = self.monitors(allocated=8500)
            run = self.run_display([after], count=1)
            self.assertEqual((run["outcome"], run["reason"]), ("failed" if reason else "passed", reason))
        self.now["a"] = self.monitors()
        self.assertEqual(self.run_display([self.monitors(allocated=8500)], count=1)["outcome"], "passed")

    def test_display_gpu_in_device(self):
        """The link of the monitor is reset, the one of the GPU only if there is no other."""
        def behind(name, parent, adapter):
            return {**device(name, name, parent, adapter), "ports": [port(1, upstream=True), port(3), port(5)]}
        root = host(HOST_UUID)
        root["nodes"][0]["ports"] = [port(1), port(3)]
        root["nodes"] += [behind("0-1", "0-0", 1), behind("0-3", "0-0", 3), behind("0-301", "0-1", 3), behind("0-501", "0-1", 5),
                          behind("0-50301", "0-301", 5)]
        self.connect(root)
        data = self.collector.lab()
        for gpu, monitor, where in (
                ("0-0", "0-1", ("0-0", 1)), ("0-0", "0-50301", ("0-0", 1)),  # In the host
                ("0-1", "0-3", ("0-0", 3)), ("0-301", "0-501", ("0-1", 5)), ("0-301", "0-3", ("0-0", 3)),
                ("0-1", "0-301", ("0-1", 3)), ("0-301", "0-50301", ("0-301", 5)),
                ("0-301", "0-1", ("0-1", 3)),  # Everything is behind the monitor
                ("0-301", "0-301", ("0-1", 3))):
            found = display_test.find_port(data, "lab1", {"src": f"{gpu}:5", "dst": f"{monitor}:11"})
            self.assertEqual((found[1], found[3]), where, (gpu, monitor))
        self.assertIsNone(display_test.find_port(data, "lab1", {"src": "0-0:5", "dst": "0-0:11"}))

        tunnel = {"kind": "DisplayPort", "src": "0-1:13", "dst": "0-3:11", "route": ["0-1", "0-0", "0-3"], "paths": [],
                  "details": {"link_rate": 8100, "lanes": 4}}
        self.now["a"] = {**root, "tunnels": [tunnel], "displays": self.monitors()["displays"]}
        self.send("a", self.now["a"])
        run = self.run_display(count=1)
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(self.commands, [("lab1", {"operation": "reset-port", "device": "0-0", "uuid": HOST_UUID, "adapter": 3})])

    def test_display_is_on(self):
        """The tunnel is there but the monitor can still be black."""
        self.connect(self.monitors())
        for after, reason in (
                (self.monitors(mode=None), "Screen of lab1 is not on"),
                (self.monitors(mode="1024x768@60"), "Screen of lab1 has mode 1024x768@60, it was 1920x1200@60"),
                ({**self.monitors(), "displays": []}, "Screen of lab1 is not connected"),
                (self.monitors(displays=False), "modes of the monitors of lab1 are not known")):
            self.now["a"] = self.monitors()
            run = self.run_display([after], count=1)
            self.assertEqual((run["outcome"], run["reason"]), ("failed", f"{reason} (time 1 of 1)"))
        # Nothing to compare to.
        both = self.monitors()
        both["displays"].append({"card": "card0", "connector": "DP-3", "monitor": None, "mode": None})
        for before, reason in ((self.monitors(mode=None), "Screen of lab1 was not on, so that is not checked"),
                               (both, "unknown monitor of lab1 was not on, so that is not checked"),
                               (self.monitors(displays=False), "modes of the monitors of lab1 were not known, so they are not checked")):
            self.now["a"] = before
            run = self.run_display(count=1)
            self.assertEqual((run["outcome"], run["reason"]), ("passed", reason))

    def test_display_modes(self):
        def compare(before, now):
            def found(shown):
                displays = [{"card": "card0", "connector": connector, "monitor": name, "mode": mode} for connector, name, mode in shown]
                return display_test.find_displays({"hosts": [{"name": "a", "displays": displays}]}, ["a"])["a"]
            return display_test.compare_displays("a", found(before), found(now))

        first, second = ("DP-1", "X", "1@60"), ("DP-2", "Y", "2@60")
        # They can change places, and there can be new ones.
        self.assertEqual(compare([first, second], [("DP-2", "X", "1@60"), ("DP-1", "Y", "2@60"), ("DP-3", "Z", None)]), [])
        # The ones that were off and the ones that are not DisplayPort do not matter.
        self.assertEqual(compare([("DP-1", "X", None), ("eDP-1", "Panel", "3@60")], []), [])
        # There can be two that are the same.
        same = ("DP-2", "X", "1@60")
        self.assertEqual(compare([first, same], [first]), ["X of a is not connected"])
        self.assertEqual(compare([first, same], [first, ("DP-2", "X", None)]), ["X of a is not on"])
        self.assertEqual(compare([first, same], [("DP-1", "X", None), ("DP-2", "X", "2@60")]),
                         ["X of a is not on", "X of a has mode 2@60, it was 1@60"])

    def test_display_ports(self):
        """The first reset disconnects the other ports that are behind the same one."""
        nodes = [{"id": name, "parent": parent, "parent_adapter": adapter} for name, parent, adapter in (
            ("0-0", None, None), ("0-1", "0-0", 1), ("0-3", "0-0", 3), ("0-301", "0-1", 3), ("0-50301", "0-301", 5))]
        data = {"hosts": [{"name": name, "nodes": nodes} for name in ("a", "b")]}

        def leave(*ports):
            return [p[:2] + p[3:] for p in display_test.leave_outer(data, [(h, d, "uuid", a) for h, d, a in ports])]
        first, second, third, last = ("a", "0-0", 1), ("a", "0-0", 3), ("a", "0-1", 3), ("a", "0-301", 5)
        self.assertEqual(leave(last, third, first, second, first), [first, second])
        self.assertEqual(leave(last, second), [second, last])
        self.assertEqual(leave(last, third), [third])
        # Another port of the same device, and another host.
        self.assertEqual(leave(last, ("a", "0-1", 5), ("b", "0-0", 1)), [("a", "0-1", 5), last, ("b", "0-0", 1)])

    def test_display_tracing(self):
        """What is there during tracing is from before it."""
        self.connect(self.monitors())
        self.assertEqual(self.run_display([{**self.monitors(rate=1620), "tracing": True}], count=1)["reason"],
                         "the monitors cannot be read because somebody is tracing lab1")
        with self.assertRaisesRegex(links.Refused, "stop tracing lab1"):
            self.start("display", hosts=["lab1"])

    def test_display_at_start(self):
        self.connect(self.monitors(details=False))
        run = self.run_display()
        self.assertEqual((run["outcome"], run["reason"]), (
            "passed", "bandwidth of the monitor in lab1 0-1 adapter 11 was not known, so it is not checked"))
        self.now["a"] = self.monitors(tunnel=False)
        run = self.run_display()
        self.assertEqual((run["outcome"], run["reason"]), ("failed", "the monitors were disconnected before this started"))

    def test_display_goes_away(self):
        """It is not enough that the tunnel is there once."""
        self.connect(self.monitors())
        seen = []

        def find_problems(test, expected, data):
            seen.append(len(seen))
            return ["it is gone"] if len(seen) == 2 else []
        with unittest.mock.patch.object(display_test.DisplayTest, "find_problems", find_problems):
            self.assertEqual(self.run_display(count=1)["outcome"], "passed")
        self.assertEqual(len(seen), 4)

    def test_display_refused(self):
        self.connect(self.monitors())
        with self.assertRaisesRegex(links.Refused, "no monitors behind the links of lab2"):
            self.start("display", hosts=["lab2"])
        self.allowed["a"].remove("suspend")
        self.send("a")
        with self.assertRaisesRegex(links.Refused, "not allowed on lab1"):
            self.start("display", hosts=["lab1"], after="s2idle")
        self.send("a", {**self.monitors(), "hibernation": {"possible": False, "details": "there is no swap"}})
        with self.assertRaisesRegex(links.Refused, "there is no swap"):
            self.start("display", hosts=["lab1"], after="disk")

    def test_display_time(self):
        """The dock goes away with the monitor."""
        self.connect(self.monitors())

        def answer(name, command):
            self.now["a"] = self.monitors(details=False)
            self.send("a", host(HOST_UUID))
            time.sleep(0.3)
            self.send("a", self.monitors(details=False))
            # The speed is known later.
            self.later(0.2, self.now.update, {"a": self.monitors()})
            return {}
        with (unittest.mock.patch.multiple(runs, INTERVAL=0.01, BACK_TIME=0.3),
              unittest.mock.patch.multiple(display_test, SETTLE=0.01, BACK_TIME=5)):
            self.answer = answer
            run = self.run_test("display", hosts=["lab1"], count=2, pause=0)
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        values = {}
        for v in run["results"]["values"]:
            values.setdefault(v["label"], []).append(v["value"])
        self.assertEqual({label: len(v) for label, v in values.items()},
                         {"Time until the tunnels are back": 2, "Time until the monitors are ready": 2})
        for tunnels, ready in zip(*values.values()):
            self.assertTrue(0.2 <= tunnels < 5 and ready >= tunnels + 0.1, values)
        self.assertRegex(run["summary"], "^2 of 2 times, monitors ready in ")

    # Reboot test

    def boot(self, agent):
        """The first message of the kernel after the boot."""
        self.boots = getattr(self, "boots", 1) + 1
        now = time.time()
        self.collector.add_log(agent, {"boot": f"boot{self.boots}", "now": now, "messages": [
            {"seq": 0, "time": now, "timestamp": 0.0, "level": 6, "text": "Linux version"}]})

    def reboot(self, answer=None, **values):
        def reboot(name, command):
            self.later(0.05, self.boot, {"lab1": "a", "lab2": "b"}[name])
            return {}
        self.answer = answer or reboot
        with (unittest.mock.patch.multiple(runs, INTERVAL=0.01, BACK_TIME=0.3),
              unittest.mock.patch.object(reboot_test, "INTERVAL", 0.01)):
            return self.run_test("reboot", **{"hosts": ["lab1"], "pause": 0, "count": 2, **values})

    def test_reboot(self):
        self.connect()
        self.log("a", "hello")
        self.now = {"a": host("new", peer("0-1", PEER_UUID, 1)), "b": host(PEER_UUID, peer("0-3", "new", 3), adapter=3)}
        run = self.reboot()
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(run["summary"], "2 of 2 reboots, started in 0 – 0 s")
        self.assertEqual(self.commands, [("lab1", {"operation": "reboot"})] * 2)
        self.assertEqual([v["label"] for v in run["results"]["values"]],
                         ["Reboot of lab1", "Time until everything is back"] * 2)
        self.commands.clear()
        self.assertEqual(self.reboot(hosts=["lab1", "lab2"], count=1)["outcome"], "passed")
        self.assertEqual(sorted(n for n, _ in self.commands), ["lab1", "lab2"])

    def test_reboot_device_is_lost(self):
        self.connect(host(HOST_UUID, device("0-1", "x")), host(PEER_UUID))
        self.now["a"] = host("new", device("0-1", "y"))
        self.assertEqual(self.reboot()["reason"], "lab1 0-1 did not come back (reboot 1 of 2)")

    def test_reboot_does_not_start(self):
        self.connect()
        self.log("a", "hello")
        with unittest.mock.patch.object(reboot_test.RebootTest.settings[1], "low", 0):
            run = self.reboot(lambda name, command: {}, limit=0)
        self.assertEqual(run["reason"], "lab1 did not start again in 0 seconds (reboot 1 of 2)")
        run = self.reboot(lambda name, command: {"done": False, "message": "no reboot"})
        self.assertEqual(run["reason"], "lab1: no reboot (reboot 1 of 2)")

    def test_reboot_refused(self):
        self.connect()
        self.allowed["b"].remove("reboot")
        with self.assertRaisesRegex(links.Refused, "not allowed on lab2"):
            self.start("reboot", hosts=["lab2"])
        with self.assertRaisesRegex(links.Refused, "too old"):
            self.collector.change("lab2", {"operation": "reboot"}, "me")
        # The agents here do not tell that they can do this.
        with self.assertRaisesRegex(links.Refused, "too old"):
            self.collector.change("lab2", {"operation": "power-off"}, "me")

    # Plug test

    # Disk test

    def connect_disks(self):
        self.connect({**host(HOST_UUID, peer("0-1", PEER_UUID, 1)), "buses": BUSES},
                     host(PEER_UUID, peer("0-3", HOST_UUID, 3), adapter=3))

    @staticmethod
    def disk(**values):
        return {"device": "0000:01:00.0", "name": "nvme0n1", "read": 10 ** 9, "rate": 8e9, "wrong": 0, "problem": "",
                **values}

    def test_disk(self):
        self.connect_disks()
        notified = []
        self.collector.notifier.send = lambda *values: notified.append(values[:2])
        self.answer = lambda name, command: {"disks": [self.disk()]}
        run = self.run_test("disk", hosts=["lab1"], seconds=15)
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(notified, [("passed", "Test tunneled disks of lab1 passed")])
        self.assertEqual(run["summary"], "2.0 GB read, Speed of nvme0n1 (0000:01:00.0) of lab1 8 – 8 Gb/s")
        self.assertEqual(self.commands, [("lab1", {"operation": "read-disks", "seconds": s}) for s in (10, 5)])

    def test_history_of_host(self):
        """The result is not in the history of the other host that is connected."""
        self.connect({**host(HOST_UUID, peer("0-1", PEER_UUID, 1))},
                     {**host(PEER_UUID, peer("0-3", HOST_UUID, 3), adapter=3), "buses": BUSES})
        self.answer = lambda name, command: {"disks": [self.disk()]}
        self.assertEqual(self.run_test("disk", hosts=["lab2"], seconds=5)["hosts"], ["lab2", "lab1"])
        self.assertEqual([e["host"] for e in self.collector.database.events(100) if e["what"].startswith("Test tunneled")], ["lab2"])

    def test_disk_fails(self):
        self.connect_disks()
        for answer, reason in (
                ({"disks": [self.disk(wrong=2)]}, "nvme0n1 (0000:01:00.0) of lab1 returned different data 2 times"),
                ({"disks": [self.disk(problem="in use", read=0, rate=0)]}, "nvme0n1 (0000:01:00.0) of lab1: in use"),
                ({"disks": [self.disk(name="", problem="no disk", read=0, rate=0)]}, "0000:01:00.0 of lab1: no disk"),
                ({"disks": [self.disk(read=0, rate=0)]}, "nothing could be read from nvme0n1 (0000:01:00.0) of lab1"),
                ({"done": False, "message": "no disks", "disks": []}, "lab1: no disks")):
            self.answer = lambda name, command: answer
            self.assertEqual(self.run_test("disk", hosts=["lab1"], seconds=5)["reason"], f"{reason} (step 1 of 1)")

    def test_disk_is_lost(self):
        self.connect_disks()
        answers = iter([[self.disk(), self.disk(name="sda", device="2-1")], [self.disk()]])
        self.answer = lambda name, command: {"disks": next(answers)}
        self.assertEqual(self.run_test("disk", hosts=["lab1"], seconds=20)["reason"],
                         "sda (2-1) of lab1 is not there any more (step 2 of 2)")

    def test_disk_refused(self):
        self.connect_disks()
        with self.assertRaisesRegex(links.Refused, "lab2 does not have disks behind tunnels"):
            self.start("disk", hosts=["lab2"])
        self.allowed["a"].remove("disks")
        with self.assertRaisesRegex(links.Refused, "not allowed on lab1"):
            self.start("disk", hosts=["lab1"])
        with self.assertRaisesRegex(links.Refused, "too old"):
            self.collector.change("lab1", {"operation": "read-disks", "seconds": 1}, "me")

    # Power strips

    def add_strip(self, starts=True):
        """Both hosts start when they get power."""
        test = self

        class Strip(strips.Strip):
            numbers = ("1", "2", "3")

            def is_on(self, outlet):
                if test.strip_error:
                    raise strips.Error(test.strip_error)
                return test.on[outlet]

            def turn(self, outlet, on):
                test.turned.append((outlet, on))
                if on and not test.on[outlet] and starts and outlet in "12":
                    test.later(0.05, test.boot, "ab"[int(outlet) - 1])
                test.on[outlet] = on

        self.on, self.turned, self.strip_error = {"1": True, "2": True, "3": False}, [], ""
        self.collector.strips = {"s": Strip({"name": "s", "outlets": {"1": "lab1", "2": "lab2", "3": "hub"}})}
        self.collector.read_outlets()
        for target, values in ((collector, {"CUT_TIME": 0}), (runs, {"INTERVAL": 0.01, "BACK_TIME": 0.3}),
                               (reboot_test, {"INTERVAL": 0.01})):
            patch = unittest.mock.patch.multiple(target, **values)
            patch.start()
            self.addCleanup(patch.stop)

    def cut(self, **values):
        with unittest.mock.patch.object(powercut.PowerCutTest.settings[-1], "low", 0):
            return self.run_test("power-cut", **{"hosts": ["lab1"], "pause": 0, "count": 2, "off": 0, **values})

    def test_outlets(self):
        self.connect()
        self.assertEqual([h["outlet"] for h in self.collector.lab()["hosts"]], [None, None])
        self.add_strip()
        states = lambda: [o["on"] for o in self.collector.lab()["strips"][0]["outlets"]]
        self.assertEqual(states(), [True, True, False])
        self.assertEqual(self.collector.lab()["hosts"][1]["outlet"], {"strip": "s", "outlet": "2", "on": True})
        self.assertIn("power-cut", self.collector.lab()["available"]["lab1"])
        self.collector.set_outlet("s", "3", "on", "me")
        self.collector.set_outlet("s", "1", "cycle", "me")
        self.assertEqual(self.turned, [("3", True), ("1", False), ("1", True)])
        self.collector.set_outlet("s", "2", "off", "me")
        self.assertEqual(states(), [True, False, True])
        self.turned.clear()
        with unittest.mock.patch.object(self.collector.strips["s"], "is_on", side_effect=[True, strips.Error("x"), True, True, True, True]), \
                self.assertRaisesRegex(links.Refused, "x"):
            self.collector.set_outlet("s", "3", "cycle", "me")
        self.assertEqual(self.turned[-1], ("3", True))
        self.strip_error = "broken"
        with self.assertRaisesRegex(links.Refused, "broken"):
            self.collector.set_outlet("s", "2", "on", "me")
        found = self.collector.lab()
        self.assertEqual((found["strips"][0]["error"], states()), ("broken", [None] * 3))
        self.assertEqual([(e["host"], e["action"], e["what"], e["details"]) for e in found["history"]
                          if e["what"].startswith(("Turn", "Power"))], [
            ("lab2", "failed", "Turn on lab2", "broken"), ("", "failed", "Power cycle hub", "x"),
            ("lab2", "done", "Turn off lab2", "by me"),
            ("lab1", "done", "Power cycle lab1", "by me"), ("", "done", "Turn on hub", "by me")])
        for name, outlet in (("x", "1"), ("s", "4")):
            with self.assertRaisesRegex(links.Refused, "there is no"):
                self.collector.set_outlet(name, outlet, "on", "me")
        with self.assertRaisesRegex(ValueError, "no such action"):
            self.collector.set_outlet("s", "1", "x", "me")

    def test_power_cut(self):
        self.connect()
        self.log("a", "hello")
        self.add_strip()
        run = self.cut()
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(run["summary"], "2 of 2 power cuts, started in 0 – 0 s")
        self.assertEqual(self.turned, [("1", False), ("1", True)] * 2)
        self.assertNotIn("reboot", self.operations())
        self.turned.clear()
        self.assertEqual(self.cut(hosts=["lab1", "lab2"], count=1)["outcome"], "passed")
        self.assertEqual(self.turned, [("1", False), ("2", False), ("1", True), ("2", True)])

    def test_power_cut_stopped(self):
        self.connect()
        self.add_strip()
        number = self.start("power-cut", hosts=["lab1"], off=60)
        while self.on["1"]:
            time.sleep(0.01)
        for outlet in ("1", "3"):  # The hub can be in the test
            with self.assertRaisesRegex(links.Refused, "running a test"):
                self.collector.set_outlet("s", outlet, "off", "me")
        self.collector.stop_run(number)
        self.assertEqual(self.wait(number)["outcome"], "stopped")
        self.assertTrue(self.on["1"])

    def test_collector_stops(self):
        """The hosts must have power after that."""
        self.connect()
        self.add_strip(starts=False)
        number = self.start("power-cut", hosts=["lab1"], off=60)
        while self.on["1"]:
            time.sleep(0.01)
        self.collector.finish()
        self.assertTrue(self.on["1"])
        self.assertEqual(self.collector.database.runs(1, number)[0]["outcome"], "stopped")
        self.assertFalse(self.collector.is_busy())
        for start in (lambda: self.start("power-cut", hosts=["lab1"]), lambda: self.collector.set_outlet("s", "1", "off", "me"),
                      lambda: self.collector.set_switch("s", "1", "me")):
            with self.assertRaisesRegex(links.Refused, "the collector is stopping"):
                start()

    def test_collector_stops_during_cycle(self):
        self.connect()
        self.add_strip(starts=False)
        with unittest.mock.patch.object(collector, "CUT_TIME", 0.3):
            thread = threading.Thread(target=self.collector.set_outlet, args=("s", "1", "cycle", "me"))
            thread.start()
            while self.on["1"]:
                time.sleep(0.01)
            self.collector.finish()
            self.assertTrue(self.on["1"])
            thread.join()

    def test_power_cut_problems(self):
        self.connect()
        with self.assertRaisesRegex(links.Refused, "not in any outlet"):
            self.start("power-cut", hosts=["lab1"])
        self.log("a", "hello")
        self.add_strip(starts=False)
        with unittest.mock.patch.object(powercut.PowerCutTest.settings[1], "low", 0):
            self.assertEqual(self.cut(limit=0)["reason"], "lab1 did not start again in 0 seconds (power cut 1 of 2)")
        self.strip_error = "broken"
        self.assertEqual(self.cut()["reason"], "lab1: broken (power cut 1 of 2)")

    def add_switch(self, port="1"):
        """The hosts are connected through the switch."""
        def connect(selected):
            self.connected.append(selected)
            if self.switch_error:
                raise switches.Error(self.switch_error)
            if selected and self.stays_out:
                return
            self.send("a", None if selected else host(HOST_UUID))
            self.send("b", None if selected else host(PEER_UUID, adapter=3))

        self.connected, self.switch_error, self.stays_out = [], "", False
        switch = switches.Switch({"name": "one"})
        switch.ports = ("1", "2")
        switch.connect = connect
        self.collector.switches = {"one": switch}
        self.collector.positions = {"one": port}
        for name, value in (("INTERVAL", 0.01), ("GONE_TIME", 0.1), ("BACK_TIME", 0.1)):
            patch = unittest.mock.patch.object(plug_test, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_plug(self):
        self.connect()
        self.add_switch()
        self.assertEqual(self.collector.lab()["available"]["switch one"], ["plug"])
        run = self.run_test("plug", switch="one", count=2, seconds=0, pause=0)
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(self.connected, [None, "1"] * 2)
        self.assertRegex(run["summary"], "^2 of 2 plugs, back in ")
        self.assertEqual((run["title"], run["hosts"]), ("Test plug of one", ["lab1", "lab2"]))

    def test_switch_place(self):
        self.connect()
        self.add_switch()
        place = lambda: self.collector.lab()["switches"][0]["place"]
        self.assertIsNone(place())
        self.collector.set_switch("one", None, "me")
        self.assertIsNone(place())
        self.assertEqual(self.collector.places, {"one": {"1": {"host": "lab1", "node": "0-0", "adapter": 1}}})
        self.collector.set_switch("one", "1", "me")
        self.assertEqual(place(), {"host": "lab1", "node": "0-0", "adapter": 1})
        self.assertEqual(self.start_collector().places, self.collector.places)

        # Now it is behind a hub of the other host, and there is nothing in the first port.
        hub, disk = device("0-1", "hub"), device("0-301", "disk", parent="0-1", adapter=3)
        both = {None: [hub], "1": [hub], "2": [hub, disk]}
        self.collector.switches["one"].connect = lambda port: self.send("b", host(PEER_UUID, *both[port]))
        self.send("a", host(HOST_UUID))
        self.send("b", host(PEER_UUID, hub))
        self.collector.set_switch("one", "2", "me")
        self.assertEqual(place(), {"host": "lab2", "node": "0-1", "adapter": 3})
        self.assertEqual(self.run_test("plug", switch="one", count=1, seconds=0)["hosts"], ["lab2"])
        self.collector.set_switch("one", "1", "me")
        self.assertIsNone(place())

        # The hub and what is behind it come together.
        both.update({None: [], "2": [hub, disk]})
        self.collector.set_switch("one", None, "me")
        self.collector.set_switch("one", "2", "me")
        self.assertEqual(place(), {"host": "lab2", "node": "0-0", "adapter": 1})

    def test_switch_between_devices(self):
        self.connect()
        self.add_switch()
        behind = {"1": [device("0-1", "dock"), device("0-301", "disk", parent="0-1", adapter=3)],
                  "2": [device("0-1", "hub"), device("0-501", "x", parent="0-1", adapter=5),
                        device("0-701", "y", parent="0-1", adapter=7)]}
        self.send("b", host(PEER_UUID, adapter=3))
        # The host may not tell separately that the previous ones are gone.
        for separate in (True, False):
            def connect(port, separate=separate):
                if separate or port is None:
                    self.send("a", host(HOST_UUID))
                if port is not None:
                    self.send("a", host(HOST_UUID, *behind[port]))

            self.collector.places = {}
            self.collector.switches["one"].connect = connect
            connect("1")
            for port in ("2", "1", "2", "1"):
                self.collector.set_switch("one", port, "me")
                found = self.collector.lab()
                self.assertEqual(found["switches"][0]["place"], {"host": "lab1", "node": "0-0", "adapter": 1})
                self.assertEqual([n["uuid"] for n in found["hosts"][0]["nodes"][1:]], [n["uuid"] for n in behind[port]])
                self.assertEqual(self.run_test("plug", switch="one", count=1, seconds=0)["outcome"], "passed")

    def test_switch_loses_power(self):
        self.connect()
        self.add_switch()
        switch = self.collector.switches["one"]
        def state():
            self.collector.check_switches()
            return [self.collector.lab()["switches"][0][k] for k in ("port", "known", "missing")]

        switch.identity = lambda: "1"
        self.assertEqual(state(), [None, False, False])  # Not known when it was used
        self.collector.set_switch("one", "2", "me")
        self.assertEqual(state(), ["2", True, False])
        restarted = self.start_collector()
        restarted.switches = {"one": switch}
        restarted.check_switches()
        self.assertEqual(restarted.lab()["switches"][0]["port"], "2")
        # It is not known what was connected if the collector ended in the middle.
        with unittest.mock.patch.object(switch, "connect", lambda port: found.append(self.start_collector())):
            found = []
            self.collector.set_switch("one", "2", "me")
        self.assertEqual(found[0].positions, {})
        switch.identity = lambda: ""
        version = self.collector.version
        self.assertEqual(state(), [None, False, True])
        self.assertGreater(self.collector.version, version)
        # It is there again, also when nobody noticed that it was gone.
        switch.identity = lambda: "2"
        self.assertEqual(state(), [None, False, False])
        restarted.check_switches()
        self.assertFalse(restarted.lab()["switches"][0]["known"])
        self.collector.set_switch("one", "2", "me")
        self.assertEqual(state(), ["2", True, False])

        # The others do not wait for the USB, and what was read before the switch was used is not for it.
        def identity():
            switch.identity = lambda: "3"
            thread = threading.Thread(target=self.collector.set_switch, args=("one", "1", "me"))
            thread.start()
            thread.join(10)
            self.assertFalse(thread.is_alive())
            return ""
        switch.identity = identity
        self.assertEqual(state(), ["1", True, False])

    def test_checking_switches_continues(self):
        """The disk can be full for a while."""
        class Done(Exception):
            pass
        with (unittest.mock.patch.object(self.collector, "check_switches", side_effect=[OSError("disk is full"), None, Done]) as check,
              unittest.mock.patch("vasama.collector.SWITCH_CHECK_TIME", 0), contextlib.redirect_stderr(io.StringIO()) as output,
              self.assertRaises(Done)):
            self.collector.follow_switches()
        self.assertEqual(check.call_count, 3)
        self.assertIn("disk is full", output.getvalue())

    def test_two_switches(self):
        self.connect()
        self.add_switch()
        there = {"one": [], "two": []}
        behind = {"one": device("0-1", "dock"), "two": device("0-3", "hub", adapter=3)}

        def send(name, port):
            there[name] = [behind[name]] if port == "1" else []
            self.send("a", host(HOST_UUID, *there["one"], *there["two"]))

        for name in there:
            switch = switches.Switch({"name": name})
            switch.ports = ("1", "2")
            switch.connect = lambda port: None
            self.collector.switches[name] = switch
        self.collector.positions = {"one": None, "two": None}
        self.send("b", host(PEER_UUID, adapter=3))
        send("one", None)
        places = lambda: [s["place"] and s["place"]["adapter"] for s in self.collector.lab()["switches"]]

        # No way to tell which one is which.
        for name in there:
            self.collector.set_switch(name, "1", "me")
        for name in there:
            send(name, "1")
        self.assertEqual(places(), [None, None])

        # One after another, the first one is already found when the second is used.
        self.collector.switched = {}
        for name in there:
            send(name, None)
        for name in there:
            self.collector.set_switch(name, "1", "me")
            send(name, "1")
        self.assertEqual(places(), [1, 3])

        # The places are known now, so these can be used at the same time.
        for port in (None, "1"):
            for name in there:
                self.collector.set_switch(name, port, "me")
            for name in reversed(there):
                send(name, port)
        self.assertEqual(places(), [1, 3])

    def test_switch_place_if_position_is_not_known(self):
        self.connect()
        self.add_switch()
        self.collector.positions = {}
        connect = self.collector.switches["one"].connect

        def reconnect(port):
            connect(None)
            connect(port)
            self.send("a", self.hosts["a"])
            self.send("b", self.hosts["b"])

        self.stays_out = True
        self.collector.switches["one"].connect = reconnect
        self.collector.set_switch("one", "2", "me")
        self.assertEqual(self.collector.lab()["switches"][0]["place"], {"host": "lab1", "node": "0-0", "adapter": 1})

    def test_plug_does_not_come_back(self):
        self.connect()
        self.add_switch()
        self.stays_out = True
        run = self.run_test("plug", switch="one", count=2, seconds=0)
        self.assertEqual(run["reason"], "lab1 0-1 did not come back, lab2 0-3 did not come back (unplug 1 of 2)")

    def test_plug_is_connected_after_stop(self):
        self.connect()
        self.add_switch()
        number = self.start("plug", switch="one", seconds=60)
        while not self.connected:
            time.sleep(0.01)
        with self.assertRaisesRegex(links.Refused, "running a test"):
            self.collector.set_switch("one", "2", "me")
        self.collector.stop_run(number)
        self.assertEqual(self.wait(number)["outcome"], "stopped")
        self.assertEqual(self.connected, [None, "1"])

    def test_plug_nothing_happens(self):
        self.connect()
        self.add_switch()
        self.collector.switches["one"].connect = lambda port: None
        run = self.run_test("plug", switch="one", seconds=0)
        self.assertIn("nothing was disconnected", run["reason"])

    def test_switch(self):
        self.connect()
        self.add_switch()
        self.assertEqual(self.collector.set_switch("one", None, "me"), {"name": "one", "port": None})
        with self.assertRaisesRegex(links.Refused, "nothing is connected"):
            self.start("plug", switch="one")
        with self.assertRaisesRegex(links.Refused, "no switch called"):
            self.start("plug", switch="two")
        with self.assertRaisesRegex(ValueError, "test of a switch"):
            self.start("plug", hosts=["lab1"])
        self.collector.set_switch("one", "2", "me")
        self.assertEqual(self.start_collector().positions, {"one": "2"})
        self.switch_error = "broken"
        with self.assertRaisesRegex(links.Refused, "broken"):
            self.collector.set_switch("one", "1", "me")
        found = self.collector.lab()
        self.assertEqual(found["switches"], [
            {"name": "one", "ports": ["1", "2"], "port": None, "known": False, "missing": False, "place": None}])
        self.assertEqual([(e["action"], e["what"], e["details"]) for e in found["history"] if "one" in e["what"]], [
            ("failed", "Connect port 1 of one", "broken"), ("done", "Connect port 2 of one", "by me"),
            ("done", "Disconnect one", "by me")])
        for name, port in (("two", "1"), ("one", "3")):
            with self.assertRaisesRegex(links.Refused, "there is no"):
                self.collector.set_switch(name, port, "me")

    def test_switch_without_host(self):
        self.connect()
        self.add_switch()

        def last():
            return next(e["host"] for e in self.collector.lab()["history"] if e["what"] == "Disconnect one")
        self.collector.set_switch("one", None, "me")
        self.collector.set_switch("one", "1", "me")
        self.collector.set_switch("one", None, "me")
        self.assertEqual(last(), "lab1")
        # Something else can be there now.
        self.collector.set_switch("one", "1", "me")
        self.collector.switches["one"].connect = lambda port: None
        self.collector.seen["a"] = 1
        self.collector.set_switch("one", None, "me")
        self.assertEqual(last(), "")

    def test_switch_settings_are_broken(self):
        self.store.switches.write_text("x")
        self.assertEqual(self.start_collector().switches, {})

    # Swap test

    def swap(self, wakes=False, finds=lambda port: port, test="swap", seconds=10, late=0, free=(), **settings):
        """The host sees only after the resume what was changed during the sleep.

        Late is how many times there is no link when port 2 is connected. Free are more ports that have nothing.
        """
        self.connect()
        self.add_switch()
        self.send("b", host(PEER_UUID, adapter=3))
        dock, disk = device("0-1", "dock"), device("0-301", "disk", parent="0-1", adapter=3)
        hub = {**device("0-1", "hub"), "name": "Hub"}
        behind = {None: [], "1": [dock, disk], "2": [hub], **{port: [] for port in free}}
        self.collector.switches["one"].ports += tuple(free)
        sleeping, changed = threading.Event(), threading.Event()
        self.used = []

        def connect(port):
            self.used.append((port, sleeping.is_set()))
            found = finds(port) if sleeping.is_set() else port
            if port == "2" and sum(p == "2" for p, _ in self.used) <= late:
                found = None
            self.now["a"] = host(HOST_UUID, *behind[found])
            if not sleeping.is_set():
                self.send("a", self.now["a"])
            changed.set()

        def answer(name, command):
            changed.clear()
            sleeping.set()
            self.assertEqual(name, "lab1")
            changed.wait(5)
            sleeping.clear()
            return {"sleep": {"seconds": 5.1, "resume": None, "hardware": None, "woken": "interrupt 9"} if wakes else {
                "seconds": 11, "resume": 1, "hardware": None, "woken": None}}

        self.answer = answer
        self.collector.switches["one"].connect = connect
        connect("1")
        self.collector.places = {"one": {"1": {"host": "lab1", "node": "0-0", "adapter": 1}}}
        self.used.clear()
        with (unittest.mock.patch.multiple(runs, INTERVAL=0.01, BACK_TIME=0.2, MIDDLE=0.005),
              unittest.mock.patch.multiple(swap_test, QUIET=0.03, SETTLE=0, INTERVAL=0.01, BACK_TIME=0.2)):
            return self.run_test(test, switch="one", **({} if seconds is None else {"seconds": seconds}), **settings)

    def test_swap(self):
        run = self.swap(count=3)
        self.assertEqual((run["outcome"], run["reason"], run["summary"]), ("passed", "", "3 of 3 swaps"))
        # What is there is found first, and the first port is connected again in the end.
        self.assertEqual(self.used, [("2", False), ("1", False), ("2", True), ("1", True), ("2", True), ("1", False)])
        self.assertEqual({v["label"] for v in run["results"]["values"]},
                         {"Resume of lab1", "Time until the new devices are there"})
        self.assertEqual(self.collector.lab()["switches"][0]["place"], {"host": "lab1", "node": "0-0", "adapter": 1})

    def test_swap_link_is_late(self):
        """What was not there in the beginning would be wrong when it comes later."""
        run = self.swap(count=2, late=1)
        self.assertEqual((run["outcome"], run["reason"], run["summary"]), ("passed", "", "2 of 2 swaps"))
        self.assertEqual(self.used[:4], [("2", False), ("1", False), ("2", False), ("1", False)])

    def test_swap_nothing_behind_port(self):
        """The host is not suspended if a port that was asked for has nothing, or only one is left."""
        for ports, reason in ((["1", "2"], "nothing was found behind port 2"),
                              (None, "only port 1 has something behind it")):
            with self.subTest(ports=ports):
                run = self.swap(count=2, late=10, ports=ports)
                self.assertEqual((run["outcome"], run["reason"]), ("failed", reason))
                self.assertEqual(self.used[-1], ("1", False))
                self.assertFalse(any(slept for _, slept in self.used))

    def test_swap_free_ports(self):
        """These are not used if all of the ports are, but it is told."""
        run = self.swap(count=2, free=("3", "4"))
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(run["summary"], "2 of 2 swaps, nothing behind port 3 and 4")
        self.assertEqual([port for port, slept in self.used if slept], ["2", "1"])

    def test_swap_old_devices_stay(self):
        run = self.swap(count=1, finds=lambda port: "1")
        self.assertEqual(run["reason"], "lab1 0-1 is still there, lab1 0-301 is still there, lab1 0-1 (Hub) is not there "
                                        "(swap 1 of 1, port 1 to 2)")
        self.assertEqual(self.used[-1], ("1", False))

    def test_swap_new_devices_are_missing(self):
        run = self.swap(count=2, finds=lambda port: None, keep_going=True)
        self.assertEqual(run["reason"], "2 failed, the first one was swap 1 of 2, port 1 to 2: lab1 0-1 (Hub) is not there")

    def test_swap_wakes_up(self):
        run = self.swap(count=1, wakes=True)
        self.assertEqual((run["outcome"], run["summary"]), ("passed", "1 of 1 swaps, 1 of them woke up the host"))

    def test_swap_must_not_wake_up(self):
        run = self.swap(count=1, wakes=True, no_wake=True)
        self.assertIn("changing the port woke up lab1", run["reason"])

    def test_example(self):
        """The one in README.md must work."""
        text = (pathlib.Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
        code = "class MySwap" + text.split("class MySwap")[1].split("```")[0]
        found = {"SwitchRun": runs.SwitchRun, "time": time}
        exec(code.replace("wait_settled(10)", "wait_settled(0.03)"), found)
        for finds, reason in ((lambda port: port, ""), (lambda port: "1", "lab1 0-1 is there, ")):
            with unittest.mock.patch.dict(tests.TESTS, myswap=found["MySwap"]):
                run = self.swap(test="myswap", seconds=None, finds=finds)
            self.assertEqual(run["outcome"], "failed" if reason else "passed")
            self.assertTrue(run["reason"].startswith(reason), run["reason"])

    def test_swap_ports(self):
        with self.assertRaisesRegex(links.Refused, "at least two"):
            self.swap(ports=["1"])
        for ports, error, reason in (([], links.Refused, "at least two"), (["1", "3"], links.Refused, "no port 3"), (["1", "1"], ValueError, "invalid")):
            with self.assertRaisesRegex(error, reason):
                self.start("swap", switch="one", ports=ports)
        self.collector.places = {}
        with self.assertRaisesRegex(links.Refused, "not known where"):
            self.start("swap", switch="one")

    # Adding tests

    def test_new_test(self):
        class New(runs.Run):
            name, title, button, help = "new", "Try", "Try", "try it"
            settings = (runs.Number("count", "Count", 2, ("--count",), "", 1, 5),)

            def execute(self):
                for number in self.repeat(self.settings["count"]):
                    with self.attempt(f"number {number}"):
                        if number == 2:
                            raise runs.Failure("two")
                        self.add_value("Speed", number * 1.5, "m/s")

        self.connect()
        with unittest.mock.patch.dict(tests.TESTS, new=New):
            data = self.collector.lab()
            self.assertIn("new", data["available"]["lab2 0-0 3"])
            self.assertEqual([s["name"] for s in data["tests"][-1]["settings"]], ["count", "keep_going"])
            run = self.run_test("new", count=3, keep_going=True)
            self.assertEqual((run["outcome"], run["summary"]), ("failed", "Speed 1.5 – 4.5 m/s"))
            self.assertEqual(len(run["results"]["failures"]), 1)
            with self.assertRaisesRegex(ValueError, "invalid count"):
                self.start("new", count=6)

    def test_command_line(self):
        self.connect()
        fake = unittest.mock.Mock(get=lambda path: self.collector.lab())
        found = client.list_links(fake)
        self.assertEqual(client.show_links(found).splitlines(), [
            "HOST  PORT   TESTS                       LINK",
            "lab1  -      suspend, hibernate, reboot  -",
            "lab2  -      suspend, hibernate, reboot  -",
            "lab1  0-0:1  link, data, reset           lab1 0-0 port 1 – lab2 0-0 port 3"])
        self.run_test(margins=["voltage"])
        header, row = client.show_results(self.collector.runs()).splitlines()
        self.assertRegex(row, r"^1   \d{4}-\d\d-\d\d \d\d:\d\d  passed  Test link lab1 .*  lowest 50 mV$")
        self.assertEqual(header.index("TEST"), row.index("Test link"))

    def test_not_available(self):
        def available(ports=None, **values):
            router = node("0-0", HOST_UUID, ports=[port(1, **(ports or {}))], **values)
            self.send("a", {**host(HOST_UUID), "nodes": [router, device("0-1", "x")]})
            return self.collector.lab()["available"]["lab1 0-0 1"]
        self.connect()
        self.assertEqual(available(), ["link", "reset"])
        self.assertEqual(available({"margining": True}, firmware_cm=False), ["link", "reset"])
        self.assertEqual(available({"margining": False}), ["reset"])
        # The firmware does not know if these are changed.
        self.assertEqual(available({"margining": False}, firmware_cm=True), [])
        self.assertEqual(available({"margining": False}, usb4_version=None), [])

    def test_available(self):
        self.connect()
        found = self.collector.lab()["available"]
        self.assertEqual(found, {
            **{name: ["suspend", "hibernate", "reboot"] for name in ("lab1", "lab2")},
            **{port: ["link", "data", "reset"] for port in ("lab1 0-0 1", "lab2 0-0 3")}})
        for test in tests.TESTS.values():
            for setting in test.all_settings():
                self.assertTrue(setting.is_valid(setting.default), setting.name)
                for value, _ in getattr(setting, "choices", ()):
                    self.assertTrue(setting.is_valid(value), setting.name)

    # Data test

    def steps(self, name="lab1"):
        return [c["step"] for n, c in self.commands if n == name]

    def test_data(self):
        self.connect()
        run = self.run_test("data", seconds=70)
        self.assertEqual((run["outcome"], run["reason"]), ("passed", ""))
        self.assertEqual(self.steps(), ["reserve", "open", "latency"] + ["run"] * 5)
        self.assertEqual([c["seconds"] for n, c in self.commands if n == "lab1"][3:], [15] * 4 + [10])
        self.assertEqual(run["results"]["latency"], LATENCY)
        self.assertEqual(run["results"]["speed"], 40e9)
        for e in run["results"]["ends"]:
            self.assertEqual((e["seconds"], e["received"], e["rates"]), (70, 5000, [30e9] * 5))
        self.assertEqual(run["summary"], "30.0 and 30.0 Gb/s, round trip 10.5 µs, no errors")
        # The other end has the same HopIDs in the other direction.
        first, second = (next(c["ends"][0] for n, c in self.commands if n == name) for name in ("lab1", "lab2"))
        self.assertEqual((first["in_hopid"], first["out_hopid"]), (second["out_hopid"], second["in_hopid"]))

    def test_errors(self):
        """Errors of the link are only counted if it was up all the time."""
        self.connect()
        self.growth = {"lab1": ((5, 0), (7, 0), (9, 0)), "lab2": ((0, 3), (421, 0), (0, 1))}
        expected = [{"host": "lab1", "node": "0-0", "adapter": 1, "hec": 0, "hopid": 0, "ecc": 0},
                    {"host": "lab2", "node": "0-0", "adapter": 3, "hec": 3, "hopid": 0, "ecc": 1}]
        run = self.run_test("data", seconds=10)
        self.assertEqual((run["outcome"], run["results"]["errors"]), ("passed", expected))
        self.assertEqual(self.run_test("link", margins=["voltage"])["results"]["errors"], expected)
        self.assertNotIn("errors", self.run_test("link", margins=["voltage"], trainings=1)["results"])
        # The hardware cleared them.
        self.growth["lab2"] = ((10**6, -5), (0, 0), (0, 0))
        self.assertEqual(self.run_test("data", seconds=10)["results"]["errors"], expected[:1])

    def test_one_at_a_time(self):
        self.connect()
        run = self.run_test("data", seconds=10, both=False)
        self.assertEqual([(c["ends"][0]["send"], c["ends"][0]["receive"]) for n, c in self.commands
                          if n == "lab1" and c["step"] == "run"], [(True, False), (False, True)])
        self.assertEqual([e["seconds"] for e in run["results"]["ends"]], [10, 10])

    def test_hopid_in_use(self):
        self.connect()
        self.answer = lambda name, c: {"done": False, "message": streams.IN_USE} if (
            c["ends"][0]["in_hopid"] < 12 and name == "lab2") else {}
        self.assertEqual(self.run_test("data")["outcome"], "passed")
        self.assertEqual(self.steps()[:4], ["reserve"] * 3 + ["open"])
        self.answer = lambda name, c: {"done": False, "message": "no stream"}
        run = self.run_test("data")
        self.assertEqual((run["outcome"], run["reason"]), ("failed", "lab1: no stream; lab2: no stream"))

    def test_no_latency(self):
        self.connect()
        self.answer = lambda name, c: {"data": [self.data(c["ends"][0], c, latency=None, problem="nothing came")]} if (
            c["step"] == "latency") else {}
        run = self.run_test("data")
        self.assertEqual(run["reason"], "latency could not be measured: nothing came")

    def lose(self, *numbers):
        def answer(name, command):
            if name == "lab1" and self.steps().count("run") in numbers and command["step"] == "run":
                return {"data": [self.data(command["ends"][0], command, lost=3)]}
            return {}
        self.answer = answer

    def test_slow_direction(self):
        """It is only a warning if one of the directions is much slower than the other."""
        self.connect()
        for rate, strict, outcome in (10e9, True, "passed"), (1.5e9, False, "passed"), (1.5e9, True, "failed"):
            with self.subTest(rate=rate, strict=strict):
                self.answer = lambda name, c: {"data": [self.data(c["ends"][0], c, rate=rate)]} if (
                    name == "lab2" and c["step"] == "run") else {}
                run = self.run_test("data", seconds=10, strict=strict)
                self.assertEqual((run["outcome"], run["reason"]), (outcome, "" if rate > 2e9 else (
                    "lab2 0-0 port 3 received only 1.5 Gb/s, and lab1 0-0 port 1 30.0 Gb/s")))

    def test_data_is_lost(self):
        self.connect()
        self.lose(2, 3)
        run = self.run_test("data", seconds=40)
        self.assertEqual((run["outcome"], run["reason"]), ("failed", "lab1: 3 errors (after 10 seconds)"))
        self.assertEqual(self.steps().count("run"), 2)
        self.commands.clear()
        run = self.run_test("data", seconds=40, keep_going=True)
        self.assertEqual((run["outcome"], len(run["results"]["failures"])), ("failed", 2))
        self.assertEqual((self.steps().count("run"), run["results"]["ends"][0]["lost"]), (4, 6))

    def test_invalid(self):
        self.connect()
        for test, settings in (("other", {}), ("link", {"trainings": -1}), ("link", {"trainings": True}),
                               ("link", {"margins": []}), ("link", {"margins": ["x"]}), ("link", {"seconds": 1}),
                               ("data", {"seconds": 0}), ("data", {"seconds": 1.5}), ("data", {"both": 1})):
            with self.subTest(test=test, settings=settings), self.assertRaises(ValueError):
                self.start(test, **settings)
        self.assertEqual(self.collector.runs(), [])


if __name__ == "__main__":
    unittest.main()
