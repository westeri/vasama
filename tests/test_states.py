# SPDX-License-Identifier: MIT
"""Saves full states and finds them again."""

import base64
import collections
import contextlib
import http.client
import io
import json
import os
import pathlib
import platform
import ssl
import sys
import threading
import time
import types
import unittest
import unittest.mock

from vasama import __main__ as command
from vasama import agent, checks, collector, compare, database, registers, states, suspend, traces

from . import test_network
from .test_network import READ, REGISTER, RESET, host

CONTENTS = json.dumps({"format": 1, "devices": [], "text": "x"})


class States(test_network.Network):
    def database_rows(self):
        return self.server.collector.database.connection.execute(
            "SELECT host, reason, topology FROM states ORDER BY id").fetchall()

    def save(self, **values):
        return self.post("/api/state", {
            "host": "lab2", "sideband": False, "trace": False, "log": True, **values})

    def post(self, path, body):
        context = ssl.create_default_context(cafile=self.store.certificate)
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=context)
        with contextlib.closing(connection):
            auth = base64.b64encode(b"mika:" + self.server.password).decode()
            connection.request("POST", path, json.dumps(body), {
                "Authorization": f"Basic {auth}", "Content-Type": "application/json"})
            response = connection.getresponse()
            return response.status, response.read()

    def test_automatic(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        line = agent.STATE + CONTENTS.encode()
        now = agent.uptime()
        other = host(nodes=[])
        queue = collections.deque([
            (now - 100, line),  # There is no topology yet
            (now - 90, json.dumps(host()).encode()), (now - 90, line), (now - 80, line),
            (now - 50, json.dumps(other).encode()), (now - 45, line)])
        self.assertEqual(agent.send_all(self.client, queue), 204)
        rows = self.database_rows()
        self.assertEqual([r[:2] for r in rows], [("lab2", "change")] * 3)
        self.assertEqual(rows[0][2], rows[1][2])
        self.assertNotEqual(rows[1][2], rows[2][2])

        def state(age):
            found = json.loads(self.get(f"/api/lab?time={time.time() - age:.1f}")[1])["hosts"]
            return found and found[0]["state"]

        self.assertEqual(state(95), [])
        self.assertEqual(state(85)["id"], 1)
        self.assertEqual(state(60)["id"], 2)
        # It is read a bit later than the topology.
        self.assertEqual(state(48)["id"], 3)
        self.assertEqual(state(1)["id"], 3)

        for wrong in (b"", b"{}", b"[]", b'{"format": 1}', b"[" * 100000):
            self.assertEqual(self.client.post("/agent/full-state", wrong), 400)

    def test_read_again(self):
        """Problems are found from the last state even if the topology is the same."""
        def found(name, contents, trace, settled):
            return {"host": name, "findings": [], "skipped": [], "rules": None, "readable": [], "settled": settled,
                    "text": json.loads(contents)["text"]}

        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        collector = self.server.collector
        now = agent.uptime()

        def send(age, text):
            line = agent.STATE + json.dumps({**json.loads(CONTENTS), "text": text}).encode()
            self.assertEqual(agent.send_all(self.client, collections.deque([
                (now - age, json.dumps(host(time=100 - age)).encode()), (now - age, line)])), 204)

        def check(age):
            with collector.checking:
                result = collector.check_state("lab2", time.time() - age)
            return result["text"], result["settled"]

        with unittest.mock.patch("vasama.checks.from_contents", found):
            self.assertEqual(agent.send_all(self.client, collections.deque([
                (now - 95, json.dumps(host(time=5)).encode())])), 204)
            # This must not be used instead of the next ones.
            number = collector.database.last_topology("lab2")[0]
            collector.database.add_state(time.time() - 94, "lab2", number, "failed", CONTENTS.encode())
            send(90, "first")
            self.assertEqual(check(0), ("first", True))
            send(50, "second")
            send(5, "last")
            self.assertEqual(check(0), ("last", True))
            self.assertEqual(check(60), ("first", True))
        self.assertEqual([r[1:] for r in self.database_rows()],
                         [("failed", number), ("change", number), ("change", number)])

    def test_settled(self):
        """Tells to the checks if something changed right after the state was read."""
        def found(name, contents, trace, settled):
            return {"host": name, "findings": [], "skipped": [], "rules": None, "readable": [], "settled": settled}

        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        now, line = agent.uptime(), agent.STATE + CONTENTS.encode()
        queue = collections.deque()
        for age, nodes in (100, None), (90, []), (10, None):
            queue += [(now - age, json.dumps(host() if nodes is None else host(nodes=nodes)).encode()),
                      (now - age - .1, line)]  # The ages are rounded so it can look older than the topology
        with unittest.mock.patch("vasama.checks.from_contents", found):
            self.assertEqual(agent.send_all(self.client, queue), 204)
            collector = self.server.collector
            for age, settled in (95, False), (50, True), (0, False):
                with self.subTest(age=age), collector.checking:
                    self.assertEqual(collector.check_state("lab2", time.time() - age)["settled"], settled)
            with unittest.mock.patch("vasama.collector.SETTLED", 5), collector.checking:
                self.assertTrue(collector.check_state("lab2", time.time())["settled"])

    def test_page_after_settled(self):
        """The page is updated when there is a problem that was not told right away."""
        def found(name, contents, trace, settled):
            return {"host": name, "findings": [], "skipped": [], "readable": [], "rules": {"settled": settled}}

        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        with unittest.mock.patch("vasama.checks.from_contents", found), \
                unittest.mock.patch("vasama.collector.SETTLED", 1):
            self.client.post("/agent/state", json.dumps(host()).encode())
            self.client.post("/agent/full-state", CONTENTS.encode())
            before = json.loads(self.get("/api/lab")[1])
            self.assertFalse(before["checks"][0]["rules"]["settled"])
            status, _ = self.get(f"/api/changes?after={before['sequence']}")
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(self.get("/api/lab")[1])["checks"][0]["rules"]["settled"])

    def test_settled_after_saving(self):
        """The last state is used, so the problems are looked for after each of them."""
        collector = self.server.collector
        with unittest.mock.patch.object(states, "read", lambda command: CONTENTS), \
                unittest.mock.patch.object(collector, "check_settled") as check:
            self.start_agent()
            self.assertEqual(self.save()[0], 200)
        self.assertIn(unittest.mock.call("lab2"), check.call_args_list)

    def test_forbidden(self):
        line = agent.STATE + CONTENTS.encode()
        queue = collections.deque((0, d) for d in (b"{}", line, b'{"a":1}', line))
        self.assertEqual(agent.send_all(self.client, queue), 403)
        self.assertEqual([d for _, d in queue], [b'{"a":1}', line])
        for _ in range(5):
            agent.add_lines(queue, [(0, line), (0, b"{}")])
        self.assertEqual(sum(agent.is_state(d) for _, d in queue), agent.MAX_STATES)
        self.assertEqual(sum(not agent.is_state(d) for _, d in queue), 6)

    def test_save(self):
        commands = []

        def read(command):
            commands.append(command)
            return CONTENTS

        with unittest.mock.patch.object(states, "read", read):
            self.start_agent()
            status, data = self.save()
        self.assertEqual(status, 200)
        self.assertEqual(commands, [{"operation": "state", "sideband": False, "trace": False, "log": True}])
        self.assertEqual([r[1] for r in self.database_rows()], ["saved"])
        event = json.loads(self.get("/api/lab")[1])["history"][0]
        self.assertEqual((event["action"], event["what"]), ("saved", "State"))
        past = json.loads(self.get(f"/api/lab?time={event['time']}")[1])["hosts"][0]["state"]
        self.assertEqual(past["id"], json.loads(data)["id"])
        # The last one is there also when looking at how it is now.
        self.assertEqual(json.loads(self.get("/api/lab")[1])["hosts"][0]["state"], past)
        self.assertEqual(self.get(f"/api/state?id={past['id']}"), (200, CONTENTS.encode()))
        self.assertEqual(self.get("/api/state?id=99")[0], 404)
        self.assertEqual(self.get("/api/state?id=x")[0], 400)
        self.assertEqual(self.get("/api/state?id=1", b"wrong")[0], 401)
        self.assertEqual(self.save(log=1)[0], 400)
        self.assertEqual(self.save(host="other")[0], 409)

    def test_command_line(self):
        """Commands that use the running collector."""
        def run(*args):
            output, errors, status = io.StringIO(), io.StringIO(), 0
            options = "-d", str(self.directory / "collector"), "--url", f"https://127.0.0.1:{self.port}"
            with unittest.mock.patch.object(sys, "argv", ["vasama", *args, *options]), \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                try:
                    command.main()
                except SystemExit as err:
                    status = err.code
            return status, output.getvalue(), errors.getvalue()

        def found(name, contents, trace, settled):
            return {"host": name, "skipped": [], "rules": None, "drom": {}, "findings": [
                {"host": name, "node": "0-0", "severity": s, "message": "wrong"} for s in severities]}

        commands, file = [], self.directory / "state.json"
        with unittest.mock.patch.object(states, "read", lambda c: commands.append(c) or CONTENTS):
            self.start_agent()
            self.assertEqual(run("state", "lab2", "-o", str(file)), (0, "", f"Created {file}\n"))
            self.assertEqual(file.read_text(), CONTENTS)
            self.assertEqual(run("state", "lab2", "--all"), (0, "", ""))
            self.assertEqual(run("state", "lab9")[0], 2)
        self.assertEqual([[c[k] for k in ("sideband", "trace", "log")] for c in commands], [[False] * 3, [True] * 3])
        self.assertEqual(len(self.database_rows()), 2)

        for severities, status in ((), 0), (("note",), 0), (("note", "warning"), 1):
            self.server.collector.checked.clear()
            with unittest.mock.patch("vasama.checks.from_contents", found):
                self.assertEqual(run("problems", "lab2"),
                                 (status, "".join(f"lab2 0-0: {s}: wrong\n" for s in severities), ""))
        self.server.collector.checked.clear()
        with unittest.mock.patch("vasama.checks.from_contents", lambda name, *args: checks.nothing(name, "why")):
            self.assertEqual(run("problems"), (2, "", "lab2 could not be checked: why\n"))
        self.assertEqual(run("problems", "lab9"), (2, "", "Error: there is no host called lab9\n"))

        self.assertEqual(run("report"), (2, "", "Error: no tests have been run\n"))
        self.assertEqual(run("report", "lab2", "-o", str(self.directory))[0], 0)
        self.assertEqual(len(list(self.directory.glob("vasama-lab2-*.html"))), 1)
        self.assertEqual(run("report", "--test", "5")[2], "Error: there is no such test\n")

    def test_tracing(self):
        with unittest.mock.patch.object(traces, "is_enabled", lambda: True), \
                unittest.mock.patch.dict(sys.modules, tbtools=types.SimpleNamespace()):
            self.start_agent()
            self.assertEqual(self.save(), (409, b"not possible when tracing"))
        self.assertEqual(self.database_rows(), [])

    def test_failure(self):
        def fail(command):
            raise OSError("no link")

        with unittest.mock.patch.object(states, "read", lambda command: CONTENTS), \
                unittest.mock.patch("vasama.changes.run", fail):
            self.start_agent()
            result = json.loads(self.change(RESET)[1])
        self.assertEqual((result["done"], result["message"]), (False, "no link"))
        self.assertFalse(self.server.collector.is_failure(
            RESET, {"done": False, "message": "time margining is not supported"}))
        self.assertEqual([r[1] for r in self.database_rows()], ["failed"])
        event = json.loads(self.get("/api/lab")[1])["history"][0]
        self.assertEqual(event["action"], "failed")
        self.assertEqual(self.server.collector.database.state_at("lab2", event["time"])["reason"], "failed")

    def test_registers(self):
        found = self.server.collector.database
        number = found.add_state(5, "lab2", None, "saved", CONTENTS.encode())
        place = f"device=0-0&uuid={READ['uuid']}&adapter=3&space=config&retimer="
        router = types.SimpleNamespace(is_router=True, unique_id=READ["uuid"])
        state = types.SimpleNamespace(find_device=lambda route, domain: router)
        module = types.SimpleNamespace(State=types.SimpleNamespace(parse=lambda contents: state))
        with unittest.mock.patch.dict(sys.modules, tbtools=module), \
                unittest.mock.patch.object(registers, "read", lambda *args: [REGISTER]):
            status, data = self.get(f"/api/registers?state={number}&{place}")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(data)["registers"], [REGISTER])
            self.assertEqual(json.loads(data)["time"], 5)
            self.assertEqual(self.get(f"/api/registers?state=99&{place}")[0], 404)
            self.assertEqual(self.get(f"/api/registers?state={number}")[0], 400)
        with unittest.mock.patch.dict(sys.modules, tbtools=None):
            status, data = self.get(f"/api/registers?state={number}&{place}")
            self.assertEqual(status, 400)
            self.assertIn(b"tbtools", data)

    def test_note(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        found = self.server.collector.database
        found.add_events(1, "lab2", [("removed", "Agent", "offline")])
        self.assertEqual(self.post("/api/note", {"host": "lab2", "text": " swapped\n the cable "})[0], 200)
        self.assertEqual(self.post("/api/note", {"host": "", "text": "all"})[0], 200)
        self.assertEqual([(e["host"], e["action"], e["what"]) for e in found.events(2)],
                         [("", "note", "all"), ("lab2", "note", "swapped the cable")])
        # The host is still offline.
        self.assertEqual(found.offline_since("lab2", time.time() + 1), 1)
        for host_name, text in (("lab2", " "), ("lab2", "x" * 501), ("lab2", "a\0"), ("other", "x"), ("lab2", 1)):
            self.assertEqual(self.post("/api/note", {"host": host_name, "text": text})[0], 400)

    def test_expected(self):
        def lab(when=None):
            return json.loads(self.get("/api/lab" + (f"?time={when:.1f}" if when else ""))[1])

        def messages(data):
            return [f["message"] for f in data["checks"][0]["findings"]]

        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        self.assertEqual(self.post("/api/expected", {"host": "lab2", "save": True})[0], 409)
        dock = {**host()["nodes"][0], "id": "0-1", "route": 1, "uuid": "1", "name": "Dock", "parent": "0-0",
                "parent_adapter": 1}
        together = host(nodes=[*host()["nodes"], dock])
        self.client.post("/agent/state", json.dumps({**together, "complete": False}).encode())
        self.assertEqual(self.post("/api/expected", {"host": "lab2", "save": True})[0], 409)
        self.client.post("/agent/state", json.dumps(together).encode())
        self.assertIsNone(lab()["hosts"][0]["expected"])
        self.assertEqual(self.post("/api/expected", {"host": "lab2", "save": True})[0], 200)
        data = lab()
        self.assertEqual((messages(data), data["hosts"][0]["expected"]["devices"]), ([], 1))
        self.assertEqual((data["history"][0]["what"], data["history"][0]["details"].split()[0]),
                         ("Expected topology", "saved"))
        self.client.post("/agent/state", json.dumps(host()).encode())
        self.assertEqual(messages(lab()), ["Dock (0-1) is missing"])
        self.assertEqual(messages(lab(time.time() + 1)), ["Dock (0-1) is missing"])
        self.assertEqual(messages(lab(time.time() - 5)) if lab(time.time() - 5)["hosts"] else [], [])
        # It is kept when the collector is restarted.
        again = collector.Collector(self.store)
        self.addCleanup(again.database.close)
        self.assertEqual(list(again.expected.values()),
                         list(self.server.collector.expected.values()))
        self.assertEqual(self.post("/api/expected", {"host": "lab2", "save": False})[0], 200)
        self.assertEqual(messages(lab()), [])
        for wrong in {"host": "other", "save": True}, {"host": "lab2", "save": 1}:
            self.assertEqual(self.post("/api/expected", wrong)[0], 400)

    def test_search(self):
        """Values are from the newest state that has the registers of the router."""
        def saved(device, adapter, value, uuid=None):
            fields = [{"name": "Max Counter Sets", "value": value, "text": None}, {"name": "Other", "value": 1, "text": None}]
            return {"device": device, "uuid": uuid or device, "adapter": adapter, "space": "config", "retimer": None,
                    "registers": [{"offset": 1, "name": "ADP_CS_1", "place": None, "values": [value], "fields": fields}]}

        # The last one of these does not have registers of 0-1.
        states = {b"a": [saved("0-0", 1, 9), saved("0-1", 1, 4), saved("0-1", 3, 4), saved("0-1", 9, 2)],
                  b"b": [saved("0-0", 1, 16, "after boot")]}
        parsed = []

        def parse(text):
            parsed.append(text)
            adapters = [types.SimpleNamespace(number=n, kind=kind) for n, kind in ((1, "Lane 0"), (3, "Lane 0"), (9, "PCIe Up"))]
            devices = [types.SimpleNamespace(kernel_name=d, unique_id=d, route=int(d[2:]), device_name="Hub", is_router=True,
                                             adapters=adapters) for d in ("0-0", "0-1")]
            return types.SimpleNamespace(contents=text.encode(), find_devices=lambda: devices)

        for time_saved, contents in ((1, b"a"), (2, b"a"), (3, b"b")):
            self.server.collector.database.add_state(time_saved, "lab2", None, "saved", contents)
        module = types.SimpleNamespace(State=types.SimpleNamespace(parse=parse))
        with unittest.mock.patch.dict(sys.modules, tbtools=module), \
                unittest.mock.patch("vasama.topology.adapter_kind", lambda a: a.kind), \
                unittest.mock.patch.object(registers, "from_state", lambda name, state: states[state.contents]):
            result = json.loads(self.get("/api/search?text=adp_cs+counter")[1])
            self.assertEqual(json.loads(self.get("/api/search?text=nothing")[1]), {"found": [], "count": 0, "routers": 2})
            with unittest.mock.patch("vasama.search.MAX_FOUND", 1):
                limited = json.loads(self.get("/api/search?text=counter")[1])
        self.assertEqual([(f["device"], f["field"], f["value"], [a["adapter"] for a in f["adapters"]], f["time"])
                          for f in result["found"]],
                         [("0-0", "Max Counter Sets", 16, [1], 3), ("0-1", "Max Counter Sets", 4, [1, 3], 2),
                          ("0-1", "Max Counter Sets", 2, [9], 2)])
        self.assertEqual(result["found"][2]["adapters"][0]["kind"], "PCIe Up")
        self.assertEqual((len(limited["found"]), limited["count"]), (1, 3))
        for wrong in "", "+", "x", "x" * 201:
            self.assertEqual(self.get(f"/api/search?text={wrong}")[0], 400)
        self.assertEqual(self.get(f"/api/events?text={'x' * 201}")[0], 400)

    def test_compare(self):
        def register(name, offset, value, field="Field", place=None):
            return {"offset": offset, "name": name, "place": place, "values": [value],
                    "fields": [{"name": field, "value": value, "text": None}] if name else []}

        def place(device, space, *found, adapter=1):
            return {"device": device, "uuid": device, "adapter": adapter, "retimer": None, "space": space,
                    "registers": list(found)}

        saved = {
            "a": [place("0-0", "config", register("A", 0, 1), register("B", 1, 1), register(None, 2, 1),
                        register("T", 3, 1, "LocalTime Low"), register("L", 4, 2, "Adapter State")),
                  place("0-0", "path", register("P", 2, 1, place="HopID 1")),
                  place("0-0", "counters", register("C", 0, 1)), place("0-1", "config", register("A", 0, 1))],
            "b": [place("0-0", "config", register("A", 0, 1), register("B", 1, 2), register(None, 2, 2),
                        register("T", 3, 2, "LocalTime Low"), register("L", 4, 5, "Adapter State")),
                  place("0-0", "counters", register("C", 0, 2)), place("0-3", "config", register("A", 0, 1)),
                  place("0-0", "sideband", register("S", 0, 2))],
        }

        def parse(contents):
            devices = [types.SimpleNamespace(kernel_name=d, unique_id=d, device_name="Hub", is_router=True)
                       for d in sorted({p["device"] for p in saved[contents]})]
            return types.SimpleNamespace(contents=contents, find_devices=lambda: devices)

        found = self.server.collector.database
        for name, contents in (("lab2", b"a"), ("lab2", b"b"), ("lab1", b"b")):
            found.add_state(1, name, None, "saved", contents)
        module = types.SimpleNamespace(State=types.SimpleNamespace(parse=parse))
        with unittest.mock.patch.dict(sys.modules, tbtools=module), \
                unittest.mock.patch.object(registers, "from_state", lambda name, state: saved[state.contents]):
            result = json.loads(self.get("/api/compare?before=1&after=2")[1])
            everything = json.loads(self.get("/api/compare?before=1&after=2&all=1")[1])
            self.assertEqual(self.get("/api/compare?before=1&after=3")[0], 400)
            self.assertEqual(self.get("/api/compare?before=1&after=9")[0], 404)
            self.assertEqual(self.get("/api/compare?before=1")[0], 400)
        self.assertEqual([(r["name"], r["before"], r["after"]) for r in result["registers"]],
                         [("B", [1], [2]), ("P", [1], None)])
        self.assertEqual((result["added"], result["removed"], result["hidden"]),
                         ([{"device": "0-3", "name": "Hub"}], [{"device": "0-1", "name": "Hub"}], 3))
        self.assertEqual({r["name"] for r in everything["registers"]}, {"B", None, "T", "L", "C", "P"})
        self.assertEqual([s["id"] for s in json.loads(self.get("/api/state?host=lab2")[1])], [2, 1])

    def test_compare_hides_what_varies(self):
        def fields(value):
            return {"fields": [{"name": name, "value": value, "text": None}
                               for name in ("RxTimeToWire", "Invalid HopID Errors", "Lock")]}

        self.assertEqual([f["name"] for f in compare.field_changes(fields(0), fields(1), False)], ["Lock"])
        self.assertEqual(len(compare.field_changes(fields(0), fields(1), True)), 3)

    def test_compare_text(self):
        def drom(name, value=None):
            return {"fields": [{"name": "Value", "value": value, "text": name}]}

        self.assertEqual(compare.field_changes(drom("Hub"), drom("Hub"), False), [])
        self.assertEqual(compare.field_changes(drom("Hub"), drom("Dock"), False), [
            {"name": "Value", "before": {"value": None, "text": "Hub"}, "after": {"value": None, "text": "Dock"}}])

    def test_limit(self):
        found = self.server.collector.database
        with unittest.mock.patch.object(database, "MAX_STATES", 2):
            for reason in ("change", "saved", "failed", "change", "change", "change"):
                found.add_state(1, "a", None, reason, b"{}")
            self.assertEqual([r[1] for r in self.database_rows()], ["saved", "failed", "change", "change"])
            # The last one of a quiet host is kept.
            quiet = found.add_state(1, "b", None, "change", b"{}")
            for _ in range(5):
                found.add_state(1, "a", None, "change", b"{}")
        self.assertIsNotNone(found.find_state(quiet))

    def test_without_lzma(self):
        with unittest.mock.patch.object(database, "lzma", None):
            data = database.compress_state(b"text")
            self.assertEqual(database.decompress_state(data), b"text")
        self.assertEqual(database.decompress_state(database.compress_state(b"text")), b"text")

    def test_reader(self):
        """The full state comes from the same read as the topology."""
        output = io.BytesIO()
        reader = agent.Reader(output, "")
        reader.handle = lambda events: None
        state = types.SimpleNamespace(to_json=lambda: CONTENTS.replace(",", ",\n"))
        module = types.SimpleNamespace(State=types.SimpleNamespace(capture=lambda: state))
        for _ in range(2):
            with unittest.mock.patch.dict(sys.modules, tbtools=module), \
                    unittest.mock.patch.object(agent, "BUS", pathlib.Path("/")), \
                    unittest.mock.patch("vasama.topology.host", lambda name, state: host()), \
                    unittest.mock.patch("vasama.displays.read", lambda: []):
                reader.start_full()
            while reader.pipe is not None:
                reader.continue_full()
        # Nothing is sent if it is still the same.
        self.assertEqual(output.getvalue().split(b"\n"),
                         [json.dumps({**host(), "build": platform.version(), "displays": [], "buses": None,
                                       "hibernation": suspend.hibernation()}).encode(), agent.STATE + CONTENTS.encode(), b""])

    def test_send_loop(self):
        """The one that reads the hardware must not wait even if the network does."""
        read_end, write_end = os.pipe()
        blocked, sent = threading.Event(), []

        def post(path, body=b"", age=0):
            blocked.wait(20)
            sent.append(path)
            return 204

        thread = threading.Thread(target=agent.send_loop, daemon=True,
                                  args=(types.SimpleNamespace(post=post), read_end))
        thread.start()
        with os.fdopen(write_end, "wb") as f:
            reader = agent.Reader(f, "")
            writer = threading.Thread(target=lambda: [
                reader.send({"n": i}, b"x" * (1 << 20)) for i in range(6)])
            writer.start()
            writer.join(10)
            self.assertFalse(writer.is_alive())
            time.sleep(0.5)  # The end of the last one can still be in the pipe
            blocked.set()
            for _ in range(50):
                if sent.count("/agent/state") == 6:
                    break
                time.sleep(0.1)
            time.sleep(0.3)
        thread.join(5)
        self.assertEqual(sent.count("/agent/state"), 6)
        self.assertLessEqual(sent.count("/agent/full-state"), 1 + agent.MAX_STATES)
        self.assertEqual(sent[-1], "/agent/full-state")

    def test_restart_with_power(self):
        """The topology is sent again even if the runtime PM status is sent all the time."""
        read_end, write_end = os.pipe()
        known, again = threading.Event(), threading.Event()
        sent = []

        def post(path, body=b"", age=0):
            sent.append(path)
            if path == "/agent/state":
                (again if known.is_set() else known).set()
            return 409 if path == "/agent/ping" and not again.is_set() else 204

        thread = threading.Thread(target=agent.send_loop, daemon=True,
                                  args=(types.SimpleNamespace(post=post), read_end))
        thread.start()
        with os.fdopen(write_end, "wb", 0) as f:
            # Nothing to send again yet.
            f.write(agent.POWER + b"[]\n")
            for _ in range(50):
                if "/agent/power" in sent:
                    break
                time.sleep(0.1)
            f.write(b"{}\n")
            self.assertTrue(known.wait(5))
            f.write(agent.POWER + b"[]\n")
            self.assertTrue(again.wait(5))
        thread.join(5)
        self.assertFalse(thread.is_alive())


# Only the tests above, not the ones it inherits.
for _name in dir(test_network.Network):
    if _name.startswith("test_") and _name not in vars(States):
        setattr(States, _name, None)
