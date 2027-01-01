# SPDX-License-Identifier: MIT
"""Runs the collector and sends to it."""

import base64
import collections
import contextlib
import http.client
import io
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import unittest.mock

from vasama import (
    agent, certificates, changes, collector, counters, database, export, image, lab, registers, traces,
    version,
)

from .test_topology import HOST_UUID, PEER_UUID


RESET = {"operation": "reset-port", "device": "0-0", "uuid": HOST_UUID, "adapter": 3}
WRITE = {
    "operation": "write-register", "device": "0-0", "uuid": HOST_UUID, "adapter": 3, "space": "config",
    "retimer": None, "offset": 1, "name": "ADP_CS_1", "values": [5], "fields": [], "force": False,
}
READ = {
    "operation": "registers", "device": "0-0", "uuid": HOST_UUID, "adapter": 3, "space": "config",
    "retimer": None,
}
REGISTER = {
    "offset": 4, "name": "ROUTER_CS_4", "place": None, "values": [32],
    "fields": [{"name": "USB4 Version", "value": 32, "text": None}],
}


def host(uuid=HOST_UUID, **values):
    return {
        "name": "", "complete": True, "kernel": "7.4.0", "time": 1, "errors": [], "tunnels": [],
        "nodes": [{
            "id": "0-0", "kind": "router", "domain": 0, "route": 0, "uuid": uuid,
            "vendor_id": 1, "device_id": 1, "vendor": None, "name": None, "generation": 4,
            "usb4_version": None, "nvm_version": None, "authorized": None, "link": None,
            "ports": [], "adapters": [], "parent": None, "parent_adapter": None, "retimers": [],
        }],
        **values,
    }


class Network(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = pathlib.Path(directory.name)
        self.store = collector.Store(self.directory / "collector")
        self.store.create(["127.0.0.1", "localhost"])
        self.server = collector.Server(("127.0.0.1", 0), self.store)
        self.addCleanup(self.server.collector.database.close)  # Python warns about it in the middle of the other output
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.key = agent.read_key(self.directory / "agent.key")
        self.client = self.connect(self.key)

    def connect(self, key):
        return agent.Client(f"https://127.0.0.1:{self.port}", self.store.certificate, key)

    def approve(self, key, name):
        collector.approve(types.SimpleNamespace(
            directory=self.store.directory, id=agent.agent_id(key)[:16], name=name))

    def get(self, path, password=None):
        password = self.server.password if password is None else password
        context = ssl.create_default_context(cafile=self.store.certificate)
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=context)
        with contextlib.closing(connection):
            auth = base64.b64encode(b"user:" + password).decode()
            connection.request("GET", path, headers={"Authorization": f"Basic {auth}"})
            response = connection.getresponse()
            return response.status, response.read()

    def names(self):
        return [h["name"] for h in json.loads(self.get("/api/lab")[1])["hosts"]]

    def send(self, client, data):
        return client.post("/agent/state", json.dumps(data).encode())

    def test_approval(self):
        self.assertEqual(self.send(self.client, host()), 403)
        self.assertEqual(self.names(), [])
        self.approve(self.key, "lab2")
        self.assertEqual(self.client.post("/agent/ping"), 409)
        self.assertEqual(self.send(self.client, host(name="other")), 204)
        self.assertEqual(self.client.post("/agent/ping"), 204)
        # The name comes from the one who approved it.
        self.assertEqual(self.names(), ["lab2"])

        collector.remove(types.SimpleNamespace(
            directory=self.store.directory, id=agent.agent_id(self.key)[:16]))
        self.assertEqual(self.client.post("/agent/ping"), 403)
        self.assertEqual(self.names(), [])

    def test_pending(self):
        def lab():
            found = json.loads(self.get("/api/lab")[1])
            return found["pending"], found["sequence"]
        pending, before = lab()
        self.assertEqual(pending, [])
        self.client.post("/agent/ping")
        (pending,), sequence = lab()
        self.assertEqual((pending["id"], pending["address"]),
                         (agent.agent_id(self.key)[:16], "127.0.0.1"))
        self.assertNotEqual(sequence, before)
        self.approve(self.key, "lab2")
        pending, after = lab()
        self.assertEqual(pending, [])
        self.assertNotEqual(after, sequence)

    def test_no_driver(self):
        output = io.BytesIO()
        reader = agent.Reader(output, "")
        with (unittest.mock.patch.object(agent, "BUS", self.directory / "missing"),
              unittest.mock.patch("os.fork", side_effect=AssertionError)):
            reader.start_full()
            self.assertFalse(reader.changed)
            # Nothing new, unless it is asked.
            reader.start_full()
            self.assertEqual(len(output.getvalue().splitlines()), 1)
            reader.asked = True
            reader.start_full()
        lines = output.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        found = json.loads(lines[0])
        lab.check_host(found)
        self.assertEqual((found["complete"], found["nodes"]), (True, []))

    def test_derived_key(self):
        self.store.create_image_secret()
        secret = self.store.image_secret.read_text()
        self.store.create_image_secret()
        self.assertEqual(self.store.image_secret.read_text(), secret)

        uuid, serial = self.directory / "product_uuid", self.directory / "serial_number"
        keys = []
        for value in ("12345678-1234-4321-8765-0123456789AB", "12345678-1234-4321-8765-0123456789ab",
                      "12345678-1234-4321-8765-0123456789cd"):
            uuid.write_text(value + "\n")
            keys.append(agent.derive_key(self.store.image_secret, product_uuid=uuid, vpd_serial=serial))
        self.assertEqual(keys[0], keys[1])
        self.assertNotEqual(keys[0], keys[2])
        self.assertRegex(keys[0], "^[0-9a-f]{64}$")

        for value in ("", "Not Settable", "00000000-0000-0000-0000-000000000000",
                      "ffffffff-ffff-ffff-ffff-ffffffffffff",
                      "03000200-0400-0500-0006-000700080009"):
            uuid.write_text(value + "\n")
            with self.assertRaises(ValueError):
                agent.derive_key(self.store.image_secret, product_uuid=uuid, vpd_serial=serial)

        # The serial number is only used if there is no UUID.
        def derive():
            return agent.derive_key(self.store.image_secret, product_uuid=uuid, vpd_serial=serial)
        serial.write_text("ABC123")
        first = derive()
        serial.write_text("ABC124")
        self.assertNotEqual(derive(), first)
        uuid.write_text("12345678-1234-4321-8765-0123456789ab\n")
        self.assertEqual(derive(), keys[0])
        uuid.unlink()
        serial.write_text("ABC123")
        self.assertEqual(derive(), first)

        # Without those the key is stored.
        path = self.directory / "stored.key"
        with unittest.mock.patch.object(agent, "system_identity", side_effect=agent.NoIdentity("no")):
            stored = agent.find_key(self.store.image_secret, path)
            self.assertEqual(agent.find_key(self.store.image_secret, path), stored)
        self.assertEqual(path.read_text().strip(), stored)
        with self.assertRaises(OSError):
            agent.find_key(self.directory / "missing", path)

    def test_certificate(self):
        # The key that signed the certificates must not be anywhere.
        keys = [p for p in self.store.directory.rglob("*")
                if p.is_file() and b"PRIVATE KEY" in p.read_bytes()]
        self.assertEqual(keys, [self.store.server_certificate])

        def public_key(*command):
            return subprocess.run(["openssl", *command], check=True, capture_output=True).stdout

        server = public_key("pkey", "-in", self.store.server_certificate, "-pubout")
        self.assertIn(b"PUBLIC KEY", server)
        self.assertNotEqual(
            public_key("x509", "-in", self.store.certificate, "-noout", "-pubkey"), server)
        status, contents = self.get("/collector.crt", b"wrong")
        self.assertEqual(status, 200)
        self.assertEqual(contents.decode(), self.store.certificate.read_text())

    @unittest.skipUnless(shutil.which("certutil"), "needs certutil")
    def test_trust(self):
        path = self.directory / ".pki/nssdb"
        path.mkdir(parents=True)
        subprocess.run(["certutil", "-N", "-d", f"sql:{path}", "--empty-password"], check=True)
        other = collector.Store(self.directory / "other")
        other.create(["127.0.0.1"])

        def trusted():
            output = subprocess.run(
                ["certutil", "-L", "-d", f"sql:{path}", "-n", certificates.NAME, "-a"],
                capture_output=True, text=True).stdout.replace("\r", "")
            return re.findall("-----BEGIN.*?END CERTIFICATE-----\n", output, flags=re.DOTALL)

        def run(function, store):
            with (unittest.mock.patch.object(pathlib.Path, "home", return_value=self.directory),
                  contextlib.redirect_stdout(io.StringIO())):
                function(types.SimpleNamespace(directory=store.directory))

        run(collector.trust, self.store)
        self.assertEqual(trusted(), [self.store.certificate.read_text()])
        # Added by hand, so now there are two.
        certificates.certutil(path, "-A", "-t", "C,,", "-i", other.certificate)
        self.assertEqual(len(trusted()), 2)
        run(collector.trust, other)
        self.assertEqual(trusted(), [other.certificate.read_text()])
        for _ in range(2):
            run(collector.untrust, other)
            self.assertEqual(trusted(), [])

    def test_port_is_in_use(self):
        """The one that is running must not notice anything."""
        with (unittest.mock.patch.object(collector, "Collector") as started, self.assertRaises(OSError)):
            collector.Server(("127.0.0.1", self.port), self.store)
        started.assert_not_called()

    def test_many_pending(self):
        for i in range(collector.MAX_SAME_ADDRESS + 3):
            self.server.collector.is_approved(f"{i}", "x", "192.0.2.1")
        self.assertEqual(len(self.server.collector.pending), collector.MAX_SAME_ADDRESS)
        self.server.collector.is_approved("other", "y", "192.0.2.2")
        self.assertIn("other", self.server.collector.pending)

    def test_users(self):
        def command(function, **values):
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                function(types.SimpleNamespace(directory=self.store.directory, **values))
            return output.getvalue().strip().encode()

        def request(user, password, body=None, change=b""):
            context = ssl.create_default_context(cafile=self.store.certificate)
            connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=context)
            with contextlib.closing(connection), unittest.mock.patch.object(collector.time, "sleep"):
                auth = base64.b64encode(user.encode() + b":" + password).decode()
                connection.request("GET" if body is None else "POST", "/api/lab" if body is None else "/api/change",
                                   body, {"Authorization": f"Basic {auth}", "X-Change-Password": change.decode()})
                response = connection.getresponse()
                return response.status, response.read()

        self.start_agent(lambda request, *_: {"id": request["id"], "done": True, "message": "", "margins": []})
        shared, body = self.server.password, json.dumps({"host": "lab2", "command": RESET})
        alice = command(collector.add_user, name="alice", allow_changes=True)
        bob = command(collector.add_user, name="bob", allow_changes=False)
        self.assertEqual(command(collector.list_users), b"alice  changes\nbob  view only")
        self.assertNotIn(alice, self.store.users.read_bytes())
        self.assertEqual(self.store.users.stat().st_mode & 0o077, 0)
        # The old one does not work any more, but the one on this system does.
        self.assertEqual(request("alice", shared)[0], 401)
        self.assertEqual(request("x", self.server.password)[0], 200)
        for user, password in (("alice", bob), ("bob", alice), ("eve", alice), ("alice", b""), ("eve", b"")):
            self.assertEqual(request(user, password)[0], 401)

        status, data = request("alice", alice)
        self.assertEqual((status, json.loads(data)["hosts"][0]["changeable"]), (200, True))
        self.assertNotIn("view_only", json.loads(data))
        self.assertEqual(request("alice", alice, body, bob)[0], 403)
        self.assertEqual(request("alice", alice, body, alice)[0], 200)
        self.assertIn("by alice (127.0.0.1)", [e["details"] for e in self.server.collector.database.events(5)])

        status, data = request("bob", bob)
        data = json.loads(data)
        self.assertEqual((status, data["view_only"], data["available"]), (200, True, {}))
        self.assertFalse(any(data["hosts"][0][k] for k in collector.CHANGES))
        for password in (bob, alice, self.server.change_password):
            self.assertEqual(request("bob", bob, body, password)[0], 403)

        again = command(collector.add_user, name="alice", allow_changes=True)
        self.assertEqual((request("alice", alice)[0], request("alice", again)[0]), (401, 200))
        command(collector.remove_user, name="alice")
        self.assertEqual(request("alice", again)[0], 401)
        for name in ("", "a:b", "a b", "x" * 33):
            with self.assertRaises(SystemExit):
                command(collector.add_user, name=name, allow_changes=False)

    def test_first_run(self):
        directory = self.directory / "new"
        args = types.SimpleNamespace(directory=directory, address="127.0.0.1", port=0, notify=None)

        def close(server):
            server.server_close()
            server.collector.database.close()

        with (unittest.mock.patch.object(collector.Server, "serve_forever", autospec=True,
                                         side_effect=close) as serve,
              contextlib.redirect_stdout(io.StringIO()),
              contextlib.redirect_stderr(io.StringIO()) as output):
            collector.run(args)
            certificate = (directory / "collector.pem").read_text()
            collector.run(args)
        self.assertEqual(serve.call_count, 2)
        self.assertEqual((directory / "collector.pem").read_text(), certificate)
        self.assertIn(f"Open https://{collector.own_names()[0]}:0 ", output.getvalue())

    def test_install(self):
        output = self.directory / "image"
        args = types.SimpleNamespace(
            directory=self.store.directory, url=None, output=output, allow_changes=True,
            allow_register_writes=True)
        for _ in range(2):
            with contextlib.redirect_stdout(io.StringIO()):
                collector.install(args)
        self.assertEqual((output / "etc/vasama/secret").stat().st_mode & 0o777, 0o600)
        self.assertEqual((output / "etc/init.d/S70vasama").stat().st_mode & 0o777, 0o755)
        config = (output / "etc/default/vasama").read_text()
        self.assertIn("'--allow-changes --allow-register-writes'", config)
        self.assertIn("COLLECTOR=https://127.0.0.1:8443\n", config)
        subprocess.run(["sh", "-n", output / "etc/init.d/S70vasama"], check=True)
        for name in lab.AGENT:
            self.assertTrue((output / f"usr/share/vasama/vasama/{name}.py").exists())
        # Everything that is needed must be there.
        subprocess.run(
            [sys.executable, "-B", "-c", "import sys; sys.modules['sqlite3'] = None; "
             "sys.argv = ['vasama', 'agent', '--help']; from vasama.__main__ import main; main()"],
            check=True, cwd=output / "usr/share/vasama", stdout=subprocess.DEVNULL)
        # There is no git on the hosts.
        shown = subprocess.run([sys.executable, "-B", "-m", "vasama", "--version"], cwd=output / "usr/share/vasama",
                               check=True, stdout=subprocess.PIPE, text=True).stdout
        self.assertEqual(shown, f"vasama {version.version()}\n")

    def test_without_tbtools(self):
        # It may not be there when the agent is installed or a test is started.
        for command in (["collector", "install", "--help"], ["test", "--help"]):
            with self.subTest(command):
                subprocess.run(
                    [sys.executable, "-B", "-c", "import sys; sys.modules['tbtools'] = None; "
                     f"sys.argv = ['vasama', *{command}]; import vasama.collector; "
                     "from vasama.__main__ import main; main()"],
                    check=True, stdout=subprocess.DEVNULL)

    def test_init_script(self):
        # Runs it with something else than the real agent.
        output = self.directory / "init"
        self.store.create_image_secret()
        image.create(output, "https://127.0.0.1", self.store.certificate, self.store.image_secret)
        script, log, pid = (output / n for n in ("etc/init.d/S70vasama", "log", "pid"))
        text = script.read_text()
        for old, new in (("/var/run/vasama.pid", pid), ("/var/log/vasama.log", log),
                         ("/etc/default/vasama", output / "etc/default/vasama"),
                         ("delay=5\n", "delay=1\n"), ("python3 -m", f"{output}/fake -m")):
            self.assertIn(old, text)
            text = text.replace(old, str(new))
        script.write_text(text)
        fake = output / "fake"
        fake.write_text(f"#!/bin/sh\necho begin $$ >>{output}/runs\nexec sleep 100\n")
        fake.chmod(0o755)

        def run(action):
            subprocess.run([script, action], check=True, stdout=subprocess.DEVNULL)

        def started(count):
            for _ in range(80):
                with contextlib.suppress(FileNotFoundError):
                    runs = (output / "runs").read_text().split()[1::2]
                    if len(runs) == count:
                        return int(runs[-1])
                time.sleep(0.1)
            return self.fail("it was not started")

        run("start")
        self.addCleanup(run, "stop")
        first = started(1)
        os.kill(first, signal.SIGKILL)
        second = started(2)
        self.assertIn("Agent ended with status 137", log.read_text())
        run("stop")
        time.sleep(1.5)
        with self.assertRaises(ProcessLookupError):
            os.kill(second, 0)
        self.assertEqual(started(2), second)

    def test_agent_version(self):
        self.start_agent()
        shown = json.loads(self.get("/api/lab")[1])["hosts"][0]
        self.assertEqual((shown["agent"], shown["agent_current"]), (lab.agent_version(), True))
        for version in ("00000000", "x", None):
            self.client.headers["X-Version"] = version or ""
            self.client.post("/agent/ping")
            shown = json.loads(self.get("/api/lab")[1])["hosts"][0]
            self.assertFalse(shown["agent_current"])
            self.assertEqual(shown["agent"], version if version == "00000000" else None)

    def test_agent_ends_if_stuck(self):
        code = ("import os, signal, sys, types, unittest.mock as m; from vasama import agent, traces; "
                "sys.modules['tbtools'] = types.SimpleNamespace(mount_debugfs=lambda: 0, Monitor=lambda: 0); "
                "agent.LOOP_LIMIT = 1; traces.prepare = lambda: 0; traces.is_enabled = lambda: signal.pause(); "
                "r = agent.Reader(None, ''); r.send_quick = lambda: 0; os.waitpid = lambda *a: (0, 0); r.run(1)")
        result = subprocess.run([sys.executable, "-B", "-c", code], timeout=20, check=False)
        self.assertEqual(result.returncode, -signal.SIGALRM)

    def test_same_name(self):
        other = self.connect("0" * 64)
        self.client.post("/agent/ping")
        other.post("/agent/ping")
        self.approve(self.key, "lab2")
        with self.assertRaises(SystemExit):
            self.approve("0" * 64, "lab2")

    def test_password(self):
        for path in ("/", "/api/lab", "/api/changes?after=0"):
            self.assertEqual(self.get(path, b"wrong")[0], 401)
            self.assertEqual(self.get(path, b"")[0], 401)
        self.assertEqual(self.get("/")[0], 200)
        # Agents cannot read anything.
        self.assertEqual(self.get("/", self.key.encode())[0], 401)

    def test_changes(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        self.send(self.client, host())
        sequence = json.loads(self.get("/api/lab")[1])["sequence"]
        timer = threading.Timer(0.3, self.send, (self.client, host(PEER_UUID)))
        timer.start()
        self.assertEqual(self.get(f"/api/changes?after={sequence}")[0], 200)
        timer.join()
        self.assertNotEqual(json.loads(self.get("/api/lab")[1])["sequence"], sequence)

    def test_offline(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        self.send(self.client, host())
        self.server.collector.seen[agent.agent_id(self.key)] -= collector.OFFLINE + 1
        (h,) = json.loads(self.get("/api/lab")[1])["hosts"]
        self.assertFalse(h["online"])

    def test_awaited(self):
        def lab():
            found = json.loads(self.get("/api/lab")[1])
            return found["awaited"], found["sequence"]
        other = agent.read_key(self.directory / "other.key")
        for key, name in ((self.key, "lab2"), (other, "lab1")):
            self.connect(key).post("/agent/ping")
            self.approve(key, name)
        self.assertEqual(lab()[0], ["lab1", "lab2"])
        self.send(self.client, host())
        awaited, sequence = lab()
        self.assertEqual(awaited, ["lab1"])
        # It does not come, and the page is told about that.
        self.server.collector.started -= collector.OFFLINE
        awaited, after = lab()
        self.assertEqual(awaited, [])
        self.assertNotEqual(after, sequence)
        # It is not waited for the next time, and only the first one is saved.
        lab()
        database = self.server.collector.database
        self.assertIsNotNone(database.offline_since("lab1", time.time()))
        self.assertIsNone(database.offline_since("lab2", time.time()))
        def events():
            return [(e["action"], e["details"]) for e in database.events(100)
                    if (e["host"], e["what"]) == ("lab1", "Agent")]
        self.assertEqual(events(), [("removed", "offline")])
        # It can still come back.
        self.send(self.connect(other), host())
        lab()
        self.assertEqual(sorted(events()), [("added", "online"), ("removed", "offline")])

    def test_awaited_offline(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        self.server.collector.database.add_events(time.time() - 1, "lab2", [("removed", "Agent", "offline")])
        self.assertEqual(json.loads(self.get("/api/lab")[1])["awaited"], [])

    def test_history(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        hub = {**host("hub")["nodes"][0], "id": "0-1", "route": 1, "parent": "0-0", "name": "Hub",
               "link": {"mode": "usb4", "rx_speed": 20, "rx_lanes": 2, "tx_speed": 20, "tx_lanes": 2}}
        tunnel = {"kind": "PCIe", "src": "0-0:9", "dst": "0-1:9", "route": [], "details": None,
                  "paths": []}
        with_hub = host(nodes=[*host()["nodes"], hub], tunnels=[tunnel])
        self.send(self.client, with_hub)
        # The tunnels are not known in the second one.
        self.send(self.client, {**host(), "complete": False})
        self.client.post("/agent/state", json.dumps(host()).encode(), 100)
        self.send(self.client, with_hub)
        events = json.loads(self.get("/api/lab")[1])["history"]
        self.assertEqual([(e["action"], e["what"], e["details"]) for e in reversed(events)], [
            # This was sent later than it happened.
            ("removed", "PCIe tunnel", "0-0:9 to 0-1:9"),
            ("removed", "Hub (0-1)", ""),
            ("added", "Hub (0-1)", "20 Gb/s x2"),
            ("added", "PCIe tunnel", "0-0:9 to 0-1:9"),
        ])
        self.assertAlmostEqual(events[2]["time"] - events[3]["time"], 100, delta=2)
        # It is there after restart too.
        again = database.Database(self.store.database)
        self.addCleanup(again.close)
        self.assertEqual(again.events(10), events)

    def test_past(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        hub = {**host("hub")["nodes"][0], "id": "0-1", "route": 1, "parent": "0-0", "name": "Hub"}
        port = {"adapter": 1, "state": "CL0", "upstream": False, "route": None, "speeds": [],
                "target_speed": None, "lanes": None, "credits": None, "cl_states": None,
                "margining": None, "margins": None}
        tunnel = {"kind": "PCIe", "src": "0-0:9", "dst": "0-1:9", "route": [], "details": None,
                  "paths": []}
        with_ports = host(nodes=[{**host()["nodes"][0], "ports": [port]}])

        def send(state, age):
            self.client.post("/agent/state", json.dumps(state).encode(), age)

        def count():
            return self.server.collector.database.connection.execute(
                "SELECT COUNT(*) FROM topologies").fetchone()[0]

        def past(age):
            status, data = self.get(f"/api/lab?time={time.time() - age:.1f}")
            self.assertEqual(status, 200)
            return json.loads(data)

        send({**host(), "complete": False}, 500)
        # The ports were read, this is not a change.
        send(with_ports, 490)
        send({**with_ports, "time": 2}, 480)
        self.assertEqual(count(), 1)
        send({**with_ports, "nodes": [*with_ports["nodes"], hub], "complete": False}, 400)
        send({**with_ports, "nodes": [*with_ports["nodes"], hub], "tunnels": [tunnel]}, 390)
        send(with_ports, 300)
        self.assertEqual(count(), 4)

        self.assertEqual(past(600)["hosts"], [])
        for age, nodes, tunnels in ((495, 1, 0), (395, 2, 0), (350, 2, 1), (200, 1, 0)):
            found = past(age)
            self.assertEqual((len(found["hosts"][0]["nodes"]), len(found["hosts"][0]["tunnels"])),
                             (nodes, tunnels))
            self.assertEqual(found["hosts"][0]["nodes"][0]["ports"], [port])
        self.assertEqual(found["hosts"][0]["name"], "lab2")
        self.assertNotIn("changeable", found["hosts"][0])
        self.assertAlmostEqual(found["saved_since"], time.time() - 500, delta=2)
        # Time of each event gives what was there after it.
        for e in found["history"]:
            if e["what"] == "Hub (0-1)":
                nodes = json.loads(self.get(f"/api/lab?time={e['time']}")[1])["hosts"][0]["nodes"]
                self.assertEqual(len(nodes), 2 if e["action"] == "added" else 1)
        self.assertEqual(self.get("/?time=1")[0], 200)
        for wrong in ("", "nan", "-1", "1e3", "x"):
            self.assertEqual(self.get(f"/?time={wrong}")[0], 200 if not wrong else 400)

        # It is not saved again after restart, but it is online again.
        self.server.collector.database.add_events(time.time() - 1, "lab2", [("removed", "Agent", "offline")])
        other = collector.Collector(self.store)
        self.addCleanup(other.database.close)
        other.refresh()
        self.assertFalse(other.past_lab(time.time() + 1)["hosts"][0]["online"])
        number = agent.agent_id(self.key)
        self.assertTrue(other.is_approved(number, "lab2", ""))
        other.update(number, json.loads(json.dumps(with_ports)))
        self.assertEqual(count(), 4)
        self.assertTrue(other.past_lab(time.time() + 1)["hosts"][0]["online"])
        self.assertEqual(other.database.events(1)[0]["details"], "online")

        # When it is removed it is there only as long as it was online.
        now = time.time()
        other.database.add_events(now + 10, "lab2", [("removed", "Agent", "offline")])
        self.assertEqual(len(other.past_lab(now + 20)["hosts"]), 1)
        other.agents = {}
        self.assertEqual(len(other.past_lab(now + 5)["hosts"]), 1)
        self.assertEqual(other.past_lab(now + 20)["hosts"], [])

    def test_removed_when_online(self):
        """It must not stay in the history forever."""
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        self.client.post("/agent/state", json.dumps(host()).encode(), 5)
        running, database = self.server.collector, self.server.collector.database
        now = time.time()
        self.assertEqual(len(running.past_lab(now + 20)["hosts"]), 1)
        collector.remove(types.SimpleNamespace(directory=self.store.directory, id=agent.agent_id(self.key)[:16]))
        with running.changed:
            running.refresh()
        self.assertEqual(database.events(1)[0]["details"], "offline")
        self.assertEqual(len(running.past_lab(now - 2)["hosts"]), 1)
        self.assertEqual(running.past_lab(now + 20)["hosts"], [])
        # Removed when the collector is not running, the last topology tells when it was there
        database.connection.execute("DELETE FROM events WHERE what = 'Agent'")
        self.assertEqual(len(running.past_lab(now - 4.5)["hosts"]), 1)
        self.assertEqual(running.past_lab(now + 20)["hosts"], [])

    def test_monitor(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")

        def with_monitor(**values):
            adapter = {"adapter": 11, "kind": "DisplayPort OUT", "state": "Disabled", **values}
            return host(nodes=[{**host()["nodes"][0], "adapters": [adapter]}])

        # The first one is from an earlier agent.
        for state in (with_monitor(), with_monitor(plugged=False), with_monitor(plugged=True),
                      with_monitor(plugged=True), with_monitor(plugged=False)):
            self.send(self.client, state)
        events = json.loads(self.get("/api/lab")[1])["history"]
        self.assertEqual([e["details"] for e in reversed(events)],
                         ["monitor connected to adapter 11", "monitor removed from adapter 11"])

    def test_started_again(self):
        """The first topology of an agent does not have the registers."""
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        router = host()["nodes"][0]
        hub = {**router, "id": "0-1", "uuid": "hub", "name": "Hub", "route": 1}

        def with_hub(plugged):
            return host(nodes=[router, {**hub, "adapters": [
                {"adapter": 11, "kind": "DisplayPort OUT", "state": "Disabled", "plugged": plugged}]}])

        starting = host(nodes=[router, {**hub, "ports": [], "adapters": []}], complete=False)
        gone = host(nodes=[router], complete=False)

        def details():
            events = json.loads(self.get("/api/lab")[1])["history"]
            return [e["details"] for e in reversed(events) if "monitor" in e["details"]]

        for state in (with_hub(True), starting, with_hub(True), starting, starting, with_hub(True)):
            self.send(self.client, state)
        self.assertEqual(details(), [])
        # It can change when the agent is not running.
        for state in (starting, with_hub(False)):
            self.send(self.client, state)
        self.assertEqual(details(), ["monitor removed from adapter 11"])
        # This is a new connection.
        for state in (with_hub(True), gone, starting, with_hub(True)):
            self.send(self.client, state)
        self.assertEqual(details()[1:], ["monitor connected to adapter 11"] * 2)

    def test_lanes(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")

        def with_port(**values):
            port = {"adapter": 1, "state": "CL0", "upstream": False, "route": None, **values}
            return host(nodes=[{**host()["nodes"][0], "ports": [port]}])

        # The first one is from an earlier agent.
        for lanes in (None, 2, 1, 0, 2):
            known = {"speeds": [2, 3], "target_speed": 3, "lanes": lanes}
            self.send(self.client, with_port(**(known if lanes is not None else {})))
        events = json.loads(self.get("/api/lab")[1])["history"]
        self.assertEqual([e["details"] for e in reversed(events)],
                         ["port 1 lane 1 disabled", "port 1 both lanes disabled",
                          "port 1 both lanes enabled"])

    def test_credits(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")

        for used, paths in ((12, 0), (40, 2), (26, 0), (26, 0), (12, 0)):
            pools = [{"name": "common", "used": used, "total": 58}, {"name": "DP", "used": 0, "total": 12}]
            port = {"adapter": 1, "state": "CL0", "upstream": False, "route": None,
                    "credits": {"pools": pools, "shared": 0, "paths": paths}}
            self.send(self.client, host(nodes=[{**host()["nodes"][0], "ports": [port]}]))
        events = json.loads(self.get("/api/lab")[1])["history"]
        self.assertEqual([e["details"] for e in events], ["port 1 has 14 credits in use without any paths"])

    def test_log(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        messages = [{"seq": i, "time": 100.0 + i, "timestamp": float(i), "level": i, "text": f"<b>{i}"}
                    for i in range(3, 6)]
        body = json.dumps({"boot": "x", "now": None, "messages": messages}).encode()
        self.assertEqual(self.client.request("/agent/log", body), (200, b'{"next": 6}'))
        self.assertEqual(self.client.post("/agent/log", b"{}"), 400)
        self.assertEqual(self.get("/api/log", b"wrong")[0], 401)
        for query, texts in (
            ("", ["<b>3", "<b>4", "<b>5"]), ("?host=lab2&level=4", ["<b>3", "<b>4"]),
            ("?host=lab1", []), ("?text=B%3E5", ["<b>5"]), ("?host=lab2&host=lab1&count=1", ["<b>5"]), ("?newer=104&newer_id=0&count=1", ["<b>4"]),
            ("?before=105&before_id=0", ["<b>3", "<b>4"]), ("?after=2", ["<b>5"]),
        ):
            status, data = self.get(f"/api/log{query}")
            self.assertEqual((status, [m["text"] for m in json.loads(data)["messages"]]), (200, texts))
            self.assertEqual(json.loads(data)["last"], 3)
        for query in ("?newer=nan", "?after=x", "?level=-1", "?before=1&before_id=99999999999999999999"):
            self.assertEqual(self.get(f"/api/log{query}")[0], 400)

    def change(self, command, host="lab2", password=None, viewer=None, headers=None):
        password = self.server.change_password if password is None else password
        viewer = self.server.password if viewer is None else viewer
        context = ssl.create_default_context(cafile=self.store.certificate)
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=context)
        with contextlib.closing(connection):
            auth = base64.b64encode(b"mika:" + viewer).decode()
            connection.request("POST", "/api/change", json.dumps({"host": host, "command": command}), {
                "Authorization": f"Basic {auth}", "X-Change-Password": password.decode(), **(headers or {})})
            response = connection.getresponse()
            return response.status, response.read()

    def start_agent(self, answer=agent.answer, allow_changes=True, allow_writes=False):
        """Runs the part of the agent that handles requests."""
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        self.send(self.client, host())
        root, network = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(root.close)

        def serve():
            with contextlib.suppress(OSError):
                while data := root.recv(agent.MAX_COMMAND):
                    result = answer(agent.parse_request(data), allow_changes, allow_writes)
                    if result:
                        agent.send_answer(root, result)

        for target, args in ((serve, ()), (agent.command_loop, (self.client, network, allow_changes, allow_writes,
                                                              counters.is_supported()))):
            threading.Thread(target=target, args=args, daemon=True).start()
        for _ in range(50):
            if json.loads(self.get("/api/lab")[1])["hosts"][0]["readable"]:
                return
            time.sleep(0.1)
        self.fail("the agent does not wait for requests")

    def test_change(self):
        done = []
        with unittest.mock.patch.object(changes, "run", lambda c: done.append(c) or []):
            self.start_agent()
            status, data = self.change(RESET)
        self.assertEqual((status, json.loads(data)), (200, {"done": True, "message": "", "margins": []}))
        self.assertEqual(done, [RESET])
        events = json.loads(self.get("/api/lab")[1])["history"]
        self.assertEqual([(e["action"], e["what"], e["details"]) for e in events], [
            ("done", "Reset 0-0 port 3", "by mika (127.0.0.1)"),
            ("requested", "Reset 0-0 port 3", "by mika (127.0.0.1)"),
        ])
        logged = self.server.collector.database.changes()
        self.assertEqual([(e["who"], e["action"], e["command"]) for e in logged],
                         [("mika (127.0.0.1)", a, RESET) for a in ("requested", "done")])

    def test_change_fails(self):
        with unittest.mock.patch.object(changes, "run", side_effect=OSError("broken")):
            self.start_agent()
            self.assertEqual(json.loads(self.change(RESET)[1]), {"done": False, "message": "broken", "margins": []})

    def test_runs(self):
        self.start_agent()
        spec = {"test": "link", "host": "lab2", "device": "0-0", "adapter": 3, "settings": {}}

        def post(path, data, password=None):
            context = ssl.create_default_context(cafile=self.store.certificate)
            connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=context)
            with contextlib.closing(connection):
                auth = base64.b64encode(b"mika:" + self.server.password).decode()
                connection.request("POST", path, json.dumps(data), {
                    "Authorization": f"Basic {auth}",
                    "X-Change-Password": password or self.server.change_password.decode()})
                response = connection.getresponse()
                return response.status, response.read()
        self.assertEqual(post("/api/run", spec), (409, b"there is no link in 0-0 port 3"))
        self.assertEqual(post("/api/run", {**spec, "test": "x"})[0], 400)
        self.assertEqual(post("/api/stop", {"id": 1})[0], 409)
        for path, data in (("/api/run", spec), ("/api/stop", {"id": 1})):
            self.assertEqual(post(path, data, "wrong")[0], 403)
        with unittest.mock.patch.object(self.server.collector, "start_run", return_value={"id": 7}) as start:
            self.assertEqual(post("/api/run", spec), (200, b'{"id": 7}'))
            start.assert_called_once_with(spec, "mika (127.0.0.1)")

        self.assertEqual(post("/api/switch", {"name": "one", "port": None}), (409, b"there is no switch called one"))
        self.assertEqual(post("/api/switch", {"name": "one", "port": 1})[0], 400)
        self.assertEqual(post("/api/switch", {"name": "one", "port": None}, "wrong")[0], 403)

        outlet = {"name": "one", "outlet": "1", "action": "off"}
        self.assertEqual(post("/api/outlet", outlet), (409, b"there is no power strip called one"))
        self.assertEqual(post("/api/outlet", {**outlet, "outlet": 1})[0], 400)
        self.assertEqual(post("/api/outlet", outlet, "wrong")[0], 403)

        self.assertEqual(self.get("/api/runs"), (200, b"[]"))
        self.assertEqual(self.get("/api/linkups?days=x")[0], 400)
        for query in "", "?days=7":
            self.assertEqual(self.get(f"/api/linkups{query}")[0], 200)
        self.assertEqual(self.get("/api/kernels"), (200, b'{"kernels": [], "tests": []}'))
        self.assertEqual(self.get("/api/runs?id=1")[0], 404)
        self.assertEqual(self.get("/api/runs?id=x")[0], 400)

    def run_client(self, *args):
        command = [sys.executable, "-B", "-m", "vasama", "test", *args, "-d", str(self.store.directory),
                   "--url", f"https://127.0.0.1:{self.port}"]
        done = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
        return done.returncode, done.stdout, done.stderr

    def test_client(self):
        self.assertEqual(self.run_client("link", "lab2", "0-0:3"), (
            2, "", "Error: there is no host called lab2\n"))
        self.assertIn("is not a port", self.run_client("link", "lab2", "x")[2])
        self.assertIn("invalid margins value: 'x'", self.run_client("link", "lab2", "0-0:3", "-m", "x")[2])
        self.assertEqual(self.run_client("list"), (0, "There are no hosts\n", ""))
        self.assertEqual(self.run_client("results"), (0, "No tests have been run\n", ""))
        self.assertEqual(self.run_client("results", "3"), (2, "", "Error: there is no such test\n"))
        run = {
            "id": 7, "title": "Test link x", "outcome": "passed", "reason": "", "summary": "lowest 50 mV",
            "results": {"failures": [], "kernel": [], "receivers": [{"name": "x", "failed": {"time": "no"}}]},
        }
        with (unittest.mock.patch.object(self.server.collector, "start_run", return_value={"id": 7}) as start,
              unittest.mock.patch.object(self.server.collector, "runs") as runs):
            runs.side_effect = [[{**run, "progress": {"text": "Working"}}], [run]]
            self.assertEqual(self.run_client("link", "lab2", "0-0:3", "--trainings", "5", "-k"), (
                0, "Test link x: passed\n  lowest 50 mV\n  x: no time margin, no\n", "Working\n"))
            self.assertEqual(start.call_args.args[0], {
                "test": "link", "host": "lab2", "device": "0-0", "adapter": 3,
                "settings": {"margins": ["voltage", "time"], "trainings": 5, "keep_going": True, "strict": False}})
            for outcome, status in (("failed", 1), ("stopped", 2), ("interrupted", 2)):
                runs.side_effect = [[{**run, "outcome": outcome, "reason": "because"}]]
                self.assertEqual(self.run_client("data", "lab2", "0-3", "--json")[0], status)
            self.assertEqual(start.call_args.args[0], {
                "test": "data", "host": "lab2", "device": "0-3", "adapter": None,
                "settings": {"seconds": 10, "both": True, "keep_going": False, "strict": False}})

    def test_margins(self):
        margin = {"lane": 0, "margin": "low", "eye": None, "value": 97.5, "unit": "mV", "exceeds": False,
                  "limit": 200, "speed": 3, "ber": 1e-6}
        margins = [margin, {**margin, "margin": "high", "value": 90}, {**margin, "lane": 1, "exceeds": True}]
        command = {**RESET, "operation": "margining", "retimer": 1, "test": "voltage"}
        with unittest.mock.patch.object(changes, "run", return_value=margins):
            self.start_agent()
            self.assertEqual(json.loads(self.change(command)[1])["margins"], margins)
        event = json.loads(self.get("/api/lab")[1])["history"][0]
        self.assertEqual(event["what"], "Voltage margining of 0-0 port 3 retimer 1")
        self.assertEqual(event["details"], "lane 0: 90 mV, lane 1: > 97.5 mV")
        self.assertEqual(self.server.collector.database.changes()[-1]["margins"], margins)

        place = f"/api/margins?uuid={HOST_UUID}&adapter=3&retimer="
        found = json.loads(self.get(place + "1")[1])
        self.assertEqual([(r["test"], r["margins"]) for r in found], [("voltage", margins)])
        self.assertEqual(json.loads(self.get(place)[1]), [])
        self.assertEqual(self.get(place + "x")[0], 400)

    def test_margins_of_earlier_agent(self):
        old = {"lane": 0, "margin": "low", "eye": None, "value": 97.5, "unit": "mV", "exceeds": False}
        command = {**RESET, "operation": "margining", "retimer": None, "test": "voltage"}
        with unittest.mock.patch.object(changes, "run", return_value=[old]):
            self.start_agent()
            self.assertEqual(json.loads(self.change(command)[1])["margins"],
                             [{**old, "limit": None, "speed": None, "ber": None}])

    def test_change_without_answer(self):
        self.start_agent(lambda *args: None)
        with unittest.mock.patch.object(collector, "RESULT_TIMEOUT", 1):
            self.assertIn("may have been done", json.loads(self.change(RESET)[1])["message"])

    def test_long_change(self):
        # Must be possible to do another right after it.
        def slow(command):
            time.sleep(1)
            return []
        with (unittest.mock.patch.object(changes, "run", slow),
              unittest.mock.patch.object(collector, "POLL_TIMEOUT", 0.5)):
            self.start_agent()
            for _ in range(2):
                self.assertEqual(self.change(RESET)[0], 200)

    def test_change_not_started(self):
        self.start_agent()
        with (unittest.mock.patch.object(collector, "START_TIMEOUT", 0.5),
              unittest.mock.patch.object(self.server.collector, "take_request", lambda *args: None)):
            self.server.collector.polls.clear()
            self.server.collector.polls[agent.agent_id(self.key)] = None
            self.assertIn("nothing was done", json.loads(self.change(RESET)[1])["message"])
        self.assertEqual(self.server.collector.requests, {})

    def test_change_refused(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        self.send(self.client, host())
        # The agent does not allow changes.
        self.assertEqual(self.change(RESET)[0], 409)
        self.assertEqual(self.change(RESET, host="other")[0], 409)
        # Password of the page is not enough, and neither is the other one alone.
        self.assertEqual(self.change(RESET, password=self.server.password)[0], 403)
        self.assertEqual(self.change(RESET, password=b"")[0], 403)
        self.assertEqual(self.change(RESET, viewer=b"wrong")[0], 401)
        self.assertEqual(self.change({"operation": "write"})[0], 400)
        self.assertEqual(self.change(RESET, headers={"Content-Length": "100000"})[0], 413)
        self.assertEqual(self.server.collector.database.changes(), [])

    def read(self, command, host="lab2", viewer=None, content_type="application/json"):
        context = ssl.create_default_context(cafile=self.store.certificate)
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=context)
        with contextlib.closing(connection):
            auth = base64.b64encode(b"mika:" + (viewer or self.server.password)).decode()
            connection.request("POST", "/api/registers", json.dumps({"host": host, "command": command}),
                               {"Authorization": f"Basic {auth}", "Content-Type": content_type})
            response = connection.getresponse()
            return response.status, response.read()

    def test_registers(self):
        # Changes are not needed for this.
        with unittest.mock.patch.object(registers, "run", return_value=[REGISTER]) as run:
            self.start_agent(allow_changes=False)
            first, second = (json.loads(self.read(READ)[1]) for _ in range(2))
            run.assert_called_with(READ)
        self.assertEqual(first["registers"], [REGISTER])
        self.assertEqual((first["host"], first["device"], first["adapter"]), ("lab2", "0-0", 3))
        place = f"host=lab2&device=0-0&uuid={HOST_UUID}&space=config"
        reads = json.loads(self.get(f"/api/registers?{place}&adapter=3")[1])
        self.assertEqual([r["id"] for r in reads], [second["id"], first["id"]])
        self.assertEqual(json.loads(self.get(f"/api/registers?{place}&adapter=2")[1]), [])
        self.assertEqual(json.loads(self.get(f"/api/registers?id={first['id']}")[1]), first)
        self.assertEqual(self.get("/api/registers?id=99")[0], 404)
        self.assertEqual(self.get("/api/registers?id=x")[0], 400)

        (lab,) = json.loads(self.get("/api/lab")[1])["hosts"]
        self.assertEqual((lab["readable"], lab["changeable"]), (True, False))
        self.assertEqual(self.change(RESET)[0], 409)
        self.assertEqual(json.loads(self.get("/api/lab")[1])["history"], [])

    def test_changes_are_not_allowed(self):
        # The process that runs as root does not trust the other one.
        with unittest.mock.patch.object(changes, "run") as run:
            result = agent.answer({"id": "1", "command": RESET}, False)
        self.assertIn("not allowed", result["message"])
        run.assert_not_called()

    def post_refresh(self, body, content_type="application/json"):
        context = ssl.create_default_context(cafile=self.store.certificate)
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=context)
        with contextlib.closing(connection):
            auth = base64.b64encode(b"mika:" + self.server.password).decode()
            connection.request("POST", "/api/refresh", json.dumps(body),
                               {"Authorization": f"Basic {auth}", "Content-Type": content_type})
            return connection.getresponse().status

    def test_refresh(self):
        asked = []

        def answer(request, *args):
            asked.append(request["command"])
            return {"id": request["id"], "done": len(asked) == 1, "message": "", "margins": []}
        self.start_agent(answer, allow_changes=False)
        self.assertTrue(json.loads(self.get("/api/lab")[1])["hosts"][0]["refreshable"])
        self.assertEqual(self.post_refresh({"host": "lab2"}), 200)
        self.assertEqual(self.post_refresh({"host": "lab2"}), 409)
        self.assertEqual(asked, [{"operation": "refresh"}] * 2)
        self.assertEqual(self.post_refresh({"host": "other"}), 409)
        self.assertEqual(self.post_refresh({"host": "lab2", "command": 1}), 400)
        self.assertEqual(self.post_refresh({"host": "lab2"}, "text/plain"), 415)
        # It is not a change.
        self.assertEqual(self.server.collector.database.changes(), [])

    def test_write_register(self):
        with unittest.mock.patch.object(changes, "run", return_value=[]) as run:
            self.start_agent(allow_changes=False, allow_writes=True)
            shown = json.loads(self.get("/api/lab")[1])["hosts"][0]
            self.assertEqual((shown["changeable"], shown["writable"]), (False, True))
            self.assertTrue(json.loads(self.change(WRITE)[1])["done"])
            run.assert_called_once_with(WRITE)
            self.assertNotEqual(self.change(RESET)[0], 200)
            run.assert_called_once()
        event = json.loads(self.get("/api/lab")[1])["history"][0]
        self.assertEqual((event["action"], event["what"]), ("done", changes.describe(WRITE)))

    def test_write_register_not_allowed(self):
        with unittest.mock.patch.object(changes, "run") as run:
            self.start_agent()
            self.assertFalse(json.loads(self.get("/api/lab")[1])["hosts"][0]["writable"])
            status, data = self.change(WRITE)
            self.assertNotEqual(status, 200)
            self.assertIn("not allowed", str(data))
            # The agent does not trust the collector.
            self.assertIn("not allowed", agent.answer({"id": "1", "command": WRITE}, True)["message"])
            run.assert_not_called()

    def test_registers_fail(self):
        self.start_agent()
        with unittest.mock.patch.object(registers, "run", side_effect=OSError("timeout")):
            self.assertEqual(self.read(READ), (409, b"timeout"))
        many = [{**REGISTER, "offset": i} for i in range(5000)]
        with unittest.mock.patch.object(registers, "run", return_value=many):
            # Does not fit to the socket at once.
            status, data = self.read(READ)
            self.assertEqual((status, json.loads(data)["registers"]), (200, many))
        with (unittest.mock.patch.object(registers, "run", return_value=many),
              unittest.mock.patch.object(agent, "MAX_ANSWER", 200000)):
            self.assertEqual(self.read(READ), (409, b"there is too much data"))
        self.assertEqual(self.read(READ, host="other")[0], 409)
        self.assertEqual(self.read({**READ, "adapter": 64})[0], 400)
        self.assertEqual(self.read(RESET)[0], 400)
        self.assertEqual(self.read(READ, viewer=b"wrong")[0], 401)
        self.assertEqual(self.read(READ, content_type="text/plain")[0], 415)

    def test_trace(self):
        start, stop = ({"operation": "trace", "enabled": enabled} for enabled in (True, False))
        entry = {"time": 100.0, "sent": True, "type": "Read Request", "dropped": False, "domain": 0,
                 "route": "1", "adapter": 1, "space": "Adapter", "offset": 0, "name": "ADP_CS_0",
                 "task": "x", "registers": [[0, 0]]}
        trace = {"entries": [entry], "registers": [{"name": None, "value": 1, "fields": []}],
                 "lost": 2, "raw": "# tracer: nop\n"}
        with (unittest.mock.patch.object(changes, "run", return_value=[]),
              unittest.mock.patch.object(traces, "read", return_value=trace)):
            self.start_agent()
            self.assertTrue(json.loads(self.change(start)[1])["done"])
            self.assertEqual(json.loads(self.get("/api/trace?host=lab2")[1]), [])
            self.assertTrue(json.loads(self.change(stop)[1])["done"])
        (found,) = json.loads(self.get("/api/trace?host=lab2")[1])
        self.assertEqual(found["packets"], 1)
        data = json.loads(self.get(f"/api/trace?id={found['id']}")[1])
        self.assertNotIn("raw", data)
        self.assertEqual((data["lost"], data["registers"]), (2, trace["registers"]))
        self.assertAlmostEqual(data["entries"][0]["time"], 100, delta=0.5)
        # Clock of the agent is behind.
        request = {"id": "1", "command": traces.READ, "result": None}
        self.server.collector.requests["x"] = request
        result = {"id": "1", "done": True, "message": "", "trace": {**trace, "entries": [dict(entry)]}}
        self.server.collector.set_result("x", result, 3.5)
        del self.server.collector.requests["x"]
        self.assertEqual(request["result"]["trace"]["entries"][0]["time"], 103.5)
        self.assertEqual(self.get(f"/api/trace?id={found['id']}&raw=1"), (200, b"# tracer: nop\n"))
        self.assertEqual(self.get("/api/trace?id=9")[0], 404)
        around = lambda time: [t["id"] for t in json.loads(self.get(f"/api/trace?host=lab2&around={time}")[1])]
        self.assertEqual((around(1.5), around(9999999999)), ([found["id"]], [found["id"]]))
        for wrong in ("x", "", "-1", "nan"):
            self.assertEqual(self.get(f"/api/trace?host=lab2&around={wrong}")[0], 400 if wrong else 200)
        self.assertEqual(self.get("/api/trace?id=x")[0], 400)
        events = json.loads(self.get("/api/lab")[1])["history"]
        self.assertEqual([e["what"] for e in events], ["Stop tracing"] * 2 + ["Start tracing"] * 2)

    def test_trace_with_registers(self):
        self.start_agent()
        now, db = time.time(), self.server.collector.database
        raw = "# tracer: nop\n a-1 [0] ..... 100.500000: tb_tx: x\n a-1 [0] ..... 102.500000: tb_rx: y"
        entries = [{"time": now - 4}, {"time": now - 2}]
        db.add_trace(now, "lab2", {"entries": entries, "registers": [], "lost": 0, "raw": raw})
        # The state was not saved.
        for number in (1, 2):
            self.assertEqual(self.get(f"/api/trace?id={number}&raw=full")[0], 404)

        db.add_state(now + 1, "lab2", None, "change", b'{"format": 1, "devices": [1], "boot_time": 5, "time": 6}')
        # The host was suspended for 50 s after the boot.
        db.add_log("lab2", "1", [
            {"seq": i, "time": now - age, "timestamp": 52.5 - age, "level": level, "text": text}
            for i, (age, level, text) in enumerate(((60, 6, "old"), (3, 4, "one"), (2, None, "two\nlines")))])
        state = json.loads(self.get("/api/trace?id=1&raw=full")[1])
        self.assertEqual((state["devices"], state["trace"]), ([1], raw.split("\n")))
        self.assertEqual((state["time"], state["boot_time"]), (round(now), round(now - 104.5)))
        self.assertEqual(state["dmesg"], ["<4>[  101.500000] one", "[  102.500000] two", "lines"])
        self.assertEqual(self.get("/api/trace?id=1&raw=1"), (200, raw.encode()))

        # The clocks are always different.
        db.add_trace(now + 100, "lab2", {"entries": [{"time": now + 98}], "registers": [], "lost": 0,
                                         "raw": " a-1 [0] ..... 202.500000: tb_rx: y"})
        db.add_log("lab2", "1", [{"seq": 9, "time": now + 98.001, "timestamp": 202.586, "level": 7, "text": "z"}])
        db.add_state(now + 101, "lab2", None, "saved", b'{"format": 1, "devices": [], "boot_time": 5, "time": 6}')
        self.assertEqual(json.loads(self.get("/api/trace?id=2&raw=full")[1])["dmesg"], ["<7>[  202.501000] z"])

    def test_trace_page(self):
        self.start_agent()
        db = self.server.collector.database
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        tool = pathlib.Path(directory.name) / "tbtrace"
        # Shows what it was given.
        tool.write_text('#!/bin/sh\necho "$@"; cat "${3#--input=}"; [ -z "$4" ] || cat "${4#--dmesg=}"\n', encoding="utf-8")
        tool.chmod(0o755)
        now = 1.7e9
        raw = " a-1 [0] ..... 100.500000: tb_tx: x\n"
        db.add_trace(now, "lab/2", {"entries": [{"time": now - 2}], "registers": [], "lost": 0, "raw": raw})
        name = "lab_2" + time.strftime("-%Y%m%d-%H%M%S", time.localtime(now))
        with unittest.mock.patch.object(export, "find_tbtrace", return_value=str(tool)):
            self.assertEqual(self.get("/api/trace?id=1&raw=html"), (200, f"dump --html --input={name}\n{raw}".encode()))
            db.add_log("lab/2", "1", [{"seq": 0, "time": now - 1, "timestamp": 1, "level": 6, "text": "a"}])
            self.assertEqual(self.get("/api/trace?id=1&raw=html")[1].decode(),
                             f"dump --html --input={name} --dmesg={name}.log\n{raw}<6>[  101.500000] a\n")
            db.add_state(now + 1, "lab/2", None, "change", b'{"format": 1, "devices": [1], "boot_time": 5, "time": 6}')
            command, state = self.get("/api/trace?id=1&raw=html")[1].decode().split("\n", 1)
            self.assertEqual(command, f"dump --html --input={name}")
            self.assertEqual(json.loads(state)["dmesg"], ["<6>[  101.500000] a"])
            self.assertEqual(self.get("/api/trace?id=2&raw=html")[0], 404)
            self.assertTrue(json.loads(self.get("/api/lab")[1])["tbtrace"])
            # The page is opened from the selected packet with this.
            self.assertAlmostEqual(json.loads(self.get("/api/trace?id=1")[1])["start"], now - 102.5, delta=1e-5)
            tool.write_text("#!/bin/sh\necho broken >&2; exit 1\n", encoding="utf-8")
            self.assertEqual(self.get("/api/trace?id=1&raw=html"), (500, b"tbtrace failed: broken"))
        with unittest.mock.patch.object(export, "find_tbtrace", return_value=None):
            self.assertEqual(self.get("/api/trace?id=1&raw=html")[0], 500)
            self.assertFalse(json.loads(self.get("/api/lab")[1])["tbtrace"])

    def test_trace_fails(self):
        self.start_agent()
        with (unittest.mock.patch.object(changes, "run", return_value=[]),
              unittest.mock.patch.object(traces, "read", side_effect=OSError("broken"))):
            result = json.loads(self.change({"operation": "trace", "enabled": False})[1])
        self.assertTrue(result["done"])
        self.assertIn("broken", result["message"])

    def test_tracing(self):
        self.start_agent()
        for tracing in (True, False):
            self.send(self.client, {**host(), **({"tracing": True} if tracing else {})})
            (found,) = json.loads(self.get("/api/lab")[1])["hosts"]
            self.assertEqual((found["tracing"], found["traceable"]), (tracing, True))

    def test_count_packets(self):
        command = {"operation": "count-packets", "enabled": True}
        with (unittest.mock.patch.object(counters, "is_supported", return_value=True),
              unittest.mock.patch.object(changes, "run", return_value=[])):
            self.start_agent()
            self.assertTrue(json.loads(self.change(command)[1])["done"])
            (found,) = json.loads(self.get("/api/lab")[1])["hosts"]
            self.assertEqual((found["counting"], found["countable"]), (True, True))
            self.assertTrue(json.loads(self.change({"operation": "clear-counters"})[1])["done"])
        for counting in (True, False):
            self.send(self.client, {**host(), **({"counting": True} if counting else {})})
            (found,) = json.loads(self.get("/api/lab")[1])["hosts"]
            self.assertEqual(found["counting"], counting)
        self.assertNotIn("counting", self.server.collector.database.last_topology("lab2")[1])
        events = {e["what"] for e in json.loads(self.get("/api/lab")[1])["history"]}
        self.assertLessEqual({"Start counting packets", "Clear packet counters"}, events)

    def test_count_packets_not_supported(self):
        with unittest.mock.patch.object(counters, "is_supported", return_value=False):
            self.start_agent()
            status, message = self.change({"operation": "count-packets", "enabled": True})
        self.assertEqual(status, 409)
        self.assertIn(b"not able", message)
        self.assertFalse(json.loads(self.get("/api/lab")[1])["hosts"][0]["countable"])

    def test_previous_change_is_going_on(self):
        root, network = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with root, network, unittest.mock.patch.object(agent.time, "sleep"):
            reader = agent.Reader(io.BytesIO(), "", root, allow_changes=True)
            reader.change = 1
            with unittest.mock.patch.object(reader, "end_change"):
                for command in ({"operation": "clear-counters"}, {"operation": "read-trace"}):
                    network.send(json.dumps({"id": "5", "command": command}).encode())
                    reader.start_change()
                    result = json.loads(agent.receive_answer(network, {"id": "5"}))
                    self.assertEqual((result["done"], result["message"]), (False, "the previous change or read has not finished, the host may be stuck"))

    def test_saving_fails(self):
        """The agent sends the same one again."""
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        self.send(self.client, host())
        database, changed = self.server.collector.database, host()
        changed["nodes"].append({**host()["nodes"][0], "id": "0-1", "route": 1, "uuid": "x", "parent": "0-0", "parent_adapter": 1})
        found = lambda: [e["what"] for e in database.events(100) if "0-1" in e["what"]]
        with unittest.mock.patch.object(database, "add_events", side_effect=sqlite3.OperationalError("disk is full")), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(OSError):
            self.send(self.client, changed)
        self.assertEqual(found(), [])
        self.send(self.client, changed)
        self.assertEqual(len(found()), 1)

    def test_slow_download(self):
        """The timeout is not for all of it."""
        size, sent = 3 * collector.WRITE_SIZE + 5, []
        handler = collector.Handler.__new__(collector.Handler)
        handler.request_version, handler.requestline, handler.close_connection = "HTTP/1.1", "", False
        handler.wfile = unittest.mock.Mock(write=lambda data: sent.append(bytes(data)))
        handler.reply(200, bytes(size))
        self.assertLessEqual(max(map(len, sent)), collector.WRITE_SIZE)
        self.assertTrue(b"".join(sent).endswith(b"\r\n\r\n" + bytes(size)))

    def test_program_is_stuck(self):
        with unittest.mock.patch.object(changes, "run", side_effect=subprocess.TimeoutExpired("modprobe", 10)):
            result = agent.make_change({"id": "1", "command": {"operation": "clear-counters"}})
        self.assertIn("modprobe", result["message"])

    def test_late_answer(self):
        root, network = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with root, network, unittest.mock.patch.object(agent, "MAX_PART", 10):
            for i in ("1", "2"):
                agent.send_answer(root, {"id": i, "message": "x" * 50})
            self.assertEqual(json.loads(agent.receive_answer(network, {"id": "2"}))["id"], "2")
            root.close()
            self.assertIsNone(agent.receive_answer(network, {"id": "3"}))

    def test_registers_at_the_same_time(self):
        def slow(command):
            time.sleep(0.2)
            return [REGISTER]
        found = []
        with (unittest.mock.patch.object(registers, "run", slow),
              unittest.mock.patch.object(changes, "run", return_value=[])):
            self.start_agent()
            threads = [threading.Thread(target=lambda: found.append(self.read(READ)[0]))
                       for _ in range(3)]
            threads += [threading.Thread(target=lambda: found.append(self.change(RESET)[0]))]
            for thread in threads:
                thread.start()
                time.sleep(0.05)
            for thread in threads:
                thread.join()
        self.assertEqual(found, [200] * 4)

    def test_order(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        # The later ones seem to be older because they got here faster.
        for i in range(6):
            self.client.post("/agent/state", json.dumps(host(nodes=host()["nodes"] * (i % 2))).encode(), i / 9)
        events = json.loads(self.get("/api/lab")[1])["history"]
        self.assertEqual([e["action"] for e in events], ["added", "removed", "added", "removed", "added"])

    def test_queue(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        states = [host(), host(nodes=[]), {"invalid": 1}, host()]
        queue = collections.deque((agent.uptime(), json.dumps(s).encode()) for s in states)
        self.assertEqual(agent.send_all(self.client, queue), 204)
        self.assertFalse(queue)
        events = json.loads(self.get("/api/lab")[1])["history"]
        self.assertEqual([e["action"] for e in events], ["added", "removed"])

    def test_invalid_state(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        loop = host()
        loop["nodes"][0]["parent"] = "0-0"
        for data in ({}, [], None, {**host(), "extra": 1}, host(nodes=[1]), loop):
            self.assertEqual(self.send(self.client, data), 400, data)
        self.assertEqual(self.client.post("/agent/state", b"{"), 400)
        self.assertEqual(self.client.post("/agent/state", b"[" * 100000), 400)
        self.assertEqual(self.names(), [])

    def test_too_large(self):
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        self.client.headers["Content-Length"] = str(collector.MAX_STATE + 1)
        self.assertEqual(self.client.post("/agent/state"), 413)

    def test_wrong_certificate(self):
        other = collector.Store(self.directory / "other")
        other.create(["127.0.0.1"])
        client = agent.Client(f"https://127.0.0.1:{self.port}", other.certificate, self.key)
        with self.assertRaises(ssl.SSLCertVerificationError):
            client.post("/agent/ping")
        client = agent.Client(f"https://127.0.0.2:{self.port}", self.store.certificate, self.key)
        with self.assertRaises(OSError):
            client.post("/agent/ping")

    def test_stuck_client(self):
        # One that connects but does not send anything must not stop the others.
        with socket.create_connection(("127.0.0.1", self.port)):
            self.assertEqual(self.client.post("/agent/ping"), 403)

    def test_files_are_private(self):
        for path in (self.store.server_certificate, self.store.password, self.store.change_password, self.directory / "agent.key"):
            self.assertEqual(path.stat().st_mode & 0o077, 0, path)
        with self.assertRaises(ValueError):
            agent.Client("http://127.0.0.1", self.store.certificate, self.key)


class Changes(unittest.TestCase):
    def event(self, what, details, domain=0):
        return types.SimpleNamespace(tunnel_event=what, tunnel_details=details,
                                     device=types.SimpleNamespace(domain=domain))

    def test_known_tunnels(self):
        known = host(tunnels=[{"src": "0-1:22", "dst": "0-501:16"}])
        details = "1:22 <-> 501:16 (USB3)"
        self.assertFalse(agent.is_change(self.event("activated", details), known))
        self.assertTrue(agent.is_change(self.event("activated", details, 1), known))
        self.assertTrue(agent.is_change(self.event("deactivated", details), known))
        self.assertTrue(agent.is_change(self.event("activated", "0:12 <-> 1:20 (USB3)"), known))
        self.assertTrue(agent.is_change(self.event("activated", None), known))
        self.assertTrue(agent.is_change(self.event("activated", details), None))
        self.assertTrue(agent.is_change(self.event(None, None), known))


if __name__ == "__main__":
    unittest.main()
