"""Runs the collector and sends to it."""

import base64
import contextlib
import http.client
import json
import pathlib
import ssl
import tempfile
import threading
import types
import unittest

from vasama import agent, collector, lab

from .test_topology import HOST_UUID, PEER_UUID


def host(uuid=HOST_UUID, **values):
    return {
        "name": "", "complete": True, "kernel": "7.4.0", "time": 1, "errors": [], "tunnels": [],
        "nodes": [{
            "id": "0-0", "kind": "router", "domain": 0, "route": 0, "uuid": uuid,
            "vendor_id": 1, "device_id": 1, "vendor": None, "name": None, "generation": 4,
            "usb4_version": None, "nvm_version": None, "authorized": None, "link": None,
            "ports": [], "parent": None, "parent_adapter": None, "retimers": [],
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
        import socket
        with socket.create_connection(("127.0.0.1", self.port)):
            self.assertEqual(self.client.post("/agent/ping"), 403)

    def test_files_are_private(self):
        for path in (self.store.private_key, self.store.password, self.directory / "agent.key"):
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
