# SPDX-License-Identifier: MIT
"""Runtime PM status of the devices."""

import collections
import io
import json
import pathlib
import tempfile
import unittest
import unittest.mock

from vasama import agent, power

from . import test_network
from .test_network import host

ACTIVE = {"id": "0-0", "status": "active", "allowed": True, "delay": 15000, "active": 100, "suspended": 50}
SUSPENDED = {**ACTIVE, "status": "suspended"}


class Read(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.devices = pathlib.Path(directory.name)
        patcher = unittest.mock.patch.object(power, "DEVICES", self.devices)
        patcher.start()
        self.addCleanup(patcher.stop)

    def add(self, name, **values):
        path = self.devices / name / "power"
        path.mkdir(parents=True)
        values = {"runtime_status": "active", "control": "auto", "autosuspend_delay_ms": 15000,
                  "runtime_active_time": 100, "runtime_suspended_time": 50, **values}
        for key, value in values.items():
            if value is not None:
                (path / key).write_text(f"{value}\n")

    def test_read(self):
        for name in ("0-0:3.1", "0-3.0", "domain0", "usb4_port1"):
            self.add(name)
        self.add("0-0")
        self.add("0-3", runtime_status="suspended", control="on", autosuspend_delay_ms=None)
        self.add("0-303", runtime_status=None)
        found = power.read()
        power.check(found)
        self.assertEqual(found, [ACTIVE, {**SUSPENDED, "id": "0-3", "allowed": False, "delay": None}])

    def test_no_driver(self):
        with unittest.mock.patch.object(power, "DEVICES", self.devices / "missing"):
            self.assertEqual(power.read(), [])

    def test_send(self):
        output = io.BytesIO()
        root = agent.Reader(output, "x")
        with (unittest.mock.patch.object(power, "read") as read,
              unittest.mock.patch.object(agent.time, "monotonic") as now):
            for now.return_value, found in ((100, ACTIVE), (102, SUSPENDED), (106, {**ACTIVE, "active": 200}),
                                            (112, SUSPENDED), (118, SUSPENDED), (143, SUSPENDED)):
                read.return_value = [found]
                root.send_power()
        lines = output.getvalue().splitlines()
        self.assertTrue(all(line.startswith(agent.POWER) for line in lines))
        # The second one is too early, and the third and the fifth are the same as before.
        self.assertEqual([json.loads(line[1:])[0]["status"] for line in lines],
                         ["active", "suspended", "suspended"])


class Power(unittest.TestCase):
    # The tests there would run again if this was inherited.
    setUp, connect, approve, get, send = (
        getattr(test_network.Network, name) for name in ("setUp", "connect", "approve", "get", "send"))

    def status(self):
        return json.loads(self.get("/api/power")[1])

    def test_status(self):
        self.client.post("/agent/ping")
        self.assertEqual(self.client.post("/agent/power", json.dumps([ACTIVE]).encode()), 403)
        self.approve(self.key, "lab2")
        self.send(self.client, host())
        self.assertEqual(self.status(), {})
        before = json.loads(self.get("/api/lab")[1])
        for found in (ACTIVE, SUSPENDED):
            self.assertEqual(self.client.post("/agent/power", json.dumps([found]).encode()), 204)
            self.assertEqual(self.status(), {"lab2": [found]})
        after = json.loads(self.get("/api/lab")[1])
        self.assertEqual(after["hosts"][0]["power"], [SUSPENDED])
        # The page must not be loaded again, and there is nothing about it in the history.
        self.assertEqual((after["sequence"], after["history"]), (before["sequence"], before["history"]))
        for wrong in (b"", b"{}", b"[{}]", b"[" * 100000, json.dumps([{**ACTIVE, "active": "x"}]).encode()):
            self.assertEqual(self.client.post("/agent/power", wrong), 400)
        self.assertEqual(self.status(), {"lab2": [SUSPENDED]})

    def test_queue(self):
        line = agent.POWER + json.dumps([ACTIVE]).encode()
        waiting = collections.deque()
        agent.add_lines(waiting, [(0, line), (0, b"{}"), (1, line)])
        self.assertEqual(list(waiting), [(0, b"{}"), (1, line)])
        client = unittest.mock.Mock()
        client.post.return_value = 404  # Earlier collector
        self.assertEqual(agent.send_all(client, collections.deque([(1, line)])), 204)
