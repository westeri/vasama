# SPDX-License-Identifier: MIT
"""Creates reports."""

import json
import time
import unittest
import unittest.mock

from vasama import page, report, version

from . import test_network
from .test_network import host
from .test_topology import PEER_UUID


class Report(unittest.TestCase):
    # Only the collector is needed, not the tests of it.
    connect = test_network.Network.connect
    approve = test_network.Network.approve
    get = test_network.Network.get
    send = test_network.Network.send

    def setUp(self):
        test_network.Network.setUp(self)
        self.client.post("/agent/ping")
        self.approve(self.key, "lab2")
        self.send(self.client, host())
        self.database = self.server.collector.database
        self.now = time.time()
        boot = "11111111-2222-3333-4444-555555555555"
        self.database.add_log("lab2", boot, [
            {"seq": i, "time": self.now + when, "timestamp": when + 5000.0, "level": 6, "text": text}
            for i, (when, text) in enumerate((
                (-5000, "Command line: pcie_aspm=off"), (-100, f"got UUID {PEER_UUID}"), (-50, "lab2 <b>")))])
        self.database.add_log("lab2", "earlier", [
            {"seq": 0, "time": self.now - 9000, "timestamp": 1.0, "level": 6, "text": "earlier boot"}])
        self.database.add_events(self.now - 90, "lab2", [("changed", "Hub", "authorized")])
        self.database.add_events(self.now - 90, "other", [("changed", "Dock", "authorized")])
        self.number = self.database.add_run({
            "time": self.now - 10, "end": self.now + 5, "test": "reset", "who": "mika (192.0.2.7)",
            "title": "Test reset of link lab2 0-0 port 3", "link": {}, "hosts": ["lab2"], "settings": {},
            "outcome": "failed", "reason": "it did not come back", "summary": "",
            "results": {"kernels": {"lab2": "7.4.0"}, "values": [], "failures": [], "kernel": []}})
        raw = {"entries": [{"time": self.now - 45, "type": "Read Request", "space": "Router", "registers": []}],
               "registers": [], "lost": 0, "raw": ""}
        self.database.add_trace(self.now - 44, "lab2", raw)

    def read(self, query):
        status, contents = self.get(f"/api/report?{query}")
        self.assertEqual(status, 200, contents)
        before, after = page.render("@LAB@").split('"@LAB@"')
        text = contents.decode()
        self.assertIn(f'content="Vasama {version.version()}"', before)
        self.assertTrue(text.startswith(before) and text.endswith(after))
        return json.loads(text[len(before):len(text) - len(after)])

    def test_host(self):
        found = self.read("host=lab2")
        self.assertEqual([m["text"] for m in found["log"]],
                         ["Command line: pcie_aspm=off", f"got UUID {PEER_UUID}", "lab2 <b>"])
        self.assertEqual([e["what"] for e in found["history"] if e["action"] == "changed"], ["Hub"])
        self.assertEqual([r["id"] for r in found["runs"]], [self.number])
        self.assertEqual(len(found["traces"]), 1)
        self.assertNotIn("sequence", found)  # The page would ask the collector for more
        self.assertNotIn("state", found["hosts"][0])
        self.assertEqual(found["report"]["title"], "lab2")
        self.assertEqual(len(self.read("host=lab2&before=6000")["log"]), 3)

    def test_readable(self):
        contents = self.get("/api/report?host=lab2")[1].decode()
        (line,) = [n for n in contents.splitlines() if "got UUID" in n]
        self.assertEqual(json.loads(line.strip().rstrip(","))["text"], f"got UUID {PEER_UUID}")
        message = {"text": "x" * 300, "level": 6}
        for data, lines in (({}, 1), ([], 1), (None, 1), ("x" * 300, 1), (message, 1), ([message, message], 4),
                            ({"a": [], "b": ["\u00e4" * 150, {"c": 1.5}], "d": {"e": True}}, 8)):
            found = page.readable(data)
            self.assertEqual((json.loads(found), found.count("\n") + 1), (data, lines))

    def test_run(self):
        found = self.read(f"run={self.number}")
        self.assertEqual(found["report"]["title"], "Test reset of link lab2 0-0 port 3")
        self.assertEqual(found["past"], self.database.runs(1, self.number)[0]["end"])
        self.assertEqual(len(found["log"]), 3)

    def test_wrong(self):
        for query in ("", "host=x", "host=lab2&time=x", "host=lab2&before=0", "host=lab2&before=99999999", "run=99",
                      "run=x", "host=lab2&time=5"):
            with self.subTest(query=query):
                self.assertEqual(self.get(f"/api/report?{query}")[0], 400)
        self.assertEqual(self.get("/api/report?host=lab2", b"wrong")[0], 401)

    def test_long_log(self):
        # The command line is always there.
        with unittest.mock.patch.multiple(report, MAX_MESSAGES=1, BOOT_MESSAGES=1):
            found = self.read("host=lab2")
        self.assertEqual([m["text"] for m in found["log"]], ["Command line: pcie_aspm=off", "lab2 <b>"])
        self.assertAlmostEqual(found["report"]["log_since"], self.now - 50, delta=1)
