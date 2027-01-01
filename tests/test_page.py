# SPDX-License-Identifier: MIT
"""Tests that open the page in Firefox.

These need Firefox and geckodriver, and are skipped if they are not there. The hosts are made up and
nothing is read from this one.
"""

import hashlib
import contextlib
import http.server
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from vasama import lab, names, page

START_TIME = 60
START_TRIES = 3
# Has to be there before the scripts of the page.
ERRORS = """<head><script>
window.failures = [];
addEventListener("error", e => window.failures.push(e.message));
addEventListener("unhandledrejection", e => window.failures.push(String(e.reason)));
</script>"""


class Browser:
    """Firefox that is controlled with the WebDriver protocol."""

    def __init__(self):
        # The port is selected by geckodriver, so many of these can run at the same time.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.log = tempfile.TemporaryFile("w+")
        self.driver = subprocess.Popen(["geckodriver", "--port", "0"], stdout=subprocess.PIPE,
                                       stderr=self.log, text=True)
        self.session = None
        watchdog = threading.Timer(START_TIME, self.driver.kill)
        watchdog.start()
        try:
            for line in self.driver.stdout:
                match = re.search(r"Listening on \S+:(\d+)", line)
                if match:
                    break
            else:
                raise OSError("geckodriver did not start")
            self.url = f"http://127.0.0.1:{match[1]}"
            # Nobody reads the rest, do not let it block.
            threading.Thread(target=self.driver.stdout.read, daemon=True).start()
            options = {"args": ["-headless"], "prefs": {"network.proxy.type": 0}}
            created = self.call("POST", "/session", {
                "capabilities": {"alwaysMatch": {"moz:firefoxOptions": options}}})
            self.session = f"/session/{created['sessionId']}"
        except BaseException:
            self.close()
            raise
        finally:
            watchdog.cancel()

    def call(self, method, path, data=None):
        request = urllib.request.Request(
            self.url + path, None if data is None else json.dumps(data).encode(),
            {"Content-Type": "application/json"}, method=method)
        try:
            with self.opener.open(request, timeout=START_TIME) as response:
                return json.load(response)["value"]
        except urllib.error.HTTPError as err:
            with err:
                raise OSError(json.load(err)["value"]["message"]) from None

    def open(self, url, width=1500, height=1000):
        self.call("POST", f"{self.session}/window/rect", {"width": width, "height": height})
        self.call("POST", f"{self.session}/url", {"url": url})

    def reload(self):
        self.call("POST", f"{self.session}/refresh", {})

    def run(self, script, *args):
        return self.call("POST", f"{self.session}/execute/sync", {"script": script, "args": args})

    def drawn(self):
        """Waits until everything has the right size."""
        self.call("POST", f"{self.session}/execute/async", {"args": [], "script": """
            const done = arguments[0];
            let frames = 4;  // The size is known after the first, and then it is drawn again
            const wait = () => frames-- ? requestAnimationFrame(wait) : done(null);
            wait();"""})

    def close(self):
        try:
            if self.session:
                self.call("DELETE", self.session)
        except OSError:
            pass
        finally:
            self.driver.terminate()
            try:
                self.driver.wait(10)
            except subprocess.TimeoutExpired:
                self.driver.kill()
                self.driver.wait()
            self.driver.stdout.close()
            self.log.close()


def start_browser():
    """Firefox crashes sometimes when it is started and the system is busy. It has no page at that point."""
    for left in reversed(range(START_TRIES)):
        try:
            return Browser()
        except OSError as err:
            if not left:
                raise
            print(f"Starting Firefox again: {err}", file=sys.stderr)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        contents = self.server.pages.get(self.path)
        if self.path.startswith("/api/"):
            self.server.asked.append(self.path)
        self.send_response(404 if contents is None else 200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write((contents or "").encode())

    def do_POST(self):
        """Reads registers of the hosts."""
        asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        found = self.server.registers.get((asked["host"], asked["command"]["space"]))
        self.send_response(400 if found is None else 200)
        self.end_headers()
        self.wfile.write(b"no answer" if found is None else json.dumps({"id": 1, "time": 1, "registers": found}).encode())

    def log_message(self, *args):
        pass


def port(adapter, upstream=False, route=None):
    return {"adapter": adapter, "state": "CL0", "upstream": upstream, "route": route, "speeds": [2, 3],
            "target_speed": 3, "lanes": 2, "credits": None, "cl_states": None, "margining": None, "margins": None}


def node(route, name, parent=None, parent_adapter=None, ports=(), adapters=(), kind="router"):
    link = {"mode": "usb4", "rx_speed": 20, "rx_lanes": 2, "tx_speed": 20, "tx_lanes": 2}
    router = kind == "router"
    return {
        "id": f"0-{route:x}", "kind": kind, "domain": 0, "route": route,
        "uuid": f"{route:08x}-0000-0000-0000-000000000000", "vendor_id": 0x1209, "device_id": 1,
        "vendor": "Example", "name": name, "generation": 4 if router else None,
        "usb4_version": "1.0" if router else None, "nvm_version": None, "authorized": None,
        "link": link if parent else None, "ports": list(ports),
        "adapters": [{"adapter": a, "kind": k, "state": "Enabled", "plugged": None,
                      "errors": {"hec": 2, "hopid": 421, "ecc": 0} if k == "Lane 0" else None} for a, k in adapters],
        "parent": parent, "parent_adapter": parent_adapter, "retimers": [], "firmware_cm": None, "tmu": None,
    }


def path(name, *hops, control="dedicated"):
    """In the lane adapters the number of credits is the same as the HopID."""
    def buffers(adapter, hop):
        is_lane = adapter in (1, 3, 7) and hop > 8
        return {"credits": hop if is_lane else None, "flow_control": control if is_lane else None,
                "priority": 5, "weight": 1, "received": None, "dropped": None}

    keys = "router", "in_adapter", "in_hop", "out_adapter", "out_hop"
    return {"name": name, "hops": [{**dict(zip(keys, h)), **buffers(*h[1:3])} for h in hops]}


def tunnel(kind, src, dst, route, *paths, details=None):
    return {"kind": kind, "src": src, "dst": dst, "route": route, "details": details, "paths": list(paths)}


DISPLAY = tunnel(
    "DisplayPort", "0-0:5", "0-1:11", ["0-0", "0-1"],
    path("Video", ("0-0", 5, 9, 1, 9), ("0-1", 1, 9, 11, 9), control="none"),
    path("AUX TX", ("0-0", 5, 8, 1, 10), ("0-1", 1, 10, 11, 8)),
    path("AUX RX", ("0-1", 11, 8, 1, 12), ("0-0", 1, 12, 5, 8)),
    details={"link_rate": 8100, "lanes": 4})
# Through all the routers to the other host.
STREAM = tunnel(
    "DMA", "0-0:7", "0-701:7", ["0-0", "0-1", "0-701", "0-70701"],
    path("DMA TX", ("0-0", 7, 1, 1, 13), ("0-1", 1, 13, 7, 14), ("0-701", 1, 14, 7, 15), control="shared"),
    path("DMA RX", ("0-701", 7, 16, 1, 17), ("0-1", 7, 17, 1, 18), ("0-0", 1, 18, 7, 2)))
# Between two other hosts, and only in one direction.
FORWARDED = tunnel("DMA", "0-0:3", "0-0:1", ["0-3", "0-0", "0-1"], path("DMA TX", ("0-0", 3, 19, 1, 20)))
BROKEN = tunnel(
    "PCIe", "0-0:9", "0-1:10", ["0-0", "0-1"],
    path("PCIe Down", ("0-0", 9, 8, 1, 21), ("0-1", 1, 22, 10, 8)),
    path("PCIe Up", ("0-1", 10, 8, 1, 23), ("0-0", 1, 23, 9, 8)))
# Only the event has been seen.
NEW = tunnel("USB3 Gen X", "0-0:12", "0-1:20", ["0-0", "0-1"])
TUNNELS = [DISPLAY, STREAM, FORWARDED, BROKEN, NEW]
EVIL = "</script><b id=evil>&amp;\"'"


def pci(name, number, parent=None, driver=None, **values):
    return {"id": name, "parent": parent, "class": number, "vendor_id": 0x8086, "device_id": 1, "driver": driver,
            "usb4": None, **values}


def usb(number, parent, **values):
    return {"id": number, "parent": parent, "root": False, "vendor_id": 1, "device_id": 2, "vendor": "Maker",
            "name": "Stick", "drivers": ["usb-storage"], "usb4": None, **values}


BUSES = {
    "boot": "x",
    "pci": [
        pci("0000:00:00.0", 0x060000),
        pci("0000:00:07.0", 0x060400, driver="pcieport", usb4="0000:00:0d.2"),
        pci("0000:00:0d.2", 0x0c0340, driver="thunderbolt"),
        pci("0000:00:14.0", 0x0c0330, driver="xhci_hcd"),
        pci("0000:01:00.0", 0x060400, "0000:00:07.0", "pcieport"),
        pci("0000:02:00.0", 0x010802, "0000:01:00.0"),
    ],
    "usb": [
        usb("usb1", "0000:00:14.0", root=True, drivers=["hub"]),
        usb("1-1", "usb1", name="Hub", drivers=["hub"], usb4="0000:00:0d.2"),
        usb("1-1.2", "1-1", name=EVIL),
        usb("1-2", "usb1", drivers=[]),
    ],
}


def earlier(tunnel):
    names = "router", "in_adapter", "in_hop", "out_adapter", "out_hop"
    return {**tunnel, "paths": [{**p, "hops": [{n: h[n] for n in names} for h in p["hops"]]}
                                for p in tunnel["paths"]]}


def host(tunnels):
    return {
        "name": "alpha", "complete": True, "kernel": "7.4.0", "build": "#1", "time": 1, "errors": [], "tunnels": tunnels, "buses": BUSES,
        "hibernation": {"possible": True, "details": "swap on sda2 (4 GB)"},
        "displays": [{"card": "card0", "connector": "DP-1", "monitor": EVIL, "mode": "1920x1080@60"},
                     {"card": "card0", "connector": "DP-2", "monitor": None, "mode": None}],
        "nodes": [
            node(0, "Desktop", ports=[port(1, route=1), port(3, route=3)],
                 adapters=[(1, "Lane 0"), (5, "DisplayPort IN"), (7, "Host Interface"), (9, "PCIe Down")]),
            node(1, "Dock", "0-0", 1, [port(1, True), port(7, route=0x701)], [(11, "DisplayPort OUT")]),
            node(0x701, EVIL, "0-1", 7, [port(1, True), port(7, route=0x70701)]),
            node(0x70701, "beta", "0-701", 7, kind="xdomain"),
            node(3, "gamma", "0-0", 3, kind="xdomain"),
        ],
    }


def problem(message):
    return {"severity": "warning", "message": message, "domain": 0, "route": 0, "adapter": None, "retimer": None,
            "timestamp": None, "reference": None, "drom": None, "host": "alpha", "node": "0-0", "time": None}


def create_page(tunnels):
    data = lab.combine([host(tunnels)])
    data["log"] = [{"host": "alpha", "time": 1, "timestamp": 1, "level": 6, "text": "hello from the kernel"}]
    data["checks"] = [{"host": "alpha", "findings": [problem("something is wrong"), {**problem("wrong entry"), "drom": 120}], "skipped": [], "trace": None,
                       "rules": {"routers": 2, "skipped": 0, "rules": [
                           {"rule": "It works", "section": "1.2", "target": "router", "checked": 2, "failed": n, "problems": []}
                           for n in (0, 1)]}}]
    data["registers"] = [{"host": "alpha", "device": "0-0", "uuid": host([])["nodes"][0]["uuid"], "adapter": 5,
                          "space": "path", "retimer": None, "time": 1, "registers": []}]
    data["registers"].append({**data["registers"][0], "adapter": 0, "space": "drom", "registers": [
        {"offset": i, "name": f"Entry {i}", "place": None, "values": [3, 0x10, 1], "fields": []} for i in range(0, 200, 3)]})
    data["names"] = {**names.find(data["hosts"]), "pci": {"8086:0001": ["Intel", "Thing"]}}
    return page.render(data).replace("<head>", ERRORS, 1)


def create_report():
    data = lab.combine([{**host(TUNNELS), "online": True, "last_seen": 0}])
    run = {"id": 3, "time": 5, "end": 8, "test": "reset", "who": "user", "title": "Test reset of alpha", "link": {},
           "hosts": ["alpha"], "settings": {}, "outcome": "failed", "reason": "it is gone", "summary": "1 of 2",
           "results": {"kernels": {"alpha": "7.4.0"}, "failures": [], "kernel": [], "values": [
               *({"label": "Time", "unit": "s", "time": 6, "value": v} for v in (2.5, 3)),
               {"label": "Speed", "unit": "Gb/s", "time": 6, "value": 9}], "spec": {"skipped": 0, "untraced": {}, "rules": [
                   {"rule": f"Rule {i}", "section": "1.2", "target": "router", "checked": 1, "failed": 0, "problems": []}
                   for i in range(40)]}}}
    packet = {"time": 7, "sent": True, "type": "Read Request", "dropped": False, "domain": 0, "route": "0",
              "adapter": None, "space": "Router", "offset": 4, "name": "ROUTER_CS_4", "task": "x", "registers": []}
    data.update({
        "past": 8, "report": {"title": run["title"], "since": 1, "log_since": None, "test": True},
        "log": [{"host": "alpha", "time": 7, "timestamp": 7, "level": 4, "text": "it went away"}],
        "checks": [{"host": "alpha", "findings": [problem("something is wrong")], "skipped": [], "trace": 1, "rules": None}],
        "registers": [], "runs": [run], "tests": [],
        "traces": [{"host": "alpha", "time": 7, "entries": [packet], "registers": [], "lost": 0}],
        "history": [{"id": 1, "time": 7, "host": "alpha", "action": "removed", "what": "Dock", "details": ""}],
    })
    return page.render(data).replace("<head>", ERRORS, 1)


@unittest.skipUnless(shutil.which("geckodriver") and shutil.which("firefox"), "needs Firefox and geckodriver")
class Page(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        lab.check_host(host(TUNNELS))  # This is what the agents send
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.asked = []
        cls.server.pages = {"/": create_page(TUNNELS), "/report": create_report(), "/empty": create_page([]),
                            "/earlier": create_page([earlier(t) for t in TUNNELS])}
        cls.addClassCleanup(cls.server.server_close)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.server.shutdown)
        cls.browser = start_browser()
        cls.addClassCleanup(cls.browser.close)

    def open(self, name="/", **size):
        address = f"http://127.0.0.1:{self.server.server_address[1]}"
        # Nothing is remembered from the previous test.
        self.browser.open(f"{address}/nothing", **size)
        self.browser.run("sessionStorage.clear(); localStorage.clear()")
        self.browser.open(address + name, **size)
        self.click("#tab-tunnels")
        self.addCleanup(lambda: self.assertEqual(self.browser.run("return window.failures"), []))

    def click(self, selector, at=0):
        self.browser.run("""document.querySelectorAll(arguments[0])[arguments[1]]
            .dispatchEvent(new MouseEvent("click", {bubbles: true}))""", selector, at)
        self.browser.drawn()

    def texts(self, selector):
        return self.browser.run(
            "return [...document.querySelectorAll(arguments[0])].map(e => e.textContent)", selector)

    def drawings(self):
        """Returns what is in each drawing: the routers, the adapters, and HopIDs of each path."""
        return self.browser.run("""
            const texts = (e, what) => [...e.querySelectorAll(what)].map(t => t.textContent);
            return [...document.querySelectorAll("#tunnels .paths svg")].map(s => {
              const rows = new Map();
              for (const t of s.querySelectorAll("text.label")) {
                const y = t.getAttribute("y");
                rows.set(y, [...(rows.get(y) || []), t.textContent.replace("HopID ", "")]);
              }
              return {routers: texts(s, "g:not(.adapter) > text.minor"), adapters: texts(s, ".adapter text"),
                      hops: [...rows.values()], wrong: texts(s, "text.wrong"),
                      ends: s.querySelectorAll(".end").length, peers: s.querySelectorAll(".peer").length};
            });""")

    def test_topology(self):
        self.open()
        names = self.texts("#map .node text.name")
        self.assertEqual(sorted(n for n in names if "script" not in n), ["Desktop", "Dock", "beta", "gamma"])
        self.assertEqual(len(names), 5)
        self.assertEqual(len(self.texts("#map .edge")), 4)
        # Names of the devices are never part of the page.
        self.assertEqual(self.texts("#evil"), [])

    def test_host_links(self):
        """Speed of the link between the hosts must not be outside of the map."""
        def connected(name, number, peer, hub):
            uuid = "{:08x}-0000-0000-0000-00000000000f".format
            nodes = [{**node(0, name, ports=[port(1), port(3)]), "uuid": uuid(number)}]
            if hub:
                nodes += [node(1, "Hub", "0-0", 1, [port(1, True), port(3)]), node(0x301, "peer", "0-1", 3, kind="xdomain")]
            else:
                nodes += [node(3, "peer", "0-0", 3, kind="xdomain")]
            nodes[-1]["uuid"] = uuid(peer)
            return {**host([]), "name": name, "nodes": nodes}

        for hubs in (False, False), (True, False), (False, True), (True, True):
            with self.subTest(hubs=hubs):
                data = lab.combine([connected("alpha", 1, 2, hubs[0]), connected("beta", 2, 1, hubs[1])])
                self.assertEqual(len(data["connections"]), 1)
                data |= {"log": [], "checks": [], "registers": [], "names": names.find(data["hosts"])}
                self.server.pages["/hosts"] = page.render(data).replace("<head>", ERRORS, 1)
                self.open("/hosts")
                labels = self.browser.run("""
                    const map = document.querySelector("#map svg[aria-label=Topology]");
                    const { width, height } = map.viewBox.baseVal;
                    return [...map.querySelectorAll("text.label")].map(e => {
                      const box = e.getBBox();
                      return box.width > 0 && box.x >= 0 && box.y >= 0 &&
                             box.x + box.width <= width && box.y + box.height <= height;
                    });""")
                self.assertEqual(labels, [True] * (sum(hubs) + 1))

    def test_many_hosts(self):
        """Only one of the hosts and what is connected to it can be shown."""
        def create(count):
            hosts = []
            for n in range(1, count + 1):
                nodes = [{**node(0, f"router{n}", ports=[port(1)]), "uuid": f"{n:036}"}]
                if n < 3:
                    nodes.append({**node(1, "peer", "0-0", 1, kind="xdomain"), "uuid": f"{3 - n:036}"})
                hosts.append({**host([]), "name": f"host{n:02}", "nodes": nodes, "online": n != 4, "last_seen": 0})
            data = lab.combine(hosts)
            checks = [{"host": f"host{n:02}", "findings": [{**problem("wrong"), "host": f"host{n:02}"}], "skipped": [],
                       "trace": None, "rules": None} for n in (2, 5)]
            data |= {"sequence": "x-1", "log": [], "checks": checks, "registers": [], "names": names.find(data["hosts"])}
            self.server.pages["/many"] = page.render(data).replace("<head>", ERRORS, 1)
            self.open("/many")
            return self.browser.run("return !document.getElementById('hostlist').hidden")

        def choose(at, summary):
            self.browser.run("document.querySelectorAll('#hostlist button')[arguments[0]].click()", at)
            for _ in range(100):  # The page is loaded again
                with contextlib.suppress(OSError):
                    if (self.texts("#summary") or [""])[0].startswith(summary):
                        break
                time.sleep(0.05)
            self.browser.drawn()
            self.assertTrue(self.texts("#summary")[0].startswith(summary), self.texts("#summary"))

        self.assertFalse(create(3))
        self.assertTrue(create(4))
        self.assertEqual(self.texts("#hostlist input"), [])
        self.assertTrue(create(13))
        self.assertEqual(self.texts("#hostlist button")[:6], ["All 13", "host01", "host021", "host03", "host04", "host051"])
        self.assertEqual(self.texts("#hostlist .offline"), ["host04"])
        self.assertEqual(self.texts("#tab-problems"), ["Problems (2)"])
        choose(1, "2 of 13 hosts")
        self.assertEqual(self.texts("#hostlist [aria-pressed=true]"), ["host01"])
        self.assertEqual(self.texts("#details h2"), ["host01"])
        self.assertEqual(len(self.texts("#map .hostbox")), 2)
        self.assertEqual(self.texts("#tab-problems"), ["Problems (1)"])
        self.assertEqual(len(self.texts("#hostlist button")), 14)
        choose(3, "1 of 13 hosts")
        self.assertEqual(self.texts("#tab-problems"), ["Problems (0)"])
        choose(0, "13 hosts")
        self.browser.run("""const find = document.querySelector("#hostlist input");
            find.value = "HOST1"; find.dispatchEvent(new Event("input"))""")
        self.assertEqual(self.texts("#hostlist button:not([hidden])"), ["All 13", "host10", "host11", "host12", "host13"])
        self.open()  # The live one asks for changes all the time
        self.server.asked.clear()

    def test_reload(self):
        """The host and the filter of the log are the same after the live page is loaded again."""
        data = lab.combine([{**host(TUNNELS), "online": True, "last_seen": 0, "expected": None,
                             "state": {"id": 1, "time": 1, "reason": "change"}}])
        data |= {"sequence": "x-1", "log": [], "checks": [], "registers": [], "names": names.find(data["hosts"])}
        self.server.pages["/live"] = page.render(data).replace("<head>", ERRORS, 1)
        self.open("/live")
        self.assertFalse(any("/api/runs" in path for path in self.server.asked))  # Only when they are shown
        self.browser.run("""addEventListener("pagehide", () => {
            sessionStorage.removeItem("opened");
            sessionStorage.setItem("log", JSON.stringify({ hosts: ["alpha"], level: "4", text: "usb", time: 5 }));
        })""")
        self.browser.reload()
        self.browser.drawn()
        self.assertEqual(self.texts("#details h2"), ["alpha"])
        self.assertEqual(self.browser.run("return document.getElementById('log-text').value"), "usb")
        self.click("#tab-tests")
        self.assertTrue(any("/api/runs" in path for path in self.server.asked))
        self.open()  # The live one asks for changes all the time
        self.server.asked.clear()

    def test_compare_to_passed(self):
        """What is different from when the test passed is asked only when it is opened."""
        data = lab.combine([{**host(TUNNELS), "online": True, "last_seen": 0}])
        data |= {"sequence": "x-1", "log": [], "checks": [], "registers": [], "names": names.find(data["hosts"])}
        self.server.pages["/live"] = page.render(data).replace("<head>", ERRORS, 1)
        states = {"before": {"id": 3, "time": 1}, "after": {"id": 5, "time": 9}}
        self.server.pages["/api/runs?id=7"] = json.dumps({
            "id": 7, "time": 8, "end": 9, "test": "suspend", "who": "me", "title": "Test suspend of alpha", "link": None,
            "hosts": ["alpha"], "settings": {}, "outcome": "failed", "reason": "no", "summary": "",
            "results": {"failures": [], "kernel": [], "drops": 0, "values": [], "kernels": {}, "builds": {}},
            "compare": [{"host": "alpha", **states}]})
        compare = "/api/compare?before=3&after=5"
        self.server.pages[compare] = json.dumps({"added": [], "removed": [], "hidden": 0, "registers": [{
            "device": "0-0", "adapter": 1, "retimer": None, "space": "config", "offset": 1, "name": "LANE_ADP_CS_1",
            "place": None, "before": [1], "after": [2], "fields": []}]})
        self.addCleanup(self.server.pages.pop, compare)
        self.addCleanup(self.server.pages.pop, "/api/runs?id=7")
        self.open("/live")
        self.browser.run("openRun(7)")
        self.wait_for("#change-margins details")
        self.assertIn("What is different in alpha from when this passed", self.texts("#change-margins summary")[0])
        self.assertNotIn(compare, self.server.asked)
        self.browser.run("document.querySelector('#change-margins details').open = true")
        self.wait_for("#change-margins details table")
        self.assertIn(compare, self.server.asked)
        self.assertEqual(self.texts("#change-margins details tbody td")[:1], ["LANE_ADP_CS_1"])
        self.open()  # The live one asks for changes all the time

    def test_room_for_tunnels(self):
        """Nothing is on top of a link or a tunnel of another link, and the links do not cross without a reason."""
        def connected(name, peer, tunnels):
            ids = [hashlib.sha256(f"{n}{i}".encode()).hexdigest()[:36] for n in (name, peer) for i in range(2)]
            routers = [{**node(0, "Router", ports=[port(1, route=1)]), "id": f"{d}-0", "domain": d, "uuid": ids[d]} for d in range(2)]
            peers = [{**node(1, peer, f"{d}-0", 1, kind="xdomain"), "id": f"{d}-1", "domain": d, "uuid": ids[2 + d]} for d in range(2)]
            return {**host([{"kind": "DMA", "src": f"{d}-0:{i}", "dst": f"{d}-0:1", "route": [f"{d}-0", f"{d}-1"], "paths": [],
                             "details": None} for d in range(2) for i in range(tunnels)]), "name": name, "nodes": [*routers, *peers]}

        data = lab.combine([connected("alpha", "beta", 3), connected("beta", "alpha", 0)])
        self.assertEqual(len(data["connections"]), 2)
        self.server.pages["/room"] = page.render(data).replace("<head>", ERRORS, 1)
        self.open("/room")
        vertical = self.browser.run("""return [...document.querySelectorAll("#map .edge .hit, #map .tunnel")].map(e => {
            const p = e.getAttribute("d").slice(1).split("L").map(q => q.split(" ").map(Number));
            return [e.classList.contains("hit"), p.find((q, i) => i && q[0] === p[i - 1][0])[0]]; })""")
        places = sorted((x, is_link) for is_link, x in vertical)
        self.assertEqual([is_link for _, is_link in places], [False] * 3 + [True] + [False] * 3 + [True])
        self.assertGreaterEqual(min(b[0] - a[0] for a, b in zip(places, places[1:])), 5)

        hub = node(1, "Hub", "0-0", 1, ports=[port(1, upstream=True), port(3), port(5, route=0x501), port(7, route=0x701)])
        peers = [{**node(route, "Peer", "0-1", adapter, kind="xdomain"), "uuid": str(adapter)} for adapter, route in ((5, 0x501), (7, 0x701))]
        tunnels = [{"kind": "DMA", "src": f"0-0:{i}", "dst": f"0-1:{r // 256}", "route": ["0-1", f"0-{r:x}"], "paths": [], "details": None}
                   for r in (0x501, 0x701) for i in range(4)]
        data = lab.combine([{**host(tunnels), "nodes": [node(0, "Router", ports=[port(1, route=1)]), hub, *peers]}])
        self.server.pages["/room"] = page.render(data).replace("<head>", ERRORS, 1)
        self.open("/room")
        starts = sorted(self.browser.run("""return [...document.querySelectorAll("#map .edge .hit, #map .tunnel")].map(e =>
            e.getAttribute("d").slice(1).split("L")[0].split(" ").map(Number)).filter(([x]) => x > 300).map(([, y]) => y)"""))
        self.assertEqual(len(starts), 10)
        self.assertGreaterEqual(min(b - a for a, b in zip(starts, starts[1:])), 5)

    def test_linkups_days(self):
        """The time is selected next to the views, and only when it is used."""
        data = lab.combine([{**host(TUNNELS), "online": True, "last_seen": 0}])
        data |= {"sequence": "x-1", "log": [], "checks": [], "registers": [], "names": names.find(data["hosts"])}
        link = {"host": "alpha", "device": "0-0", "adapter": 1, "name": "Hub", "title": "Hub", "cable": None, "times": 1, "slower": 0,
                "speeds": [], "dropped": 0, "reset": None, "connect": None, "last": 5, "latest": []}
        pages = {"/live": page.render(data).replace("<head>", ERRORS, 1), "/api/runs": "[]", "/api/kernels": json.dumps({"kernels": [], "tests": []}),
                 "/api/linkups?days=": json.dumps([link]), "/api/linkups?days=7": json.dumps([{**link, "name": "Dock"}])}
        self.server.pages.update(pages)
        for path in pages:
            self.addCleanup(self.server.pages.pop, path)
        self.open("/live")
        self.click("#tab-tests")
        self.wait_for("#tests-bar:not([hidden]) button")
        shown = "return document.getElementById('linkups-days').offsetWidth > 0"
        self.assertFalse(self.browser.run(shown))
        self.click("#show-linkups")
        self.wait_for("#linkup-list td")
        self.assertTrue(self.browser.run(shown))
        self.assertEqual(self.texts("#linkup-list td")[1], "Hub")
        self.browser.run("""const days = document.getElementById("linkups-days");
            days.value = "7"; days.dispatchEvent(new Event("change"))""")
        for _ in range(100):
            if self.texts("#linkup-list td")[1:2] == ["Dock"]:
                break
            self.browser.drawn()
        self.assertEqual(self.texts("#linkup-list td")[1], "Dock")
        self.click("#show-kernels")
        self.assertFalse(self.browser.run(shown))
        self.open()  # The live one asks for changes all the time
        self.server.asked.clear()

    def wait_for(self, selector):
        for _ in range(100):
            if self.texts(selector):
                return
            self.browser.drawn()
        self.fail(f"{selector} is not shown")

    def test_compare_ends(self):
        """Registers of both ends of a link next to each other."""
        def register(name, **fields):
            return {"offset": 0, "name": name, "place": None, "values": [0x1234],
                    "fields": [{"name": n.replace("_", " "), "value": v, "text": None} for n, v in fields.items()]}

        hosts = []
        for name, number, peer in (("alpha", 1, 2), ("beta", 2, 1)):
            nodes = [{**node(0, name, ports=[port(1)]), "uuid": f"{number:036}"},
                     {**node(1, "peer", "0-0", 1, kind="xdomain"), "uuid": f"{peer:036}"}]
            hosts.append({**host([]), "name": name, "nodes": nodes, "online": True, "readable": True, "last_seen": 0})
        self.server.registers = {
            ("alpha", "config"): [register("LANE_ADP_CS_1", Capability_ID=1, Target_Link_Speed=12, Current_Link_Speed=8, Lane_Disable=0),
                                  register("ADP_CS_0", Something=1)],
            ("beta", "config"): [register("LANE_ADP_CS_1", Capability_ID=2, Target_Link_Speed=12, Current_Link_Speed=8, Lane_Disable=0)],
            ("alpha", "sideband"): [register("Link Configuration", Gen_3_Support=0, Bonding_Support=1), register("Gen 4 TxFFE")],
            ("beta", "sideband"): [register("Link Configuration", Gen_3_Support=1, Bonding_Support=1), register("Gen 4 TxFFE")],
        }

        def compare(everything=False):
            data = lab.combine(hosts)
            data["sequence"] = "x-1"
            self.server.pages["/live"] = page.render(data).replace("<head>", ERRORS, 1)
            self.open("/live")
            self.click("#map .edge")
            self.click("#details .actions button[aria-label^='Compare ends']")
            for _ in range(50):
                if self.texts("#change-margins table"):
                    break
                self.browser.drawn()
            if everything:
                self.click("#change-form input")
            return self.browser.run("""return [...document.querySelectorAll("#change-margins tr")].map(
                tr => [...tr.cells].map(c => c.textContent).join("|") + (tr.classList.contains("differs") ? "!" : ""))""")

        self.assertEqual(compare(), [
            "Register|alpha 0-0 port 1|beta 0-0 port 1",
            "LANE_ADP_CS_1", "Target Link Speed|0xc Gen 2, Gen 3|0xc Gen 2, Gen 3", "Current Link Speed|0x8 Gen 2|0x8 Gen 2",
            "Link Configuration", "Gen 3 Support|0x0|0x1!"])
        rows = compare(everything=True)
        self.assertIn("Lane Disable|0x0|0x0", rows)
        self.assertIn("Bonding Support|0x1|0x1", rows)
        self.assertNotIn("ADP_CS_0", rows)
        # The other end is still shown.
        del self.server.registers["beta", "sideband"]
        rows = compare()
        self.assertEqual(self.texts("#change-margins .bad"), ["Could not read beta 0-0 port 1, Sideband: no answer"])
        self.assertEqual(rows[-1], "Gen 3 Support|0x0|not known")
        # Not from an earlier moment, or if one of the hosts is not there.
        hosts[1]["online"] = False
        data = {**lab.combine(hosts), "sequence": "x-1"}
        self.server.pages["/live"] = page.render(data).replace("<head>", ERRORS, 1)
        self.open("/live")
        self.click("#map .edge")
        self.assertFalse([t for t in self.texts("#details .actions span") if "both ends" in t])
        self.open()  # The live one asks for changes all the time
        self.server.asked.clear()

    def test_buses(self):
        self.open()
        self.click("#tab-buses")

        def rows():
            return [r.split("|") for r in self.browser.run("""
                return [...document.querySelectorAll("#buses tbody tr")].map(tr => [tr.className,
                  tr.cells[0].style.getPropertyValue("--depth"), ...[...tr.cells].map(c => c.textContent)].join("|"))""")]

        def show(what, text=""):
            self.browser.run("""
                const [what, text] = [document.getElementById("buses-show"), document.getElementById("buses-text")];
                what.value = arguments[0]; text.value = arguments[1]; what.dispatchEvent(new Event("change"));""", what, text)
            return [(r[4], r[0]) for r in rows()]

        found = {r[4]: r for r in rows()}
        # Each of them is after the one that it is connected to.
        self.assertEqual(list(found), ["0000:00:00.0", "0000:00:07.0", "0000:01:00.0", "0000:02:00.0", "0000:00:0d.2",
                                       "0000:00:14.0", "usb1", "1-1", "1-1.2", "1-2"])
        self.assertEqual(found["0000:02:00.0"], ["", "1", "NVMe controller · Intel Thing", " USB4", "0000:02:00.0",
                                                 "8086:0001", "–"])
        self.assertEqual(found["usb1"][2:], ["USB root hub", "", "usb1", "0001:0002", "hub"])
        self.assertEqual(found["1-2"][2:], ["Maker Stick", "", "1-2", "0001:0002", "–"])
        self.assertEqual(found["1-1.2"][2:4], [f"Maker {EVIL}", " USB4"])
        self.assertEqual(show("usb4"), [("0000:00:07.0", ""), ("0000:01:00.0", ""), ("0000:02:00.0", ""),
                                        ("usb1", "around"), ("1-1", ""), ("1-1.2", "")])
        self.assertEqual(show("driverless"), [("0000:00:07.0", "around"), ("0000:01:00.0", "around"), ("0000:02:00.0", ""),
                                              ("usb1", "around"), ("1-2", "")])
        self.assertEqual(show("", "usb-storage"), [("usb1", "around"), ("1-1", "around"), ("1-1.2", "")])
        self.assertEqual(show("", "nothing like this"), [])
        self.assertEqual(self.texts("#buses"), ["No devices"])
        show("", "nvme")
        self.click("#buses tbody tr", 2)
        self.assertEqual(self.texts("#buses .selected td.num")[1], "0000:02:00.0")
        self.assertIn("controller 0000:00:0d.2", self.texts("#details dd"))

    def test_tabs(self):
        self.open()
        self.click("#map .hostbox")  # The log is of what is selected
        tabs = self.browser.run("return [...document.querySelectorAll('#tabs button')].filter(b => !b.hidden)"
                                ".map(b => [b.id, b.getAttribute('aria-controls')])")
        self.assertEqual([pane for _, pane in tabs], ["problems", "tunnels", "links", "counters", "registers", "buses", "log"])
        for tab, pane in tabs:
            with self.subTest(tab=tab):
                self.click(f"#{tab}")
                self.assertEqual(self.browser.run("return [...document.querySelectorAll('.pane')]"
                                                  ".filter(p => p.offsetHeight).map(p => p.id)"), [pane])
        self.assertIn("something is wrong", self.texts("#problems")[0])
        self.assertIn("hello from the kernel", self.texts("#log")[0])

    def test_report(self):
        """Everything works without the collector."""
        self.open("/report")
        self.assertIn("Report of test reset of alpha", self.texts("#past-text")[0])
        self.assertEqual(self.browser.run("return [...document.querySelectorAll('#past button')]"
                                          ".filter(b => b.offsetHeight).length"), 0)
        self.click("#map .hostbox")
        self.assertEqual(self.browser.run("return [...document.querySelectorAll('#details button')]"
                                          ".map(b => b.textContent)"), [])
        for tab, text in (("log", "it went away"), ("history", "Dock"), ("trace", "ROUTER_CS_4"), ("tests", "it is gone"),
                          ("problems", "something is wrong")):
            with self.subTest(tab=tab):
                self.click(f"#tab-{tab}")
                self.assertIn(text, self.texts(f"#{tab}")[0])
        self.click("#tab-tests")
        self.assertEqual(self.texts("#runs .mark.failed"), ["✗"])
        self.click("#tests tbody tr")
        self.assertIn("Test reset of alpha", self.texts("#change-title"))
        self.assertIn("it is gone", self.texts("#change-status")[0])
        self.assertEqual(self.texts("#change-form button"), [])
        # There is no chart of the one that was measured only once.
        self.assertEqual(self.texts("#change-margins .charts p"), ["Time, s"])
        self.assertEqual(self.texts("#run-values td:first-child"), ["Time", "Speed"])
        # The title and the button are there even if the rest needs to be scrolled.
        for top in (0, 100000):
            self.assertEqual(self.browser.run("""
                const dialog = document.getElementById("change"), box = dialog.getBoundingClientRect();
                dialog.scrollTop = arguments[0];
                return [dialog.scrollHeight > dialog.clientHeight, ...["change-title", "change-cancel"].map(id => {
                    const e = document.getElementById(id).getBoundingClientRect();
                    return e.top >= box.top && e.bottom <= box.bottom;
                })]""", top), [True, True, True])
        # The log is what an event opens.
        self.click("#change-cancel")
        self.click("#tab-history")
        self.click("#history tbody tr")
        self.assertIn("it went away", self.texts("#log")[0])
        self.assertEqual(self.server.asked, [])

    def bandwidth(self, *tunnels, lanes=(2, 2)):
        """Shows links that have these tunnels. Returns the texts, and types and sizes of the parts."""
        alpha = host(list(tunnels))
        for n in alpha["nodes"][1:]:
            n["link"] = {"mode": "usb4", "rx_speed": 20, "rx_lanes": lanes[0], "tx_speed": 20, "tx_lanes": lanes[1]}
        lab.check_host(alpha)
        self.server.pages["/bandwidth"] = page.render(lab.combine([alpha])).replace("<head>", ERRORS, 1)
        self.open("/bandwidth")
        return self.browser.run("""return [...document.querySelectorAll("#bandwidth .bandwidth")].map(b => [
            b.querySelector("button").textContent, [...b.querySelectorAll(".way > span:last-child, p")].map(e => e.textContent),
            [...b.querySelectorAll(".way")].map(w => [...w.querySelectorAll(".part")].map(p =>
              [p.className.replace(/part |kind-| of-tunnel/g, ""), Math.round(parseFloat(p.style.width))]))])""")

    @staticmethod
    def tunnel(kind, *route, **details):
        return {"kind": kind, "src": f"{route[0]}:5", "dst": f"{route[-1]}:11", "route": list(route), "paths": [], "details": details}

    def test_bandwidth(self):
        first = self.tunnel("DisplayPort", "0-0", "0-1", group=1, estimated=30750, allocated=16000, requested=16000)
        second = self.tunnel("DisplayPort", "0-0", "0-1", "0-701", group=1, estimated=18500, allocated=3750, requested=3750)
        usb3 = self.tunnel("USB3 Gen X", "0-0", "0-1", allocated_up=18000, allocated_down=16252)
        self.assertEqual(self.bandwidth(first, second, usb3), [
            ["alpha 0-0 port 1 – 0-1", ["36 of 36 Gb/s", "18 of 36 Gb/s"],
             [[["dp", 40], ["dp", 9], ["usb3", 41], ["guard", 10]], [["usb3", 45], ["free", 45], ["guard", 10]]]],
            ["alpha 0-1 port 7 – 0-701", ["3.75 of 36 Gb/s", "0 of 36 Gb/s"],
             [[["dp", 9], ["free", 81], ["guard", 10]], [["free", 90], ["guard", 10]]]]])
        self.click("#bandwidth button")
        self.assertIn("0-1", self.texts("#details")[0])
        self.assertEqual(self.texts("#tunnels tbody td:last-child")[-1], " 16252  18000 Mb/s")
        self.assertEqual(self.browser.run("return [...document.querySelectorAll('#tunnels table .arrow')].map(e => e.ariaLabel)"), ["Down", "Up"])
        # The tunnel is marked on each of its links, and can be selected from there too.
        marked = """return [...document.querySelectorAll("#bandwidth .selected")].map(e => e.title)"""
        self.assertEqual(self.browser.run(marked), [])
        self.browser.run("document.querySelectorAll('#tunnels tbody tr[tabindex]')[1].click()")
        self.assertEqual(self.browser.run(marked), ["DisplayPort 0-0:5 → 0-701:11: 3.75 Gb/s"] * 2)
        self.click("#bandwidth .kind-usb3")
        self.assertEqual(self.browser.run(marked), [f"USB3 Gen X 0-0:5 → 0-1:11: {n} Gb/s" for n in ("16.25", "18")])
        self.assertIn("USB3 Gen X", self.texts("#details")[0])
        # The guard band is used too.
        ((_, texts, (down, _)),) = self.bandwidth(first, usb3, {**first, "src": "0-0:6"})
        self.assertEqual(texts[0], "48.25 of 36 Gb/s, 12.25 too much")
        self.assertEqual(sorted(down), [["dp", 33], ["dp", 33], ["usb3", 34]])

    def test_bandwidth_of_drivers(self):
        """The graphics driver must not ask for more than is available."""
        more = self.tunnel("DisplayPort", "0-0", "0-1", group=1, estimated=20000, allocated=16000, requested=24000)
        ((_, texts, _),) = self.bandwidth(more)
        self.assertEqual(texts[-1], "The graphics driver asks for 24 Gb/s for 0-0:5 → 0-1:11, but only 20 Gb/s is available")
        # Without the allocation mode this is what the link of the monitor can have. The GPU can be in the device too.
        plain = self.tunnel("DisplayPort", "0-1", "0-0", link_rate=8100, lanes=4)
        ((_, texts, _),) = self.bandwidth(plain, lanes=(1, 3))
        self.assertEqual(texts, ["0 of 18 Gb/s", "25.92 of 54 Gb/s"])
        # Nothing is known about these.
        self.assertEqual(self.bandwidth(self.tunnel("PCIe", "0-0", "0-1"), {**more, "details": "could not read"}), [])

    def test_expand(self):
        self.open()
        shown = """const b = document.getElementById("expand");
            return [b.ariaLabel, !!b.querySelector("path").getAttribute("d"), document.getElementById("map").offsetHeight > 0]"""
        self.assertEqual(self.browser.run(shown), ["Expand", True, True])
        self.click("#expand svg")
        self.assertEqual(self.browser.run(shown), ["Show topology", True, False])
        self.click("#expand svg")
        self.assertEqual(self.browser.run(shown), ["Expand", True, True])

    def test_no_tunnels(self):
        self.open("/empty")
        self.assertEqual(self.texts("#tunnels"), ["No tunnels"])

    def test_paths(self):
        self.open()
        display, stream, forwarded, broken = self.drawings()
        self.assertEqual(display, {
            "routers": ["0-0", "0-1"], "adapters": ["5", "1", "1", "11"],
            "hops": [["9", "9", "9"], ["8", "10", "8"], ["8", "12", "8"]], "wrong": [], "ends": 3, "peers": 0})
        self.assertEqual(stream, {
            "routers": ["0-0", "0-1", "0-701", "0-70701"], "adapters": ["7", "1", "1", "7", "1", "7"],
            "hops": [["1", "13", "14", "15"], ["2", "18", "17", "16"]], "wrong": [], "ends": 2, "peers": 1})
        self.assertEqual(forwarded, {
            "routers": ["0-3", "0-0", "0-1"], "adapters": ["3", "1"], "hops": [["19", "20"]], "wrong": [],
            "ends": 1, "peers": 2})
        self.assertEqual((broken["hops"], broken["wrong"]),
                         ([["8", "21 ≠ 22", "8"], ["8", "23", "8"]], ["21 ≠ 22"]))

    def credits(self):
        return self.browser.run("""
            return [...document.querySelectorAll("#tunnels .paths svg")].slice(0, 2).map(s =>
              [...s.querySelectorAll(":scope > text.minor")].map(t => t.textContent));""")

    def test_credits(self):
        self.open(width=1920)
        self.assertEqual(self.credits(), [
            ["no flow control", "10 credits", "12 credits"],
            ["13 shared", "14 shared", "18 credits", "17 credits", "16 credits"]])
        self.open(width=1280)
        self.assertEqual(self.credits(), [["no FC", "10", "12"], ["13", "14", "18", "17", "16"]])
        self.browser.run("document.querySelectorAll('#tunnels .paths')[1].querySelectorAll('.adapter')[2].focus()")
        self.assertEqual(self.texts("#tip > *"), [
            "Adapter 1 of 0-1", "TX in: HopID 13, 13 credits, shared flow control, priority 5, weight 1",
            "RX out: HopID 18", "Click to see the path registers"])

    def test_earlier_agent(self):
        """It does not tell about the credits."""
        self.open("/earlier")
        self.assertEqual(self.credits(), [[], []])
        self.assertEqual(self.drawings()[0]["hops"][0], ["9", "9", "9"])

    def test_hide_paths(self):
        self.open()
        heights = "return [...document.querySelectorAll('.paths')].map(e => e.offsetHeight > 0)"
        self.assertEqual(self.browser.run(heights), [True] * 4)
        self.click("#show-paths")
        self.assertEqual(self.browser.run(heights), [False] * 4)
        self.browser.reload()
        self.assertEqual(self.browser.run(heights), [False] * 4)

    def test_paths_fit(self):
        for width in 1280, 1500, 1920:
            with self.subTest(width=width):
                self.open(width=width)
                self.browser.drawn()
                size, needed = self.browser.run(
                    "const p = document.getElementById('tunnels'); return [p.clientWidth, p.scrollWidth]")
                self.assertGreater(size, 500)
                self.assertEqual(needed, size)
                # The names stay inside the boxes, and the HopIDs between them.
                self.assertEqual(self.browser.run("""
                    const bad = [];
                    for (const s of document.querySelectorAll("#tunnels .paths svg")) {
                      const boxes = [...s.querySelectorAll("rect.box")].map(b => b.getBoundingClientRect());
                      s.querySelectorAll("text.name").forEach((t, i) => {
                        if (t.getBoundingClientRect().right > boxes[i].right) bad.push(t.textContent);
                      });
                      for (const t of s.querySelectorAll("text.label")) {
                        const r = t.getBoundingClientRect();
                        if (boxes.some(b => r.right > b.left && r.left < b.right)) bad.push(t.textContent);
                      }
                    }
                    return bad;"""), [])

    def test_select_tunnel(self):
        self.open()
        self.click("#tunnels tbody tr")
        details = self.texts("#details dt"), self.texts("#details dd")
        found = dict(zip(*details))
        self.assertEqual((found["Link rate"], found["Lanes"]), ("8100 Mb/s", "4"))
        self.assertEqual(self.browser.run("return document.querySelectorAll('#map .tunnel.traced').length"), 1)

    def test_zoom(self):
        """The topology can be made larger and moved, and the routers can still be selected."""
        def act(*actions, key=None):
            kind = "wheel" if actions[0]["type"] == "scroll" else "pointer"
            sources = [{"type": kind, "id": kind, "actions": list(actions)}]
            if key:
                sources[0]["actions"] = [{"type": "pause"}, *actions, {"type": "pause"}]
                sources.append({"type": "key", "id": "key", "actions": [
                    {"type": "keyDown", "value": key}, *[{"type": "pause"}] * len(actions), {"type": "keyUp", "value": key}]})
            self.browser.call("POST", self.browser.session + "/actions", {"actions": sources})
            self.browser.drawn()

        def scroll(x, y, **keys):
            act({"type": "scroll", "x": x, "y": y, "deltaX": 0, "deltaY": -100}, **keys)

        def drag(start, end):
            move = {"type": "pointerMove", "duration": 0}
            act({**move, "x": start[0], "y": start[1]}, {"type": "pointerDown", "button": 0},
                {**move, "x": end[0], "y": end[1], "duration": 50}, {"type": "pointerUp", "button": 0})

        def sizes():
            return self.browser.run("""const map = document.getElementById("map");
                const r = map.querySelector("svg[aria-label=Topology]").getBoundingClientRect();
                return {width: r.width, left: map.scrollLeft, top: map.scrollTop, fits: map.scrollHeight <= map.clientHeight};""")

        def place(selector):
            return self.browser.run("""const r = document.querySelector(arguments[0]).getBoundingClientRect();
                return [Math.round(r.x + r.width / 2), Math.round(r.y + r.height / 2)];""", selector)

        router = "#map .node.router rect"
        self.open(height=700)
        normal = sizes()["width"]
        at = place(router)
        scroll(*at)
        self.assertEqual(sizes()["width"], normal)  # Only scrolls
        self.browser.run("document.getElementById('map').scrollTo(0, 0)")
        for _ in range(4):
            scroll(*at, key="\ue009")
        large = sizes()
        self.assertGreater(large["width"], 2 * normal)
        # The router is still there, unless it was so close to the edge that there is nothing to scroll.
        moved = place(router)
        self.assertLess(abs(moved[0] - at[0]), 150)
        self.browser.reload()
        self.browser.drawn()
        self.assertEqual(sizes()["width"], large["width"])

        self.browser.run("document.getElementById('map').scrollTo(150, 100)")
        box = self.browser.run("const r = document.getElementById('map').getBoundingClientRect(); return [r.x, r.y, r.width, r.height]")
        empty = self.browser.run("""const [x, y, w, h] = arguments[0], map = document.getElementById("map");
            for (let j = y + 60; j < y + h - 80; j += 5) for (let i = x + 60; i < x + w - 80; i += 5) {
              const e = document.elementFromPoint(i, j);
              if (e.closest("#map svg[aria-label=Topology]") && !e.closest("[role=button]")) return [Math.round(i), Math.round(j)];
            }""", box)
        self.assertTrue(empty)
        before = sizes()
        drag(empty, (empty[0] + 40, empty[1] + 30))
        after = sizes()
        self.assertEqual((before["left"] - after["left"], before["top"] - after["top"]), (40, 30))
        self.assertFalse(self.browser.run("return document.getElementById('map').classList.contains('moving')"))

        self.click("#zoom-fit")
        self.assertTrue(sizes()["fits"])
        self.assertEqual(self.browser.run("return document.getElementById('zoom-fit').getAttribute('aria-pressed')"), "true")
        x, y = place(router)
        drag((x, y), (x, y))  # The same as a click
        self.assertEqual(self.browser.run("return document.querySelector('#details h2 svg').getAttribute('class')"), "icon router")
        self.click("#zoom-fit")
        self.assertEqual(sizes()["width"], normal)
        self.click("#zoom-in")
        self.assertGreater(sizes()["width"], normal)
        self.click("#zoom-out")
        self.assertAlmostEqual(sizes()["width"], normal, delta=3)

    def test_waiting(self):
        """The buttons stay in the corner when something is told above the topology."""
        def show(hosts=(host(TUNNELS),), **values):
            data = lab.combine([{**h, "online": True, "last_seen": 0} for h in hosts])
            data |= {"sequence": "x-1", "log": [], "checks": [], "registers": [], "names": names.find(data["hosts"]), **values}
            self.server.pages["/live"] = page.render(data).replace("<head>", ERRORS, 1)
            self.open("/live")
            return self.browser.run("""const r = document.getElementById("zoom-fit").getBoundingClientRect();
                return r.height && r.top - document.getElementById("map").getBoundingClientRect().top;"""), self.texts("#map .awaited")

        top, shown = show()
        self.assertEqual(shown, [])
        self.assertGreater(top, 0)
        pending = {"host": "gamma", "id": "0123456789abcdef", "address": "192.0.2.1"}
        for values in {"awaited": ["beta"]}, {"pending": [pending]}:
            found, shown = show(**values)
            self.assertEqual((found, len(shown)), (top, 1))
        self.assertEqual(show([], awaited=["beta"])[0], 0)  # There is nothing to zoom
        self.open()  # The live one asks for changes all the time
        self.server.asked.clear()

    def test_icons(self):
        """The icon of the details tells what is selected."""
        icon = "return document.querySelector('#details h2 svg')?.getAttribute('class')"
        self.open()
        self.assertIsNone(self.browser.run(icon))
        for what, expected in (("#map .hostbox", "icon host"), ("#map .node.router", "icon router"),
                               ("#map .node.xdomain", "icon host"), ("#map .edge", "icon link"),
                               ("#tunnels tbody tr", "key")):
            self.click(what)
            self.assertEqual(self.browser.run(icon), expected)

    def test_status(self):
        """The color of the status tells if the agent is there."""
        for online, status, color in (True, "online", "good"), (False, "offline since", "bad"):
            data = lab.combine([{**host(TUNNELS), "online": online, "last_seen": 0}])
            data |= {"log": [], "checks": [], "registers": [], "names": names.find(data["hosts"])}
            self.server.pages["/status"] = page.render(data).replace("<head>", ERRORS, 1)
            self.open("/status")
            self.click("#map .hostbox")
            text, same = self.browser.run("""const e = document.querySelector("#details dd .dot");
                const other = document.createElement("i"); other.style.color = `var(--${arguments[0]})`;
                document.body.append(other);
                return [e.textContent, getComputedStyle(e).color === getComputedStyle(other).color];""", color)
            self.assertTrue(text.startswith(status) and same, text)

    def test_errors(self):
        """What the ports have dropped is in its own tab."""
        self.open()
        self.click("#tab-counters")
        self.assertEqual(self.texts("#counters tbody td"), ["0-0 port 1", "alpha", "0-0 port 1 – 0-1", "2", "421", "0"])
        self.click("#counters tbody tr")
        self.assertEqual(self.texts("#details h2"), ["Link"])
        self.assertNotIn("421", self.texts("#details")[0])

    def test_count_packets(self):
        """It is told if the packets of the tunnels are not counted, and how to turn it on."""
        def show(tunnels=TUNNELS, **values):
            data = lab.combine([{**host(tunnels), "online": True, "last_seen": 0, "countable": True, "refreshable": True,
                                 "counting": False, "tracing": False, **values}])
            data["sequence"] = "x-1"
            self.server.pages["/live"] = page.render(data).replace("<head>", ERRORS, 1)
            self.open("/live")
            self.click("#tab-counters")
            buttons = self.browser.run("return [...document.querySelectorAll('#counters-tools button')].filter(b => b.offsetHeight)"
                                       ".map(b => b.getAttribute('aria-label') || b.textContent)")
            return self.texts("#counters")[0], buttons

        text, buttons = show()
        self.assertIn("are not counted", text)
        self.assertEqual(buttons, ["Start counting packets on alpha", "Update"])
        self.click("#counters-run")
        self.assertEqual(self.texts("#change-title"), ["Start counting packets on alpha"])
        text, buttons = show(counting=True)
        self.assertIn("alpha counts only the tunnels that are created from now on", text)
        self.assertEqual(buttons, ["Stop counting packets on alpha", "Update"])
        self.click("#map .hostbox")
        self.assertIn("Packet counting is onStop", self.texts("#details .actions > div"))
        hops = [{**h, "received": 12345, "dropped": 6} for h in DISPLAY["paths"][0]["hops"]]
        text, buttons = show([{**DISPLAY, "paths": [{**DISPLAY["paths"][0], "hops": hops}]}], counting=True, clearable=True)
        self.assertEqual(buttons[1:], ["Clear", "Update"])
        self.assertIn("Packets since", text)
        self.assertNotIn("from now on", text)
        self.assertNotIn("until they are removed", text)
        text, _ = show([{**DISPLAY, "paths": [{**DISPLAY["paths"][0], "hops": hops}]}])
        self.assertIn("Counting is stopped, so new tunnels are not counted", text)
        self.assertIn("until they are removed", text)
        self.assertEqual(show(countable=False, refreshable=False)[1], [])
        self.open()  # The live one asks for changes all the time
        self.server.asked.clear()

    def test_log_fails(self):
        """The requests end when the page is loaded again, that is not told."""
        data = lab.combine([{**host(TUNNELS), "online": True, "last_seen": 0}])
        data |= {"sequence": "x-1", "log": [], "checks": [], "registers": [], "names": names.find(data["hosts"])}
        self.server.pages["/live"] = page.render(data).replace("<head>", ERRORS, 1)
        self.open("/live")
        self.click("#map .hostbox")
        for event, found in ("beforeunload", "waiting"), ("other", "Failed to get the kernel log"):
            text = self.browser.run("""const script = document.createElement("script");
                script.textContent = `dispatchEvent(new Event("${arguments[0]}")); logBox.replaceChildren("waiting");
                    window.fetch = async () => { throw new Error(); }; window.shown = showLog().then(() => logBox.textContent);`;
                if (arguments[0] === "other") script.textContent = "unloading = false;" + script.textContent;
                document.body.append(script);
                return window.shown""", event)
            self.assertEqual(text, found)
        self.open()  # The live one asks for changes all the time
        self.server.asked.clear()

    def test_power(self):
        """Reboot and power off are asked first, and only shown if the host is able to do them."""
        def show(**values):
            data = lab.combine([{**host(TUNNELS), "online": True, "last_seen": 0, **values}])
            data["sequence"] = "x-1"
            self.server.pages["/live"] = page.render(data).replace("<head>", ERRORS, 1)
            self.open("/live")
            self.click("#map .hostbox")
            return self.browser.run("return [...document.querySelectorAll('#details .actions button.icon')].map(b => b.title)")

        self.assertEqual(show(), [])
        self.assertIn("possible, swap on sda2 (4 GB)", self.texts("#details dd"))
        self.assertEqual(show(rebootable=True, stoppable=True, online=False), [])
        self.assertEqual(show(rebootable=True), ["Reboot alpha"])
        self.assertEqual(show(rebootable=True, stoppable=True), ["Reboot alpha", "Power off alpha"])
        for title, command, text in (("Reboot", "reboot", "runs from RAM"), ("Power off", "power-off", "somebody has to go there")):
            self.click(f"#details .actions button[aria-label='{title} alpha']")
            self.assertEqual(self.texts("#change-title"), [f"{title} alpha"])
            self.assertIn(text, self.texts("#change-text")[0])
            # Only the scripts of the page see what is sent.
            self.browser.run("""const script = document.createElement("script");
                script.textContent = "window.sent = [current.host, current.command]";
                document.body.append(script)""")
            self.assertEqual(self.browser.run("return [document.getElementById('change').open, ...window.sent]"),
                             [True, "alpha", {"operation": command}])
            self.click("#change-cancel")
        self.open()  # The live one asks for changes all the time
        self.server.asked.clear()

    def test_possible_margins(self):
        """Only what the receiver can measure is in the list."""
        self.open()
        found = self.browser.run("""const script = document.createElement("script");
            script.textContent = `{
              const n = margins => ({ id: "0-0", uuid: "x", usb4_version: 1, firmware_cm: false, retimers: [{ adapter: 1, index: 1, margins }],
                                      ports: [{ adapter: 1, margining: true, margins: ["voltage", "time"], speeds: [] }] });
              const shown = (margins, retimer) => marginAction({ name: "a", changeable: true }, n(margins), 1, retimer)
                .map(a => a.choice.options.map(([v]) => v).join(" "));
              const both = [["voltage", "time"], "Both"], setting = { name: "margins", default: both[0], choices: [both, [["voltage"], "Voltage"], [["time"], "Time"]] };
              const link = (...supports) => { const s = possibleMargins(setting, supports.map(supports => ({ supports }))); return [s.choices.map(c => c[1]).join(" "), s.default.join(" ")]; };
              window.found = [shown(["voltage"], null), shown(["voltage"], 1), shown(["voltage", "time"], 1), shown(null, 1), shown(undefined, 1), shown([], 1),
                              link(["voltage"], ["voltage"]), link(["voltage"], ["voltage", "time"]), link(["voltage"], null)];
            }`;
            document.body.append(script);
            return window.found""")
        both, everything = ["voltage time"], ["Both Voltage Time", "voltage time"]
        self.assertEqual(found, [both, ["voltage"], both, both, both, [], ["Voltage", "voltage"], everything, everything])

    def test_switch_ports(self):
        """The free ports are left out only if none of the ports was picked."""
        self.open()
        self.browser.run("""const script = document.createElement("script");
            script.textContent = `{
              const test = { name: "swap", title: "Test swap of", text: "", settings: [{ kind: "ports", name: "ports" }] };
              const action = switchTest(test, { name: "one", ports: ["1", "2", "3"] }), box = add(document.body, "div");
              action.form(box);
              window.sent = [action.settings().ports];
              box.querySelectorAll("input")[1].checked = false;
              window.sent.push(action.settings().ports);
            }`;
            document.body.append(script)""")
        self.assertEqual(self.browser.run("return window.sent"), [None, ["1", "3"]])

    def test_outlets(self):
        """The power can be cut also when the host does not answer."""
        def show(on, error="", **values):
            data = lab.combine([{**host(TUNNELS), "online": False, "last_seen": 0,
                                 "outlet": {"strip": "s", "outlet": "1", "on": on}, **values}])
            outlets = [{"outlet": "1", "name": "alpha", "on": on}, {"outlet": "2", "name": EVIL, "on": on and False}]
            data.update(sequence="x-1", strips=[{"name": "strip", "error": error, "outlets": outlets}])
            data.update({"view_only": True} if not values.get("outlet", True) else {})
            self.server.pages["/live"] = page.render(data).replace("<head>", ERRORS, 1)
            self.open("/live")
            toggles = self.browser.run("return [...document.querySelectorAll('#switches .toggle')]"
                                       ".map(b => [b.innerText.trim(), b.getAttribute('aria-checked'), b.disabled])")
            self.click("#map .hostbox")
            wanted = ("Turn on", "Cut power", "Power cycle")
            return toggles, [b for b in self.texts("#details .actions button") if b.startswith(wanted)]

        self.assertEqual(show(True), ([["alpha", "true", False], [EVIL, "false", False]], ["Power cycle", "Cut power"]))
        self.click("#switches .toggle")
        self.assertEqual(self.texts("#change-title"), ["Cut power alpha"])
        self.assertIn("Nothing is shut down first", self.texts("#change-text")[0])
        self.click("#change-cancel")
        self.assertEqual(show(False)[1], ["Turn on"])
        toggles, buttons = show(None, "It is not there")
        self.assertEqual(([t[2] for t in toggles], len(buttons)), ([True, True], 3))
        self.assertIn("It is not there", self.texts("#switches .place"))
        toggles, buttons = show(True, outlet=False)
        self.assertEqual(([t[2] for t in toggles], buttons), ([True, True], []))
        self.open()  # The live one asks for changes all the time
        self.server.asked.clear()

    def test_displays(self):
        self.open()
        self.browser.run("selectHost('alpha')")
        self.assertIn(f"{EVIL} 1920x1080@60 (DP-1), unknown monitor is off (DP-2)", self.texts("#details dd"))

    def test_found(self):
        """Registers that were found from the saved states."""
        self.open()
        lanes = [{"adapter": n, "kind": kind, "retimer": None} for n, kind in ((1, "Lane 0 (upstream)"), (3, "Lane 0"), (9, "PCIe Up"))]
        value = {"host": "alpha", "device": "0-1", "uuid": "1", "name": EVIL, "space": "config", "register": "ADP_CS_1",
                 "field": "Max Counter Sets", "value": 16, "text": None, "adapters": lanes, "time": 1}
        self.browser.run("drawFound(document.getElementById('change-margins'), arguments[0])",
                         {"found": [value], "count": 3, "routers": 1})
        self.assertEqual(self.texts("#change-margins h3"), ["ADP_CS_1 · Max Counter Sets"])
        self.assertEqual(self.texts("#change-margins td")[:3], [f"{EVIL} (alpha 0-1)", "0x10 (16)", "Lane 0: 1, 3 · PCIe Up: 9"])
        self.assertEqual(self.texts("#change-margins > p"), ["Only the first 1 of 3 are shown, give more of the name."])

    def test_kernels(self):
        """The results of the tests are compared between the kernels."""
        self.open()
        value = {"label": "Back", "unit": "s", "count": 3, "lowest": 2, "usual": 2.5, "highest": 3, "worse": True}
        self.browser.run("drawKernels(arguments[0])", {
            "kernels": [[{"release": "7.4.0+", "build": "#12 SMP PREEMPT_DYNAMIC Tue Dec 30 10:00:00 EET 2026"}],
                        [{"release": "7.4.0", "build": ""}]],
            "tests": [{"test": "reset", "title": EVIL, "settings": {}, "kernels": [
                {"runs": [2, 1], "passed": 1, "failed": 1, "measured": [value]}, None]}]})
        self.assertEqual(self.texts("#kernels th"), ["Test", "7.4.0+ #12Tue Dec 30 10:00:00 EET 2026", "7.4.0"])
        self.assertEqual(self.texts("#kernels td"), [EVIL, "✓ 1 passed, ✗ 1 failed⚠ Back: 2.5 s (2 – 3)", "–"])

    def test_linkups(self):
        link = {"host": "alpha", "device": "0-0", "adapter": 1, "name": "Hub", "title": "Hub", "cable": "C-Switch port 4", "times": 4, "slower": 1,
                "speeds": [{"speed": "20 Gb/s x2", "count": 3}, {"speed": "10 Gb/s x2", "count": 1}], "dropped": 0,
                "reset": 1.5, "connect": None, "last": 5,
                "latest": [{"time": 1, "speed": "20 Gb/s x2", "share": 1, "dropped": False}, {"time": 3, "speed": "10 Gb/s x2", "share": .5, "dropped": True},
                           {"time": 5, "speed": "unknown speed", "share": 0, "dropped": False}]}
        self.open()
        self.browser.run("document.getElementById('linkups').hidden = false; drawLinkups(arguments[0])", [link])
        cells = self.texts("#linkup-list td")
        self.assertEqual(cells[:4] + cells[5:10], [
            "alpha 0-0 port 1", "Hub", "C-Switch port 4", "4", "20 Gb/s x2: 310 Gb/s x2: 1", "⚠ 25 %", "1.5 s", "–", "–"])
        bars = self.browser.run("return [...document.querySelectorAll('#linkup-list .ups rect:not(.hit)')].map(r => [r.getAttribute('class'), +r.getAttribute('height')])")
        self.assertEqual(bars, [["", 18], ["slower", 9], ["unknown", 3]])
        self.assertEqual(self.browser.run("return document.querySelectorAll('#linkup-list .ups circle').length"), 1)
        self.browser.run("drawLinkups([])")
        self.assertEqual(self.texts("#linkup-list"), ["No links have come up during this time"])

    def test_trends(self):
        """Everything that has been measured is shown over time."""
        self.open()
        points = [{"run": i, "time": 1e9 + i * 86400, "kernels": [{"release": "7.4.0", "build": ""}], "count": 2,
                   "lowest": 40 - i, "usual": 50 - i, "highest": 60} for i in range(4)]
        self.browser.run("document.getElementById('trends').hidden = false; drawTrends(arguments[0])", [
            {"test": "link", "title": EVIL, "settings": {}, "label": label, "unit": "mV", "points": points, "worse": worse}
            for label, worse in (("Margin", True), ("Other", False))])
        self.assertEqual(self.texts("#trend-list td")[:6], [EVIL, "Margin", "4", "50 mV", "49 mV", "⚠ 47 mV"])
        self.assertEqual(len(self.texts("#trends .point")), 4)
        self.assertIn("Margin, mV", self.texts("#trends .chart p")[0])
        self.click("#trend-list tbody tr:nth-child(2)")
        self.assertIn("Other, mV", self.texts("#trends .chart p")[0])
        self.assertEqual(len(self.texts("#trend-list tr.selected")), 1)

    def press(self, key, selector):
        self.browser.run("document.querySelector(arguments[1]).dispatchEvent(new KeyboardEvent('keydown', "
                         "{ key: arguments[0], bubbles: true }))", key, selector)

    def test_escape(self):
        self.open()
        self.click("#map .hostbox")
        self.assertEqual(self.texts("#details h2"), ["alpha"])
        self.browser.run("document.getElementById('buses-text').value = 'x'")
        self.press("Escape", "#buses-text")  # Only clears the text
        self.assertEqual(self.texts("#details h2"), ["alpha"])
        self.browser.run("document.getElementById('change').showModal()")
        self.press("Escape", "body")
        self.assertEqual(self.texts("#details h2"), ["alpha"])
        self.browser.run("document.getElementById('change').close()")
        self.press("Escape", "body")
        self.assertEqual(self.texts("#details h2"), ["Details"])

    def test_tunnel_units(self):
        self.open()
        self.assertEqual(self.browser.run("return detailRows({ details: arguments[0] })", {
            "allocated_up": 900, "link_rate": 8100, "estimated": 5, "lanes": 4, "port_number": 3, "tx_rate": "Gen 2"}),
            [["Allocated up", "900 Mb/s"], ["Link rate", "8100 Mb/s"], ["Estimated", "5 Mb/s"], ["Lanes", 4],
             ["Port number", 3], ["Tx rate", "Gen 2"]])

    def test_rules(self):
        self.open()
        self.assertEqual(self.texts("#rules summary"),
                         ["2 rules of the USB4 specification in 2 routers · ✗ 1 failed · ✓ 1 passed"])
        self.assertEqual([self.texts(f"#rules .mark.{result}") for result in ("failed", "passed")], [["✗"], ["✓"]])

    def test_problem_in_drom(self):
        """The entry is shown even if it was filtered out."""
        self.open()
        self.browser.run("document.getElementById('reg-text').value = 'nothing'; document.getElementById('reg-show').value = 'changed'")
        self.click("#tab-problems")
        self.click("#problems tbody tr")
        self.assertEqual(self.texts("#details .actions button"), [])
        self.click("#problems tbody tr", 1)
        self.assertEqual(self.texts("#details .actions button"), ["DROM"])
        self.click("#details .actions button")
        self.assertEqual(self.browser.run("return document.getElementById('reg-space').value"), "drom")
        self.assertEqual(self.texts("#reg-place"), ["alpha 0-0"])
        self.assertEqual(self.texts("#registers tr.selected td:nth-child(2)"), ["Entry 120"])
        self.assertTrue(self.browser.run("""
            const box = document.getElementById("registers").getBoundingClientRect();
            const row = document.querySelector("#registers tr.selected").getBoundingClientRect();
            return row.top >= box.top && row.bottom <= box.bottom && document.getElementById("registers").scrollTop > 0"""))
        # It has the problem even if it was not opened from there.
        self.click("#problems tbody tr")
        self.assertEqual(self.texts("#registers tr.selected"), [])
        self.assertEqual(self.texts("#registers tr.wrong td:nth-child(2)"), ["Entry 120"])
        self.assertEqual(self.texts("#registers tr.wrong td:nth-child(4)"), ["⚠ wrong entry"])

    def test_drom(self):
        """What the DROM tells is in the map and in the details, but only if it is from the same router."""
        data = lab.combine([host(TUNNELS)])
        data["hosts"][0]["nodes"][0]["adapters"] += [
            {"adapter": 6, "kind": "DisplayPort IN", "state": "Disabled", "plugged": None, "errors": None}]
        rank = {"power": 1, "performance": 0, "order": 1, "mst": 12}
        usb = {"port": 2, "controller": 1, "connector": None}
        uuids = {n["id"]: n["uuid"] for n in data["hosts"][0]["nodes"]}
        data |= {"registers": [], "log": [], "names": names.find(data["hosts"]), "checks": [{
            "host": "alpha", "findings": [], "skipped": [], "trace": None, "rules": None, "drom": {
                "0-0": {"uuid": uuids["0-0"], "single_path": None, "adapters": {
                    "1": {"embedded": True}, "5": {"rank": rank}, "9": {"usb": usb},
                    "6": {"rank": {"performance": 7, "order": None, "mst": None}, "preferred_lane": 3}}},
                "0-1": {"uuid": "other", "single_path": "PCIe", "adapters": {"7": {"embedded": True}}}}}]}
        self.server.pages["/drom"] = page.render(data).replace("<head>", ERRORS, 1)
        self.open("/drom")
        self.assertEqual(self.texts("#map .dp .rank"), ["rank 0", "rank 7"])
        self.assertEqual(len(self.texts("#map .link.inner")), 1)
        self.click("#map .node[aria-label^=Desktop]")
        self.assertEqual(self.texts("#details .drom"), [
            "Embedded link, inside the product", "Performance rank 0, power rank 1, order 1", "MST hub, upstream 12",
            "USB3 port 2 of controller 1, not a Type-C connector", "Performance rank 7", "Prefers lane adapter 3"])
        self.click("#map .dp:has(.rank)")
        self.assertIn("0, the highest", self.texts("#details dd"))
        self.click("#map .edge:has(.inner)")
        self.assertIn("embedded, inside the product", self.texts("#details dd"))
        self.click("#map .node[aria-label^=Dock]")
        self.assertEqual(self.texts("#details .drom"), [])
        self.assertNotIn("Preferred tunnel", self.texts("#details dt"))

    def test_select_adapter(self):
        self.open()
        self.click("#tunnels .adapter")
        self.assertEqual(self.browser.run("return document.querySelector('[aria-selected=true]').id"),
                         "tab-registers")
        self.assertEqual(self.texts("#reg-place"), ["alpha 0-0 adapter 5"])
        self.assertEqual(self.browser.run("return document.getElementById('reg-space').value"), "path")
        self.assertEqual(self.texts("#details h2"), ["DisplayPort tunnel"])


if __name__ == "__main__":
    unittest.main()
