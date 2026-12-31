# SPDX-License-Identifier: MIT
"""Runs and lists tests of the links and hosts from the command line, on the same system with the collector."""

import base64
import getpass
import http.client
import json
import pathlib
import re
import ssl
import sys
import time
import urllib.parse

from . import certificates, links, tests

PASSED, FAILED, NOT_RUN = 0, 1, 2
CONNECTION_WAIT = 60  # The collector can be restarted
INTERVAL = 1


class Error(Exception):
    """The test could not be run."""


class Collector:
    def __init__(self, directory, url=None):
        directory = pathlib.Path(directory)
        certificate = directory / "collector.pem"
        try:
            password, self.change_password = (
                (directory / name).read_text().strip() for name in ("password", "change-password"))
            self.context = ssl.create_default_context(cafile=certificate)
        except OSError as err:
            raise Error(f"the collector has not been run on this system: {err}") from None
        parts = urllib.parse.urlsplit(url or certificates.url(certificate))
        try:
            self.address = parts.hostname, parts.port or 8443
        except ValueError as err:
            raise Error(f"invalid address: {err}") from None
        if parts.scheme != "https" or not parts.hostname:
            raise Error("address of the collector must be https://HOST[:PORT]")
        user = re.sub(r"[^\w.-]", "_", getpass.getuser(), flags=re.ASCII)
        self.headers = {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}

    def request(self, method, path, data=None):
        headers = dict(self.headers)
        if data is not None:
            headers["X-Change-Password"] = urllib.parse.quote(self.change_password)
        connection = http.client.HTTPSConnection(*self.address, timeout=30, context=self.context)
        try:
            connection.request(method, path, None if data is None else json.dumps(data), headers)
            response = connection.getresponse()
            body = response.read()
        finally:
            connection.close()
        if response.status != 200:
            missing = "there is no such test" if response.status == 404 else None
            raise Error(body.decode(errors="replace") or missing or f"the collector answered {response.status}")
        return json.loads(body)

    def connect(self, *args):
        try:
            return self.request(*args)
        except (OSError, http.client.HTTPException) as err:
            raise Error(f"no connection to the collector: {err}") from None

    def get(self, path):
        return self.connect("GET", path)

    def start(self, spec):
        return self.connect("POST", "/api/run", spec)["id"]

    def stop(self, number):
        self.request("POST", "/api/stop", {"id": number})

    def follow(self, number, show):
        """Returns the test after it has ended."""
        connected = time.monotonic()
        while True:
            try:
                run = self.request("GET", f"/api/runs?id={number}")
                connected = time.monotonic()
            except (OSError, http.client.HTTPException) as err:
                if time.monotonic() - connected > CONNECTION_WAIT:
                    raise Error(f"no connection to the collector: {err}") from None
            else:
                if "progress" not in run:
                    return run
                show(run["progress"]["text"])
            time.sleep(INTERVAL)


def parse_place(place):
    """Port of a router, or a device that means the link to it."""
    found = re.fullmatch(r"([0-9]+-[0-9a-f]+)(?::([0-9]+))?", place, flags=re.ASCII)
    if not found:
        raise Error(f"{place} is not a port such as 0-0:1, or a device such as 0-1")
    return {"device": found[1], "adapter": int(found[2]) if found[2] else None}


def exit_status(outcome):
    return {"passed": PASSED, "failed": FAILED}.get(outcome, NOT_RUN)


def report_rules(spec):
    lines = []
    for r in spec["rules"]:
        state = "failed" if r["failed"] else "passed" if r["checked"] else "not checked"
        lines.append(f"  USB4 spec {r['section']}: {r['rule']}: {state}")
        lines += [f"    {p}" for p in r["problems"]]
    lines += [f"  USB4 spec was not checked on {name}: {reason}" for name, reason in spec.get("untraced", {}).items()]
    if spec["skipped"]:
        lines.append(f"  {spec['skipped']} of the traces did not have all the packets so they were not checked")
    return lines


def report(run):
    """Returns the result as text."""
    results = run["results"]
    lines = [f"{run['title']}: {run['outcome']}{', but ' if run['outcome'] == 'passed' else ': '}{run['reason']}"
             if run["reason"] else f"{run['title']}: {run['outcome']}"]
    if run["summary"]:
        lines.append(f"  {run['summary']}")
    for r in results.get("receivers", []):
        lines += [f"  {r['name']}: no {test} margin, {reason}" for test, reason in r["failed"].items()]
    if len(results["failures"]) > 1:
        lines += [f"  {f['where']}: {f['reason']}" for f in results["failures"]]
    if "spec" in results:
        lines += report_rules(results["spec"])
    lines += [f"  Kernel of {f['host']}: {f['message']}" + (f" ({f['count']} times)" if f["count"] > 1 else "")
              for f in results["kernel"]]
    return "\n".join(lines)


def table(rows):
    """Returns rows of text with the columns aligned, the first row is the header."""
    widths = [max(map(len, column)) for column in zip(*rows)]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(row, widths)).rstrip() for row in rows)


def list_links(collector):
    """Returns the hosts, links and switches with what to give to the tests, and the tests that can be run on each."""
    data = collector.get("/api/lab")
    if "available" not in data:
        raise Error("the collector is from an earlier version, restart it")
    found = [{"host": h["name"], "port": None, "link": None, "tests": data["available"][h["name"]]}
             for h in data["hosts"]]
    for link in links.links(data):
        e = link["ends"][0]
        found.append({"host": e["host"], "port": f"{e['node']}:{e['adapter']}", "link": link["name"],
                      "tests": data["available"][f"{e['host']} {e['node']} {e['adapter']}"]})
    found += [{"switch": s["name"], "tests": data["available"][f"switch {s['name']}"]}
              for s in data.get("switches", [])]
    return found


def show_links(found):
    if not found:
        return "There are no hosts"
    text = table([("HOST", "PORT", "TESTS", "LINK"), *(
        (r["host"], r["port"] or "-", ", ".join(r["tests"]) or "none", r["link"] or "-")
        for r in found if "host" in r)])
    switches = [(r["switch"], ", ".join(r["tests"]) or "none") for r in found if "switch" in r]
    return text + ("\n\n" + table([("SWITCH", "TESTS"), *switches]) if switches else "")


def show_results(runs):
    if not runs:
        return "No tests have been run"
    return table([("ID", "STARTED", "RESULT", "TEST", "MEASURED"), *(
        (str(r["id"]), time.strftime("%Y-%m-%d %H:%M", time.localtime(r["time"])), r["outcome"], r["title"],
         r["summary"]) for r in runs)])


def show(args):
    """Shows something that the collector has, does not run anything."""
    try:
        collector = Collector(args.directory, args.url)
        if args.test == "list":
            found, text = list_links(collector), show_links
        elif args.id is None:
            found, text = collector.get("/api/runs"), show_results
        else:
            found, text = collector.get(f"/api/runs?id={args.id}"), report
    except Error as err:
        print(f"Error: {err}", file=sys.stderr)
        sys.exit(NOT_RUN)
    print(json.dumps(found, indent=2) if args.json else text(found))


def switch(args):
    """Connects a port of a switch, or shows what is connected."""
    try:
        collector = Collector(args.directory, args.url)
        if args.name is not None:
            port = None if args.port == "off" else args.port
            collector.connect("POST", "/api/switch", {"name": args.name, "port": port})
        found = collector.get("/api/lab").get("switches", [])
    except Error as err:
        print(f"Error: {err}", file=sys.stderr)
        sys.exit(1)
    if args.json:
        print(json.dumps(found, indent=2))
    elif not found:
        print("There are no switches")
    else:
        print(table([("SWITCH", "CONNECTED", "PORTS", "PLACE"), *(
            (s["name"], s["port"] or ("off" if s["known"] else "missing" if s["missing"] else "unknown"),
             ", ".join(s["ports"]),
             links.port_name(*s["place"].values()) if s["place"] else "-")
            for s in found)]))


def outlet(args):
    """Turns an outlet of a power strip on or off, or shows all of them."""
    try:
        collector = Collector(args.directory, args.url)
        found = collector.get("/api/lab").get("strips", [])
        if args.name is not None:
            place = next(((s["name"], o["outlet"]) for s in found for o in s["outlets"] if o["name"] == args.name), None)
            if not place:
                raise Error(f"{args.name} is not in any outlet")
            collector.connect("POST", "/api/outlet", {"name": place[0], "outlet": place[1], "action": args.action})
            found = collector.get("/api/lab").get("strips", [])
    except Error as err:
        print(f"Error: {err}", file=sys.stderr)
        sys.exit(1)
    if args.json:
        print(json.dumps(found, indent=2))
    elif not found:
        print("There are no power strips")
    else:
        print(table([("NAME", "POWER", "STRIP", "OUTLET"), *(
            (o["name"], {True: "on", False: "off", None: "unknown"}[o["on"]], s["name"], o["outlet"])
            for s in found for o in s["outlets"])]))
        for s in found:
            if s["error"]:
                print(f"{s['name']}: {s['error']}", file=sys.stderr)


def run(args):
    shown = None

    def show(text):
        nonlocal shown
        if text != shown and not args.quiet:
            print(text, file=sys.stderr, flush=True)
        shown = text

    settings = {s.name: getattr(args, s.name) for s in tests.TESTS[args.test].all_settings()}
    try:
        collector = Collector(args.directory, args.url)
        kind = tests.TESTS[args.test].target
        target = {"host": args.host, **parse_place(args.place)} if kind == "link" else {kind: getattr(args, kind)}
        number = collector.start({"test": args.test, **target, "settings": settings})
        try:
            found = collector.follow(number, show)
        except KeyboardInterrupt:
            show("Stopping, press Ctrl-C again to leave it running")
            collector.stop(number)
            found = collector.follow(number, show)
    except KeyboardInterrupt:
        sys.exit(NOT_RUN)
    except (Error, OSError, http.client.HTTPException) as err:
        print(f"Error: {err}", file=sys.stderr)
        sys.exit(NOT_RUN)
    print(json.dumps(found, indent=2) if args.json else report(found))
    sys.exit(exit_status(found["outcome"]))
