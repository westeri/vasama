# SPDX-License-Identifier: MIT
"""Tests that consist of many changes. The collector runs these, so the page can be closed."""

import concurrent.futures
import json
import threading
import time
import traceback

from . import lab, streams

SPEC = {"test": str, "host": str, "device": str, "adapter": lab.OPTIONAL_INT, "settings": None}
# These are the defaults too.
SETTINGS = {
    # The current one is always measured first.
    "link": {"margins": ["voltage", "time"], "trainings": 0, "keep_going": False, "strict": False},
    "data": {"seconds": 10, "both": True, "keep_going": False, "strict": False},
}
MAX_TRAININGS = 1000
MAX_SECONDS = 7 * 24 * 3600

SETTLE = 3  # The driver is still setting up the link after the training
TRIES = 4  # Retimers take longer than that
LINK_WAIT = 30  # For the link to come back after something failed
LOG_WAIT = 1  # Until the last messages from the kernel are here
SAVE = 10
LATENCY_TIME = 3
# The network driver can have some of these.
HOPIDS = (10, 12, 14, 16, 18)


class Refused(Exception):
    """This cannot be done now."""


class Failure(Exception):
    """The test did not pass."""


class Fatal(Failure):
    """There is no point to continue even if it was asked."""


class Stopped(Exception):
    """Somebody asked to stop."""


def check(spec):
    """Returns the test with all the settings. Raises ValueError if it is not valid."""
    if not lab.matches(spec, SPEC):
        raise ValueError("unexpected data")
    defaults = SETTINGS.get(spec["test"])
    if defaults is None:
        raise ValueError("no such test")
    given = spec["settings"]
    if not isinstance(given, dict) or given.keys() - defaults.keys():
        raise ValueError("no such setting")
    settings = {**defaults, **given}
    if not lab.matches(settings, {k: [str] if isinstance(v, list) else type(v)
                                  for k, v in defaults.items()}):
        raise ValueError("invalid settings")
    if spec["test"] == "link":
        margins = settings["margins"]
        if not margins or len(set(margins)) != len(margins) or set(margins) - {"voltage", "time"}:
            raise ValueError("no such margins")
        if not 0 <= settings["trainings"] <= MAX_TRAININGS:
            raise ValueError("invalid number of trainings")
    elif not 0 < settings["seconds"] <= MAX_SECONDS:
        raise ValueError("invalid time")
    return {**spec, "settings": settings}


# Links


def find_node(host, name):
    return next((n for n in host["nodes"] if n["id"] == name), None)


def port_name(host, node, adapter):
    return f"{host} {node} port {adapter}"


def links(data):
    """Returns all the links between the routers and the hosts.

    Ends are the ports, adapter is None if it is not known. Peers are how the hosts see each other,
    there is only one if the link comes back to the same port.
    """
    hosts = {h["name"]: h for h in data["hosts"]}
    pairs, single = [], set()
    for ends in data["connections"]:
        if len(ends) == 2:
            pairs.append(sorted(((hosts[e["host"]], find_node(hosts[e["host"]], e["node"])) for e in ends),
                                key=lambda p: (p[0]["name"], p[1]["parent"] or "", p[1]["parent_adapter"] or 0)))
        else:
            single.update((e["host"], e["node"]) for e in ends)
    connected = {(h["name"], n["id"]) for pair in pairs for h, n in pair}

    def end(host, node, adapter):
        return {"host": host["name"], "node": node, "adapter": adapter}

    def peer(host, node):
        return {"host": host["name"], "device": node["id"], "uuid": node["uuid"],
                "name": port_name(host["name"], node["parent"], node["parent_adapter"])}

    found = []
    for h in data["hosts"]:
        for n in h["nodes"]:
            if not n["parent"] or (h["name"], n["id"]) in connected:
                continue
            upstream = next((p["adapter"] for p in n["ports"] if p["upstream"]), None)
            loop = (h["name"], n["id"]) in single and n.get("peer", {}).get("host") == h["name"]
            found.append({
                "name": f"{port_name(h['name'], n['parent'], n['parent_adapter'])} – {n['id']}",
                "ends": [end(h, n["parent"], n["parent_adapter"]), end(h, n["id"], upstream)],
                "peers": [peer(h, n)] if loop else [], "device": peer(h, n), "link": n["link"],
            })
    for pair in pairs:
        found.append({
            "name": " – ".join(port_name(h["name"], n["parent"], n["parent_adapter"]) for h, n in pair),
            "ends": [end(h, n["parent"], n["parent_adapter"]) for h, n in pair],
            "peers": [peer(h, n) for h, n in pair], "device": peer(*pair[0]), "link": pair[0][1]["link"],
        })
    return found


def find_link(data, host, device, adapter=None):
    """Returns the link of a port, or the one that connects the device if there is no adapter."""
    if not any(h["name"] == host for h in data["hosts"]):
        raise Refused(f"there is no host called {host}")
    for link in links(data):
        if adapter is None:
            devices = link["peers"] or [link["device"]]
            if any((d["host"], d["device"]) == (host, device) for d in devices):
                return link
        elif any((e["host"], e["node"], e["adapter"]) == (host, device, adapter) for e in link["ends"]):
            return link
    raise Refused(f"there is no link in {device}" + ("" if adapter is None else f" port {adapter}"))


def at_other_end(data, link, side, retimer):
    """Returns True if the retimer is the one that the other host has too.

    Both hosts see all the retimers between them. The ones that are closer belong to each.
    """
    if len(link["peers"]) < 2:
        return False
    hosts = {h["name"]: h for h in data["hosts"]}

    def retimers(e):
        node = find_node(hosts[e["host"]], e["node"])
        return [r for r in node["retimers"] if r["adapter"] == e["adapter"]] if node else []

    ours, theirs = retimers(link["ends"][side]), retimers(link["ends"][1 - side])
    # One of the hosts may not see all of them.
    same = max(r["index"] for r in ours + theirs) + 1 - retimer["index"]
    return same < retimer["index"] and any(
        (r["index"], r["vendor_id"], r["device_id"]) == (same, retimer["vendor_id"], retimer["device_id"])
        for r in theirs)


def receivers(data, link):
    """Returns the receivers that can be measured in the order they are on the link."""
    hosts = {h["name"]: h for h in data["hosts"]}
    found = []
    for side, e in enumerate(link["ends"]):
        host = hosts[e["host"]]
        node = find_node(host, e["node"])
        if not host["changeable"] or e["adapter"] is None or not node or not node["uuid"]:
            continue
        indexes = sorted(r["index"] for r in node["retimers"]
                         if r["adapter"] == e["adapter"] and not at_other_end(data, link, side, r))
        own = [{"host": e["host"], "device": e["node"], "uuid": node["uuid"], "adapter": e["adapter"],
                "retimer": retimer, "name": port_name(e["host"], e["node"], e["adapter"])
                + (f" retimer {retimer}" if retimer else "")} for retimer in (None, *indexes)]
        found += own if side == 0 else own[::-1]
    return found


def training(data, link):
    """Returns host and command that trains the link again, None if it is not possible."""
    hosts = {h["name"]: h for h in data["hosts"]}
    for e in link["ends"]:
        host = hosts[e["host"]]
        node = find_node(host, e["node"])
        port = node and next((p for p in node["ports"] if p["adapter"] == e["adapter"]), None)
        # Only from the end that is closer to the host.
        if (host["changeable"] and port and node["uuid"] and node["usb4_version"]
                and not port["upstream"] and port["speeds"]):
            return e["host"], {"operation": "retrain", "device": e["node"], "uuid": node["uuid"],
                               "adapter": e["adapter"], "speed": port["target_speed"] or max(port["speeds"])}
    return None


def link_speed(link):
    """Returns bits in a second, None if it is not the same to both directions."""
    if not link or None in link.values():
        return None
    rx, tx = (link[f"{side}_speed"] * link[f"{side}_lanes"] for side in ("rx", "tx"))
    return rx * 1e9 if rx == tx else None


def is_possible(margins):
    """Sometimes the result that comes from the hardware is not a real one."""
    return all(not m["limit"] or m["value"] <= m["limit"] * 1.001 for m in margins)


# Tests


class Run:
    """One test. This does everything through the collector."""

    def __init__(self, collector, data, spec, who):
        self.collector, self.who = collector, who
        self.test, self.settings = spec["test"], spec["settings"]
        self.link = find_link(data, spec["host"], spec["device"], spec["adapter"])
        self.title = f"Test {'data of ' if self.test == 'data' else ''}link {self.link['name']}"
        self.hosts = sorted({e["host"] for e in self.link["ends"]})
        kernels = {h["name"]: h["kernel"] for h in data["hosts"]}
        self.number = None
        self.time = time.time()
        self.end = None
        self.outcome, self.reason, self.summary = "running", "", ""
        self.stop = threading.Event()
        self.lock = threading.Lock()  # For the results and progress
        self.results = {"failures": [], "kernel": [], "drops": 0,
                        "kernels": {name: kernels[name] for name in self.hosts}}
        self.trained = 0  # How many times this has disconnected the link
        self.step = {"text": "Starting…", "part": 0, "next": 0, "seconds": 0, "passed": None}
        self.stepped = self.saved = time.monotonic()
        self.last = None  # Message in the kernel logs

    def show(self, text, part, following=None, seconds=0, passed=None):
        """Sets what is shown. If the length is known, it goes from part to the following one."""
        with self.lock:
            self.step = {"text": text, "part": part, "next": part if following is None else following,
                         "seconds": seconds, "passed": passed}
            self.stepped = time.monotonic()

    def contents(self):
        """Returns everything there is about this."""
        with self.lock:
            return {
                "id": self.number, "time": self.time, "end": self.end, "test": self.test,
                "who": self.who, "title": self.title, "link": self.link, "hosts": self.hosts,
                "settings": self.settings, "outcome": self.outcome, "reason": self.reason,
                "summary": self.summary,
                # The other threads change this.
                "results": json.loads(json.dumps(self.results)),
            }

    def progress(self):
        with self.lock:
            return {**self.step, "age": time.monotonic() - self.stepped, "elapsed": time.time() - self.time,
                    "stopping": self.stop.is_set()}

    def save(self):
        if time.monotonic() - self.saved > SAVE:
            self.collector.database.update_run(self.contents())
            self.saved = time.monotonic()

    def check_stop(self):
        if self.stop.is_set():
            raise Stopped

    def wait(self, seconds):
        if self.stop.wait(seconds):
            raise Stopped

    def change(self, host, command):
        """Makes one change, returns the result. It is not a failure if it was not done."""
        try:
            result = self.collector.make_change(host, command, self.who, self)
        except Refused as err:
            result = {"done": False, "message": str(err), "margins": [], "time": time.time()}
        self.check_kernel()
        return result

    def check_kernel(self):
        found = self.collector.crashes(self.last)["findings"]
        with self.lock:
            self.results["kernel"] = [f for f in found if f["host"] in self.hosts]
        crashed = self.crashed()
        if crashed:
            raise Fatal(f"the kernel of {' and '.join(crashed)} crashed")

    def crashed(self):
        return sorted({f["host"] for f in self.results["kernel"] if f["severity"] == "error"})

    def fail(self, where, reason):
        """Returns only if it is fine to continue."""
        with self.lock:
            self.results["failures"].append({"time": time.time(), "where": where, "reason": reason})
        if not self.settings["keep_going"]:
            raise Fatal(reason)
        self.wait_link()

    def wait_link(self):
        """Waits until all the hosts see the link again."""
        end = time.monotonic() + LINK_WAIT
        while True:
            self.wait(min(SETTLE, LINK_WAIT))
            data = self.collector.lab()
            online = {h["name"] for h in data["hosts"] if h["online"]}
            if online.issuperset(self.hosts) and any(
                    (link["ends"], link["peers"], link["device"])
                    == (self.link["ends"], self.link["peers"], self.link["device"]) for link in links(data)):
                return
            if time.monotonic() > end:
                raise Fatal("the link stayed down")

    def count_drops(self):
        """Returns how many times the link went down without a reason."""
        devices = self.link["peers"] or [self.link["device"]]
        removed = [self.collector.database.removed(d["host"], d["device"], self.time) for d in devices]
        return max(0, max(removed) - self.trained)

    def run(self):
        stopped, reasons = False, []
        try:
            self.execute()
        except Stopped:
            stopped = True
        except Fatal as err:
            reasons = [str(err)]
        except Exception as err:  # Must not be left running
            traceback.print_exc()
            reasons = [f"the collector failed: {err}"]
        try:
            self.finish(stopped, reasons)
        except Exception as err:
            traceback.print_exc()
            self.outcome, self.reason = "failed", f"the collector failed: {err}"
        self.end = time.time()

    def finish(self, stopped, reasons):
        self.show("Checking the kernel logs…", 1)
        time.sleep(LOG_WAIT)
        try:
            self.check_kernel()
        except Fatal as err:
            if str(err) not in reasons:
                reasons.append(str(err))
        failures, drops = self.results["failures"], self.count_drops()
        if failures and reasons[:1] == [failures[-1]["reason"]]:
            reasons[0] += f" ({failures[-1]['where']})"
        elif failures:
            first = failures[0]
            reasons.insert(0, f"{len(failures)} failed, the first one was {first['where']}: {first['reason']}")
        if drops:
            reasons.append(f"the link went down {drops} time{'s' if drops > 1 else ''}")
        warned = sorted({f["host"] for f in self.results["kernel"]} - set(self.crashed()))
        warning = f"the kernel of {' and '.join(warned)} reported warnings" if warned else ""
        if warned and self.settings["strict"]:
            reasons.append(warning)
        with self.lock:
            self.results["drops"] = drops
            self.outcome = "failed" if reasons else "stopped" if stopped else "passed"
            self.reason = "; ".join(reasons) or warning
            self.summary = self.summarize()


class LinkTest(Run):
    """Margins of all the receivers, and again after each training."""

    def __init__(self, collector, data, spec, who):
        super().__init__(collector, data, spec, who)
        found = receivers(data, self.link)
        if not found:
            raise Refused("changes are not allowed on the hosts of this link")
        self.trainer = training(data, self.link)
        if self.settings["trainings"] and not self.trainer:
            raise Refused("this link cannot be trained again")
        # Failed tells why each of the margins cannot be measured.
        self.results.update(trainings=0, receivers=[{**r, "failed": {}, "runs": []} for r in found])

    def execute(self):
        count = self.settings["trainings"]
        # This tells if the test works at all before anything is disconnected.
        self.measure(0)
        if not any(r["runs"] for r in self.results["receivers"]):
            raise Fatal("none of the receivers could be measured")
        for number in range(1, count + 1):
            self.check_stop()
            self.show(f"Training {number} of {count}, waiting for the link…", number / (count + 1))
            host, command = self.trainer
            self.trained += 1
            result = self.change(host, command)
            try:
                if not result["done"]:
                    raise Failure(result["message"])
                self.measure(number)
            except Fatal:
                raise
            except Failure as err:
                self.fail(f"training {number} of {count}", str(err))
            else:
                with self.lock:
                    self.results["trainings"] += 1
            self.save()

    def measure(self, number):
        count, tests = self.settings["trainings"], self.settings["margins"]
        found = self.results["receivers"]
        text = f"Training {number} of {count}, " if number else ""
        settle = number > 0
        for i, r in enumerate(found):
            for j, test in enumerate(tests):
                self.check_stop()
                if test in r["failed"]:
                    continue
                self.show(f"{text}{r['name']}, {test} ({i + 1} of {len(found)})…",
                          (number + (i + j / len(tests)) / len(found)) / (count + 1))
                for _ in range(TRIES if number else 1):
                    if settle:
                        self.wait(SETTLE)
                    result = self.measure_one(r, test)
                    settle = not result["done"]
                    if result["done"]:
                        break
                settle = False
                if result["done"]:
                    with self.lock:
                        r["runs"].append({"time": result["time"], "training": number, "test": test,
                                          "margins": result["margins"]})
                elif number:
                    # It worked before the training.
                    raise Failure(f"{r['name']}: {result['message']}")
                else:
                    with self.lock:
                        r["failed"][test] = result["message"]

    def measure_one(self, r, test):
        command = {"operation": "margining", "test": test,
                   **{k: r[k] for k in ("device", "uuid", "adapter", "retimer")}}
        for _ in range(2):
            result = self.change(r["host"], command)
            if not result["done"] or is_possible(result["margins"]):
                return result
        return {**result, "done": False, "message": "the result is more than the receiver can measure"}

    def summarize(self):
        lowest = {}
        for r in self.results["receivers"]:
            for m in (m for run in r["runs"] for m in run["margins"]):
                if m["unit"] not in lowest or m["value"] < lowest[m["unit"]]["value"]:
                    lowest[m["unit"]] = m
        count = self.settings["trainings"]
        return ", ".join([
            *([f"{self.results['trainings']} of {count} trainings"] if count else []),
            *(["lowest " + " and ".join(f"{'> ' if m['exceeds'] else ''}{m['value']:.3g} {unit}"
                                        for unit, m in sorted(lowest.items(), reverse=True))] if lowest else [])])


class DataTest(Run):
    """Sends data through the link and checks it."""

    def __init__(self, collector, data, spec, who):
        super().__init__(collector, data, spec, who)
        testable = {h["name"] for h in data["hosts"] if h["testable"]}
        if not self.link["peers"]:
            raise Refused("data can be tested only between two hosts that both have the agent")
        if not testable.issuperset(self.hosts):
            raise Refused("changes are not allowed on both hosts of this link, or the agent is too old")
        seconds = self.settings["seconds"]
        self.piece = streams.MAX_SECONDS if seconds > 60 else 10
        self.hop = None
        self.results.update(
            latency=None, piece=self.piece, speed=link_speed(self.link["link"]),
            ends=[{**p, "seconds": 0, "received": 0, "errors": 0, "lost": 0, "wrong": 0, "rates": [],
                   "problems": []} for p in self.link["peers"]])

    def make_step(self, name, send=(), receive=(), seconds=0, run=0):
        """Makes the same step on both hosts at the same time. Returns the results of the ends."""
        peers = self.link["peers"]
        commands = {}
        for i, p in enumerate(peers):
            commands.setdefault(p["host"], {
                "operation": "test-data", "step": name, "seconds": seconds, "run": run, "ends": [],
            })["ends"].append({
                "device": p["device"], "uuid": p["uuid"], "in_hopid": self.hop[i],
                "out_hopid": self.hop[1 - i], "send": i in send, "receive": i in receive})
        with concurrent.futures.ThreadPoolExecutor(len(commands)) as pool:
            results = dict(zip(commands, pool.map(self.change, commands, commands.values())))
        found = [next((d for d in results[p["host"]].get("data", []) if d["device"] == p["device"]), None)
                 for p in peers]
        return found, "; ".join(f"{host}: {r['message']}" for host, r in results.items() if not r["done"])

    def open(self):
        # Both ends must be free before anything is opened. If the streams are open already it has to
        # be the same pair, and that can be either way.
        two = len(self.link["peers"]) > 1
        for self.hop in [h for i in HOPIDS for h in ([(i, i + 1), (i + 1, i)] if two else [(i, i)])]:
            self.check_stop()
            problem = self.make_step("reserve")[1]
            if streams.IN_USE not in problem:
                break
        problem = problem or self.make_step("open")[1]
        if problem:
            raise Fatal(problem)

    def measure_latency(self):
        # Before the data, otherwise this would only tell how long the queues are.
        last = len(self.link["peers"]) - 1
        found, problem = self.make_step("latency", [0], [last], LATENCY_TIME, int(time.time() * 1000))
        latency = found[0] and found[0]["latency"]
        if problem or not latency:
            problems = ", ".join(d["problem"] for d in found if d and d["problem"])
            raise Fatal(f"latency could not be measured: {problems or problem or 'no result'}")
        with self.lock:
            self.results["latency"] = latency

    def send(self, senders, seconds):
        peers = self.link["peers"]
        receive = [i for i in range(len(peers)) if len(peers) < 2 or 1 - i in senders]
        found, problem = self.make_step("run", senders, receive, seconds, int(time.time() * 1000))
        problems = [problem] if problem else []
        with self.lock:
            for i, (r, d) in enumerate(zip(self.results["ends"], found)):
                if not d:
                    continue
                if d["problem"]:
                    r["problems"].append(d["problem"])
                    problems.append(f"{r['host']}: {d['problem']}")
                if i not in receive:
                    continue
                r["seconds"] += seconds
                for key in ("received", "errors", "lost", "wrong"):
                    r[key] += d[key]
                if d["rate"] is not None:
                    r["rates"].append(d["rate"])
                failed = d["errors"] + d["lost"] + d["wrong"]
                if failed and not d["problem"]:
                    problems.append(f"{r['host']}: {failed} errors")
        if problems:
            raise Failure("; ".join(problems))

    def execute(self):
        self.show("Opening the streams…", 0)
        self.open()
        self.check_stop()
        self.show("Measuring latency…", 0)
        self.measure_latency()
        total, ends = self.settings["seconds"], self.results["ends"]
        phases = [(0, 1)] if self.settings["both"] or len(ends) < 2 else [(0,), (1,)]
        past, whole = 0, total * len(phases)
        for senders in phases:
            what = "Sending" if len(senders) > 1 else f"Sending from {ends[senders[0]]['name']}"
            for begin in range(0, total, self.piece):
                self.check_stop()
                seconds = min(self.piece, total - begin)
                self.show(f"{what} for {total} seconds…", past / whole, (past + seconds) / whole,
                          seconds, begin)
                try:
                    self.send(senders, seconds)
                except Fatal:
                    raise
                except Failure as err:
                    self.fail(f"after {past} seconds", str(err))
                    self.open()
                past += seconds
                self.save()

    def summarize(self):
        ends = self.results["ends"]
        rates = [sum(r["rates"]) / len(r["rates"]) for r in ends if r["rates"]]
        if not rates:
            return ""
        failed = sum(r[k] for r in ends for k in ("errors", "lost", "wrong"))
        latency = self.results["latency"]
        return ", ".join([
            f"{' and '.join(f'{r / 1e9:.1f}' for r in rates)} Gb/s",
            *([f"round trip {latency['typical']:.1f} µs"] if latency else []),
            f"{failed} errors" if failed else "no errors"])


def create(collector, data, spec, who):
    """Returns the test. Raises Refused if it is not possible to run it."""
    return {"link": LinkTest, "data": DataTest}[spec["test"]](collector, data, spec, who)
