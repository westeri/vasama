# SPDX-License-Identifier: MIT
"""Tests that consist of many changes. The collector runs these, so the page can be closed."""

import argparse
import concurrent.futures
import contextlib
import json
import threading
import time
import traceback

from . import history, lab, links
from .lab import NO_ANSWER, NO_RESULT
from .links import Refused
from .spec import packets
from .topology import ERRORS

SETTLE = 3  # The driver is still setting up the link
LINK_WAIT = 30  # For the link to come back after something failed
BACK_TIME = 60  # For the devices, hubs can have many behind them
INTERVAL = 0.5
MIDDLE = 0.5  # Part of the sleep when something is done during it
LOG_WAIT = 1  # Until the last messages from the kernel are here
SAVE = 10
MAX_SAVES = 10
# The change may have been done, or it is done later.
UNKNOWN_RESULTS = (NO_RESULT, NO_ANSWER)


class Failure(Exception):
    """The test did not pass."""


class Fatal(Failure):
    """There is no point to continue even if it was asked."""


class Stopped(Exception):
    """Somebody asked to stop."""


# Settings


class Setting:
    """Label is for the page, it is not there without one. Option and help are for the command line.

    When is name of another setting, this is shown only if that is set. Warning is shown when this is
    set.
    """

    kind = None

    def __init__(self, name, label, default, option, help, when=None, warning=None):
        self.name, self.label, self.default, self.option = name, label, default, option
        self.help, self.when, self.warning = help, when, warning

    @property
    def command(self):
        return self.option, self.help

    def is_valid(self, value):
        raise NotImplementedError

    def describe(self):
        return {"name": self.name, "kind": self.kind, "label": self.label, "default": self.default,
                "when": self.when, "warning": self.warning}

    def add_option(self, parser, **values):
        parser.add_argument(*self.option, dest=self.name, default=self.default, help=self.help, **values)


class Number(Setting):
    """Choices are values and texts for the page, others can be used from the command line."""

    kind = "number"

    def __init__(self, name, label, default, option, help, low, high, choices=(), metavar="COUNT", **values):
        super().__init__(name, label, default, option, help, **values)
        self.low, self.high, self.choices, self.metavar = low, high, choices, metavar

    def is_valid(self, value):
        return lab.matches(value, int) and self.low <= value <= self.high

    def describe(self):
        return {**super().describe(), "low": self.low, "high": self.high, "choices": self.choices}

    def add_option(self, parser):
        super().add_option(parser, type=int, metavar=self.metavar)


class Flag(Setting):
    """If this is set by default the command line has also --no- option. Rules are shown in the page."""

    kind = "flag"

    def __init__(self, name, label, option, help, default=False, rules=(), **values):
        super().__init__(name, label, default, option, help, **values)
        self.rules = rules

    def is_valid(self, value):
        return isinstance(value, bool)

    def add_option(self, parser):
        super().add_option(parser, action=argparse.BooleanOptionalAction if self.default else "store_true")

    def describe(self):
        return {**super().describe(), "rules": self.rules}


class Choice(Setting):
    """One of the choices, that are values and texts. The first one is the default.

    The option takes one of the words, they are the values they mean.
    """

    kind = "choice"

    def __init__(self, name, label, choices, option, help, words, **values):
        super().__init__(name, label, choices[0][0], option, help, **values)
        self.choices, self.words = choices, words

    def is_valid(self, value):
        # True is equal to 1.
        return any(type(value) is type(v) and value == v for v, _ in self.choices)

    def describe(self):
        return {**super().describe(), "choices": self.choices}

    def add_option(self, parser):
        def convert(word):
            if word not in self.words:
                raise ValueError(word)
            return self.words[word]
        convert.__name__ = self.name  # For the message if there is no such word
        super().add_option(parser, type=convert, metavar="|".join(self.words))


class Ports(Setting):
    """Ports of the switch in the order they are used, None is all of them."""

    kind = "ports"

    def __init__(self, name, label, option, help, **values):
        super().__init__(name, label, None, option, help, **values)

    def is_valid(self, value):
        return value is None or lab.matches(value, [str]) and len(set(value)) == len(value)

    def add_option(self, parser):
        super().add_option(parser, type=lambda text: text.split(","), metavar="PORT,PORT")


def spec_setting(kind):
    """Setting for the tests that use traced(), kind tells which of the rules in spec.packets are used."""
    return Flag("spec", "Check against the USB4 specification", ("--spec",),
                "trace the control packets and check that the routers follow the USB4 specification, on by "
                "default", default=True,
                rules=[{"section": r.section, "rule": r.title} for r in packets.RULES[kind]])


# Tests


class Run:
    """One test of a link. This does everything through the collector.

    The tests are in their own files in the tests directory. Each tells what it is and what can be
    set, and the page and the command line are made from that. Execute does the test and summarize
    tells the result in a few words.
    """

    name = None  # In the command line
    title = None  # Name of the link or the hosts comes after this
    button = None  # The page has "Test" before these
    help = None  # In the command line
    text = None  # In the page
    danger = False  # Does it always disconnect something
    target = "link"  # Or hosts or switch
    switch = None  # Name of it
    counts_errors = False  # Are errors of the link during the test in the results
    settings = ()
    common = (
        Flag("keep_going", "Keep going if something fails", ("-k", "--keep-going"),
             "count the failures and continue, ends only if the link or a host stays down, or a kernel "
             "crashes"),
        Flag("strict", None, ("--strict",), "warnings, such as the ones from the kernels, make the test fail too"),
    )

    def __init__(self, collector, data, link, settings, who):
        self.link = link
        self.prepare(collector, data, link["name"], {e["host"] for e in link["ends"]}, settings, who)

    def prepare(self, collector, data, target, hosts, settings, who):
        """No other test can use the hosts at the same time."""
        self.collector, self.who = collector, who
        self.test, self.settings = self.name, settings
        self.title = f"{self.title} {target}"
        self.hosts = sorted(hosts)
        hosts = {h["name"]: h for h in data["hosts"]}
        self.number = None
        self.time = time.time()
        self.end = None
        self.outcome, self.reason, self.summary = "running", "", ""
        self.stop = threading.Event()
        self.lock = threading.Lock()  # For the results and progress
        # States are ID and time of what was saved of each host, at the first failure or after this passed.
        self.results = {"failures": [], "kernel": [], "drops": 0, "values": [], "states": {},
                        "kernels": {name: hosts[name]["kernel"] for name in self.hosts},
                        "builds": {name: hosts[name].get("build") for name in self.hosts}}
        if settings.get("spec"):
            self.results["spec"] = {"rules": [], "skipped": 0, "untraced": {}}
        self.failed_states = {}  # ID and time of what was saved when a change failed, the test may still continue
        self.saves = 0
        self.disconnects = 0  # How many times this has disconnected the link
        self.uuids = {(h["name"], n["id"]): n["uuid"] for h in data["hosts"] for n in h["nodes"]}
        self.errors = {}  # In the hardware when this started
        self.step = {"text": "Starting…", "part": 0, "next": 0, "seconds": 0, "passed": None}
        self.stepped = self.saved = time.monotonic()
        self.last = None  # Message in the kernel logs

    @classmethod
    def all_settings(cls):
        own = {s.name for s in cls.settings}
        return [*cls.settings, *(s for s in cls.common if s.name not in own)]

    @classmethod
    def check(cls, data, link):
        """Raises Refused if this cannot be run on the link."""

    @classmethod
    def describe(cls):
        """Returns what the page needs."""
        return {"name": cls.name, "title": cls.title, "button": cls.button, "text": cls.text,
                "danger": cls.danger, "settings": [s.describe() for s in cls.all_settings() if s.label]}

    def execute(self):
        raise NotImplementedError

    def summarize(self):
        """Returns the result in a few words."""
        found = {}
        for v in self.results["values"]:
            found.setdefault((v["label"], v["unit"]), []).append(v["value"])
        return ", ".join(f"{label} {min(values):.3g} – {max(values):.3g} {unit}"
                         for (label, unit), values in found.items())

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

    def try_change(self, host, command):
        """Makes one change, returns the result. It is not a failure if it was not done."""
        try:
            return self.collector.make_change(host, command, self.who, self)
        except Refused as err:
            return {"done": False, "message": str(err), "margins": [], "time": time.time()}

    def change(self, host, command):
        """Same as above but ends the test if the kernel has crashed."""
        result = self.try_change(host, command)
        self.check_kernel()
        return result

    def change_all(self, commands):
        """Makes a change on each host at the same time. Returns the results of the hosts."""
        with concurrent.futures.ThreadPoolExecutor(len(commands)) as pool:
            return dict(zip(commands, pool.map(self.change, commands, commands.values())))

    @contextlib.contextmanager
    def traced(self, hosts, check):
        """Checks the control packets of what is done with this, if it is on in the settings.

        Check gets the trace and the devices of each host, see spec.packets. The test is done even if
        it is not possible to trace.
        """
        if not self.settings.get("spec"):
            yield
            return
        nodes = {h["name"]: h["nodes"] for h in self.collector.topology()["hosts"]}
        started = []
        try:
            untraced = self.results["spec"]["untraced"]
            for name in hosts:
                if name in untraced:
                    continue
                result = self.try_change(name, {"operation": "trace", "enabled": True})
                if result["done"]:
                    started.append(name)
                else:
                    with self.lock:
                        untraced[name] = result["message"]
                    if result["message"] in UNKNOWN_RESULTS:
                        self.stop_trace(name)
                self.check_kernel()
            yield
        finally:
            # It must not be left on whatever happened.
            problems = [p for p in (self.check_trace(name, nodes[name], check, len(started) > 1) for name in started) if p]
        if problems:
            raise Failure("; ".join(problems))

    def stop_trace(self, name):
        end = time.monotonic() + LINK_WAIT
        while True:
            result = self.try_change(name, {"operation": "trace", "enabled": False})
            # The host may not have connected again yet.
            if result["done"] or time.monotonic() > end:
                return result
            time.sleep(INTERVAL)

    def check_trace(self, name, nodes, check, many):
        """Stops tracing and checks what is there. Returns the reason if that was not possible."""
        result = self.stop_trace(name)
        if not result["done"]:
            return f"could not stop tracing {name}: {result['message']}"
        if not result["trace"]:
            return f"{name}: {result['message']}"
        trace = self.collector.database.find_trace(result["trace"])
        # Something that is missing would look like the router did not send it.
        found = [] if trace["lost"] else check(trace, nodes)
        if many:
            # The routers have the same names in all of them.
            found = [{**r, "problems": [f"{name} {p}" for p in r["problems"]]} for r in found]
        with self.lock:
            spec = self.results["spec"]
            if trace["lost"]:
                spec["skipped"] += 1
            else:
                spec["rules"] = packets.add(spec["rules"], found)
        if not trace["lost"] and not any(r["failed"] for r in found):
            # There can be many, and the earlier ones are removed when there are too many.
            self.collector.database.remove_trace(result["trace"])
        return None

    def use_switch(self, name, port):
        """Connects the port of the switch, or nothing if it is None."""
        try:
            self.collector.set_switch(name, port, self.who, self)
        except Refused as err:
            raise Failure(str(err)) from None

    def connected(self, data):
        """Returns what the test can disconnect, see links.behind()."""
        return links.behind(data, self.link)

    def missing(self, expected):
        """Returns what is different from what was connected."""
        found, problems = self.connected(self.collector.topology()), []
        for key, old in sorted(expected.items(), key=lambda e: e[1]["name"]):
            if key not in found:
                problems.append(f"{old['name']} did not come back")
            elif links.is_slower(found[key]["link"], old["link"]):
                problems.append(f"link of {old['name']} is {history.speed(found[key]['link'])}, "
                                f"it was {history.speed(old['link'])}")
        return problems

    def check_kernel(self):
        found = self.collector.crashes(self.last)["findings"]
        with self.lock:
            self.results["kernel"] = [f for f in found if f["host"] in self.hosts]
        crashed = self.crashed()
        if crashed:
            raise Fatal(f"the kernel of {' and '.join(crashed)} crashed")

    def crashed(self):
        return sorted({f["host"] for f in self.results["kernel"] if f["severity"] == "error"})

    def add_state(self, host, number, time):
        """The first failure is the most interesting one."""
        with self.lock:
            self.results["states"].setdefault(host, {"id": number, "time": time})

    def save_states(self, reason="failed"):
        """Saves how the hosts are after a failure. It is likely the same if there are many."""
        for host, saved in self.failed_states.items():
            self.add_state(host, *saved)
        if self.saves < MAX_SAVES:
            self.saves += 1
            left = [h for h in self.hosts if h not in self.failed_states]
            if left:
                with concurrent.futures.ThreadPoolExecutor(len(left)) as pool:
                    for host, saved in zip(left, pool.map(lambda h: self.collector.save_tested(h, reason), left)):
                        if saved:
                            self.add_state(host, *saved)
        self.failed_states.clear()

    def save_last_states(self):
        """If this fails the next time, the states can be compared to these."""
        if self.outcome == "passed":
            self.saves = 0
        elif self.outcome != "failed" or self.saves:
            return
        # These did not make the test fail.
        self.failed_states.clear()
        self.show("Saving states of the hosts…", 1)
        self.save_states(self.outcome)

    def fail(self, where, reason):
        """Returns only if it is fine to continue."""
        self.save_states()
        with self.lock:
            self.results["failures"].append({"time": time.time(), "where": where, "reason": reason})
        if not self.settings["keep_going"]:
            raise Fatal(reason)
        self.wait_link()

    def repeat(self, count):
        for number in range(1, count + 1):
            self.check_stop()
            yield number
            self.save()

    @contextlib.contextmanager
    def attempt(self, where):
        """What is done with this can fail without ending the test, if that is wanted."""
        self.failed_states.clear()
        try:
            yield
        except Fatal:
            raise
        except Failure as err:
            self.fail(where, str(err))

    def add_value(self, label, value, unit):
        """Adds something that was measured, the page draws these."""
        with self.lock:
            self.results["values"].append({"time": time.time(), "label": label, "value": value, "unit": unit})

    down = "the link stayed down"

    def is_up(self, data):
        return any((link["ends"], link["peers"], link["device"])
                   == (self.link["ends"], self.link["peers"], self.link["device"]) for link in links.links(data))

    def wait_link(self):
        """Waits until all the hosts are there and see the link again."""
        end = time.monotonic() + LINK_WAIT
        while True:
            self.wait(min(SETTLE, LINK_WAIT))
            data = self.collector.topology()
            online = {h["name"] for h in data["hosts"] if h["online"]}
            if online.issuperset(self.hosts) and self.is_up(data):
                return
            if time.monotonic() > end:
                raise Fatal(self.down)

    def count_drops(self):
        """Returns how many times the link went down without a reason."""
        devices = self.link["peers"] or [self.link["device"]]
        removed = [self.collector.database.removed(d["host"], d["device"], self.time) for d in devices]
        return max(0, max(removed) - self.disconnects)

    def read_errors(self):
        """Returns the errors that the ports of the link have counted."""
        found = {}
        for e in self.link["ends"] if self.counts_errors else []:
            uuid = self.uuids.get((e["host"], e["node"]))
            if not uuid or e["adapter"] is None:
                continue
            try:
                read = self.collector.read_registers(e["host"], {
                    "operation": "registers", "device": e["node"], "uuid": uuid, "adapter": e["adapter"],
                    "space": "config", "retimer": None})
            except (Refused, ValueError):
                continue  # These are only additional information
            values = {r["name"]: r["values"][0] for r in read["registers"] if r["name"] in ERRORS.values()}
            if len(values) == len(ERRORS):
                found[e["host"], e["node"], e["adapter"]] = {k: values[name] for k, name in ERRORS.items()}
        return found

    def count_errors(self, drops):
        """Finds out how many errors there were during the test.

        There are always some when the link goes down, and the hardware can clear these then.
        """
        if not self.errors or drops or self.disconnects:
            return
        found = []
        for (host, node, adapter), after in self.read_errors().items():
            before = self.errors.get((host, node, adapter))
            if before and all(after[k] >= before[k] for k in after):
                found.append({"host": host, "node": node, "adapter": adapter,
                              **{k: after[k] - before[k] for k in after}})
        with self.lock:
            self.results["errors"] = found

    def run(self):
        stopped, reasons = False, []
        try:
            self.errors = self.read_errors()
            self.execute()
        except Stopped:
            stopped = True
        except Failure as err:
            reasons = [str(err)]
            if not self.results["failures"]:
                self.save_states()
        except Exception as err:  # Must not be left running
            traceback.print_exc()
            reasons = [f"the collector failed: {err}"]
        try:
            self.finish(stopped, reasons)
        except Exception as err:
            traceback.print_exc()
            self.outcome, self.reason = "failed", f"the collector failed: {err}"
        self.end = time.time()
        try:
            self.save_last_states()
        except Exception:  # The result is known already
            traceback.print_exc()

    def find_warnings(self):
        """Returns what is not right in the results even if nothing failed."""
        return []

    def finish(self, stopped, reasons):
        self.show("Checking the kernel logs…", 1)
        time.sleep(LOG_WAIT)
        try:
            self.check_kernel()
        except Fatal as err:
            if str(err) not in reasons:
                reasons.append(str(err))
        failures, drops = self.results["failures"], self.count_drops()
        self.count_errors(drops)
        if failures and reasons[:1] == [failures[-1]["reason"]]:
            reasons[0] += f" ({failures[-1]['where']})"
        elif failures:
            first = failures[0]
            reasons.insert(0, f"{len(failures)} failed, the first one was {first['where']}: {first['reason']}")
        if drops:
            reasons.append(f"the link went down {drops} time{'s' if drops > 1 else ''}")
        broken = [r for r in self.results.get("spec", {"rules": []})["rules"] if r["failed"]]
        if broken:
            reasons.append(f"{len(broken)} rule{'s' if len(broken) > 1 else ''} of the USB4 specification failed")
        warned = sorted({f["host"] for f in self.results["kernel"]} - set(self.crashed()))
        warnings = [f"the kernel of {' and '.join(warned)} reported warnings"] if warned else []
        warnings += self.find_warnings()
        if self.settings["strict"]:
            reasons += warnings
        with self.lock:
            self.results["drops"] = drops
            self.outcome = "failed" if reasons else "stopped" if stopped else "passed"
            self.reason = "; ".join(reasons or warnings)
            self.summary = self.summarize()


class HostRun(Run):
    """Test of one or more hosts. The other hosts that are connected to these are part of it too."""

    target = "hosts"
    link = None
    down = "a host stayed offline"
    same_boot = True  # See links.around()

    def __init__(self, collector, data, names, settings, who):
        self.names = names
        others = {e["host"] for ends in data["connections"] if any(e["host"] in names for e in ends) for e in ends}
        online = {h["name"] for h in data["hosts"] if h["online"]}
        self.prepare(collector, data, " and ".join(names), {*names, *(others & online)}, settings, who)
        # The result is in the history of the first one.
        self.hosts.sort(key=lambda name: name not in names)
        # The agent of some of them may be too old.
        self.read = [h["name"] for h in data["hosts"] if h["name"] in self.hosts and h["refreshable"]]

    @classmethod
    def check(cls, data, host):
        """Raises Refused if this cannot be run on the host."""

    def connected(self, data):
        return links.around(data, self.names, self.same_boot)

    def is_up(self, data):
        return True

    def count_drops(self):
        return 0  # There is no single link to look at

    def suspend(self, state, seconds, during=None):
        """Suspends the hosts, returns how each of them slept.

        During is called in the middle of the sleep. It can wake up the hosts, that is not a failure.
        """
        middle = seconds * MIDDLE

        def use():
            time.sleep(middle)
            during()

        command = {"operation": "suspend", "state": state, "seconds": seconds}
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            task = pool.submit(use) if during else None
            results = self.change_all({name: command for name in self.names})
            if task:
                task.result()
        problems = []
        for name, result in results.items():
            if not result["done"]:
                problems.append(f"{name}: {result['message']}")
                continue
            sleep = result["sleep"]
            # It takes a moment before the host really sleeps.
            if sleep["woken"] and not (during and sleep["seconds"] >= middle - SETTLE):
                problems.append(f"{name} woke up after {sleep['seconds']:.0f} s because of {sleep['woken']}")
                continue
            if sleep["resume"] is not None:
                self.add_value(f"Resume of {name}", sleep["resume"], "s")
            if sleep["hardware"] is not None:
                self.add_value(f"Time in the lowest power state, {name}", sleep["hardware"], "%")
        if problems:
            raise Failure("; ".join(problems))
        return {name: result["sleep"] for name, result in results.items()}

    def read_again(self, resumed):
        """What there is from before the suspend tells nothing."""
        end = time.monotonic() + BACK_TIME
        asked = set()
        while True:
            hosts = {h["name"]: h for h in self.collector.topology()["hosts"]}
            # Only what is connected is known during tracing.
            asked.update(name for name in self.read if hosts[name]["tracing"])
            for name in set(self.read) - asked:
                try:
                    self.collector.read_topology(name)
                    asked.add(name)
                except Refused:
                    pass  # The network may not work yet
            # The time has only full seconds.
            old = [n for n in self.read if n not in asked or not hosts[n]["tracing"] and (
                not hosts[n]["complete"] or (hosts[n]["time"] or 0) < resumed - 1)]
            if not old:
                return
            if time.monotonic() > end:
                raise Failure(f"{' and '.join(old)} did not tell what is connected after the resume")
            self.wait(INTERVAL)

    def wait_back(self, expected):
        """Waits until all of these are connected again, and at least as fast as before."""
        end = time.monotonic() + BACK_TIME
        while problems := self.missing(expected):
            if time.monotonic() > end:
                raise Failure(", ".join(problems))
            self.wait(INTERVAL)

    def wait_settled(self, seconds):
        """Waits until nothing has changed for this long, returns what is connected."""
        found, since = self.connected(self.collector.topology()), time.monotonic()
        while time.monotonic() - since < seconds:
            self.wait(INTERVAL)
            now = self.connected(self.collector.topology())
            if now != found:
                found, since = now, time.monotonic()
        return found

    def wait_connected(self, expected, before=()):
        """Waits until exactly this is connected, see links.compare()."""
        end = time.monotonic() + BACK_TIME
        while problems := links.compare(self.connected(self.collector.topology()), expected, before):
            if time.monotonic() > end:
                raise Failure(", ".join(problems))
            self.wait(INTERVAL)


class SwitchRun(HostRun):
    """Test of a switch. The host where it is, and what is connected to that, are part of it."""

    target = "switch"

    def __init__(self, collector, data, switch, settings, who):
        self.switch, place = switch["name"], switch["place"]
        # It can be in any of them if it is not known.
        names = [place["host"]] if place else [h["name"] for h in data["hosts"] if h["online"]]
        super().__init__(collector, data, names, settings, who)
        self.title = f"{type(self).title} {self.switch}"

    def select(self, port):
        self.use_switch(self.switch, port)

    @classmethod
    def check(cls, data, switch):
        """Raises Refused if this cannot be run on the switch."""
        if switch["port"] is None:
            raise Refused(f"nothing is connected with {switch['name']}")
        if not any(h["online"] for h in data["hosts"]):
            raise Refused("there are no hosts online")
