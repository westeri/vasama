# SPDX-License-Identifier: MIT
"""Collects topologies from the agents and shows them.

Agents identify themselves with a key they have created. Only hash of it is
kept here, and nothing is accepted from an agent before it is approved.
"""

import argparse
import base64
import binascii
import collections
import contextlib
import hashlib
import hmac
import http.server
import json
import math
import os
import pathlib
import re
import secrets
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

from . import (certificates, changes, checks, compare, counters, database, expected, export,
               history, image, kernellog, kernels, lab, links, linkups, live, names, notify, page,
               power, registers, report, search, states, streams, strips, suspend, switches, tests, traces,
               trends, users)
from .links import Refused

MAX_STATE = 4 << 20
MAX_RESULT = 16 << 20
# What the page can do with the hosts and what needs the password for changes.
CHANGES = ("changeable", "testable", "suspendable", "hibernatable", "rebootable", "stoppable", "disk_readable",
           "traceable", "countable", "clearable", "writable", "outlet")
MAX_PENDING = 100
MAX_SAME_ADDRESS = 10  # Of the pending ones, so that one system cannot prevent the others
PENDING_TIMEOUT = 600
OFFLINE = 75  # Agents send something at least every 30 s
SWITCH_TIME = 30  # How long it can take until the devices behind a switch are there
CUT_TIME = 10  # Power supplies can keep the host running for a while
OUTLET_TIME = 10  # How often it is checked which outlets are on
LONG_POLL = 25
SHOWN_EVENTS = 200
MAX_EVENTS = 2000
MAX_RUNS = 200
MAX_TEXT = 200  # What is searched
SWITCH_CHECK_TIME = 1
WRITE_SIZE = 1 << 16
JITTER = 1
CLOCK_COUNT = 50
CLOCK_CHANGED = 1  # Seconds, the clock of the host was set
SETTLED = 30  # A tunnel can be created when the state is read, and then it is read again
SAME_READ = 0.5  # The topology can look newer than the state that was read at the same time
MAX_CHECKED = 200
# The page of tbtrace is not trusted, this way it cannot use the collector.
PAGE_POLICY = ("sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; "
               "style-src 'unsafe-inline'; img-src data:")

MAX_CHANGE = 4096
MAX_REGISTERS = 20000
MAX_NOTE = 500
READ_WAIT = 10  # For the previous one to complete
POLL_TIMEOUT = 10  # Agents that allow changes wait for them all the time
START_TIMEOUT = 5  # Never do these late, something else can be connected then
RESULT_TIMEOUT = 45
SAVE_TRIES, SAVE_PAUSE = 5, 5

MAX_MESSAGES = 500
MAX_HOSTS = 100
# Time of the agent when it was sent, None if the messages are not new.
CRASH = {"now": (int, float), "messages": [
    {"time": (int, float), "timestamp": (int, float), "level": int, "text": str}]}
LOG = {"boot": str, "now": (int, float, type(None)), "messages": [kernellog.MESSAGE]}


class Store:
    """Files of the collector."""

    def __init__(self, directory):
        self.directory = pathlib.Path(directory)
        self.certificate = self.directory / "collector.pem"
        self.server_certificate = self.directory / "server.pem"  # Has the private key too
        self.password = self.directory / "password"
        self.change_password = self.directory / "change-password"
        self.users = self.directory / "users.json"
        self.database = self.directory / "vasama.db"
        self.events = self.directory / "history.jsonl"  # Moved to the database
        self.changes = self.directory / "changes.jsonl"
        self.image_secret = self.directory / "image-secret"
        self.agents = self.directory / "agents.json"
        self.pending = self.directory / "pending.json"
        self.switches = self.directory / "switches.json"  # Written by the user
        self.strips = self.directory / "strips.json"  # This too
        self.positions = self.directory / "switch-positions.json"
        self.places = self.directory / "switch-places.json"
        self.identities = self.directory / "switch-identities.json"
        self.expected = self.directory / "expected.json"

    def read(self, path):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def write(self, path, data):
        # The other process must never see a partial file.
        fd, name = tempfile.mkstemp(dir=self.directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(data if isinstance(data, str) else json.dumps(data, indent=2) + "\n")
            os.replace(name, path)
        except BaseException:
            os.unlink(name)
            raise

    def create(self, names):
        """Creates certificates for the given names and IP addresses."""
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.certificate.exists():
            raise FileExistsError(f"{self.certificate} exists already")
        authority, server = certificates.create(self.directory, names)
        self.write(self.server_certificate, server)
        self.write(self.certificate, authority)
        self.write(self.password, secrets.token_urlsafe(16) + "\n")

    def replace_passwords(self):
        for path in (self.password, self.change_password):
            self.write(path, secrets.token_urlsafe(16) + "\n")

    def create_change_password(self):
        if not self.change_password.exists():
            self.write(self.change_password, secrets.token_urlsafe(16) + "\n")

    def create_image_secret(self):
        # The hosts need to be approved again if this changes.
        if not self.image_secret.exists():
            self.write(self.image_secret, secrets.token_hex(32) + "\n")


# What the agent must be able to do for each operation. The others work with all of them.
NEEDED = {
    "trace": "trace", "count-packets": "count", "clear-counters": "clear", "test-data": "data", "suspend": "suspend",
    "read-disks": "disks", "reboot": "reboot", "power-off": "power-off",
}
# The page uses these to know what can be done on the host.
CHANGEABLE = {
    "testable": "data", "suspendable": "suspend", "hibernatable": "hibernate", "rebootable": "reboot",
    "disk_readable": "disks", "stoppable": "power-off", "traceable": "trace", "countable": "count",
    "clearable": "clear",
}


class Collector:
    """State of all the hosts. This is used from many threads."""

    def __init__(self, store, notifier=None):
        self.store = store
        self.notifier = notifier or notify.Notifier()
        self.changed = threading.Condition()
        self.hosts = {}
        self.complete = {}  # Last ones that had tunnels too
        self.compared = {}  # Same as hosts but these have all the ports and adapters that are known
        self.saved = {}  # ID and contents of the last ones in the database
        self.database = database.Database(store.database)
        # Earlier versions used these.
        self.database.import_files(store.events, store.changes)
        self.expected = store.read(store.expected)  # What should be connected to each agent
        self.power = {}  # Runtime PM status, not in the topology because it changes often
        self.updated = {}  # Time of the last topology
        self.since = {}  # When each of the problems in the topology was seen the first time
        self.clocks = {}  # Last differences to the clock of each agent
        self.seen = {}
        self.pending = {}
        self.agents = {}
        self.online = {}
        self.polls = {}
        self.polled = {}
        self.allowed = {}  # What the agent said the last time
        self.version_of = {}  # Version of the agents
        self.agent_version = lab.agent_version()
        self.readable = set()  # Agents that can read registers
        self.changeable = set()  # Agents that allow changes
        self.writable = set()  # Agents that allow writing registers
        self.started = time.monotonic()
        self.awaited = []  # Hosts that have not sent anything after the start
        self.waited = False  # They had enough time for that
        self.requests = {}
        self.running = {}  # Name of the host: test that uses it
        self.stopping = False
        self.switches = {}
        try:
            self.switches = switches.load(store.switches)
        except (OSError, ValueError) as err:
            print(f"Could not use {store.switches}: {err}", file=sys.stderr)
        # There is no way to ask the switch, so this is what was connected the last time.
        self.positions = store.read(store.positions)
        # The switches can be anywhere, so this is the link that came or went away with each port.
        self.places = store.read(store.places)
        self.switched = {}  # The ones that were just used, see set_switch()
        self.identities = store.read(store.identities)  # See Switch.identity(), this is from when it was used
        self.missing = set()  # Switches that are not there now
        self.switching = set()
        for run in self.database.interrupt_runs():
            self.database.add_events(time.time(), run["hosts"][0],
                                     [("failed", run["title"], database.INTERRUPTED)])
            self.notifier.send("failed", f"{run['title']} failed", database.INTERRUPTED)
        self.strips = {}
        try:
            self.strips = strips.load(store.strips)
        except (OSError, ValueError) as err:
            print(f"Could not use {store.strips}: {err}", file=sys.stderr)
        self.outlets = {}  # Which of the outlets are on in each power strip, or why that is not known
        self.turning = set()  # Outlets that are used now
        self.checking = threading.Lock()
        self.checked = {}  # What was found from each state and trace
        self.problems = {}  # What is shown now
        self.modified = None
        # Not to be confused with the one before restart.
        self.instance = secrets.token_hex(4)
        self.version = 0
        store.write(store.pending, {})
        # These use the others, so they must be the last ones.
        if self.strips:
            threading.Thread(target=self.follow_outlets, daemon=True).start()
        if self.switches:
            threading.Thread(target=self.follow_switches, daemon=True).start()

    def refresh(self):
        """Updates what depends on time and on the other commands. Needs the lock."""
        try:
            modified = self.store.agents.stat().st_mtime_ns
        except FileNotFoundError:
            modified = None
        if modified != self.modified:
            before, self.agents = self.agents, self.store.read(self.store.agents)
            for i, agent in before.items():
                if i not in self.agents and self.online.get(i):
                    self.database.add_events(time.time(), agent["name"], [("removed", "Agent", "offline")])
            self.modified = modified
            self.version += 1

        now = time.time()
        online = {i: now - self.seen.get(i, 0) < OFFLINE for i in self.agents if i in self.hosts}
        if online != self.online:
            for i in online:
                # It can come back when the collector is not running.
                before = (self.online[i] if i in self.online
                          else self.database.offline_since(self.agents[i]["name"], now) is None)
                if online[i] != before:
                    change = ("added" if online[i] else "removed", "Agent",
                              "online" if online[i] else "offline")
                    self.database.add_events(now if online[i] else self.seen[i], self.agents[i]["name"],
                                     [change])
            self.online = online
            self.version += 1

        awaited = self.find_awaited(now)
        if not self.waited and time.monotonic() - self.started >= OFFLINE:
            self.waited = True
            # They went away when the collector was not running. Do not wait for them the next time.
            for name in awaited:
                self.database.add_events(now, name, [("removed", "Agent", "offline")])
            awaited = []
        if awaited != self.awaited:
            self.awaited = awaited
            self.version += 1

        # They do not wait when they are doing one.
        waiting = {i for i, t in self.polled.items()
                   if online.get(i) and (now - t < POLL_TIMEOUT or i in self.requests)}
        readable = {i for i in waiting if "registers" in self.allowed[i]}
        changeable = {i for i in waiting if "changes" in self.allowed[i]}
        writable = {i for i in waiting if "writes" in self.allowed[i]}
        if (readable, changeable, writable) != (self.readable, self.changeable, self.writable):
            self.readable, self.changeable, self.writable = readable, changeable, writable
            self.version += 1

        pending = {
            i: p for i, p in self.pending.items()
            if i not in self.agents and now - p["last_seen"] < PENDING_TIMEOUT
        }
        if pending.keys() != self.pending.keys():
            self.pending = pending
            self.store.write(self.store.pending, pending)
            self.version += 1

    def find_awaited(self, now):
        """Returns names of the hosts that should connect soon because they were online before."""
        if self.waited:
            return []
        return sorted(a["name"] for i, a in self.agents.items()
                      if i not in self.hosts and self.database.offline_since(a["name"], now) is None)

    def is_approved(self, agent, name, address):
        with self.changed:
            self.refresh()
            if agent in self.agents:
                self.seen[agent] = time.time()
                return True
            same = sum(p["address"] == address for p in self.pending.values())
            if agent in self.pending or len(self.pending) < MAX_PENDING and same < MAX_SAME_ADDRESS:
                new = agent not in self.pending
                self.pending[agent] = {
                    "host": name, "address": address, "last_seen": int(time.time())
                }
                if new:
                    self.store.write(self.store.pending, self.pending)
                    self.version += 1
                    self.changed.notify_all()
            return False

    def has_state(self, agent):
        with self.changed:
            return agent in self.hosts

    def clock_offset(self, agent, offset):
        """Returns how much the clock of the agent is behind.

        The offset is from the current request and has also the time it took to get here. That is
        different each time, so the smallest one is used. This way the packets and the messages of
        the kernel log stay in the right order.
        """
        with self.changed:
            last = self.clocks.setdefault(agent, collections.deque(maxlen=CLOCK_COUNT))
            if last and offset - min(last) > CLOCK_CHANGED:
                last.clear()
            last.append(offset)
            return min(last)

    def update(self, agent, host, age=0, offset=0):
        """Offset is how much the clock of the agent is behind."""
        # The agent only has these if they are true.
        flags = {k: isinstance(host, dict) and host.pop(k, False) is True for k in lab.FLAGS}
        lab.add_missing(host)
        lab.check_host(host)
        host.update(flags)
        if lab.matches(host["time"], (int, float)):
            host["time"] = round(host["time"] + offset, 1)
        with self.changed:
            if agent not in self.agents:
                return
            changes = []
            compared = host
            if agent in self.hosts:
                compared = history.keep_registers(self.compared[agent], host)
                changes += history.device_changes(self.compared[agent], compared)
                changes += history.bus_changes(self.compared[agent], compared)
            if host["complete"] and agent in self.complete:
                changes += history.tunnel_changes(self.complete[agent], host)
            now = time.time() - age
            # These come in the right order but how long it takes to get here is not always the same.
            if 0 < self.updated.get(agent, 0) - now < JITTER:
                now = self.updated[agent]
            name = self.agents[agent]["name"]
            self.save_topology(agent, name, host, now, changes)
            self.database.add_events(now, name, changes)
            # If saving failed the agent sends this again, and then the changes must still be found.
            self.updated[agent] = now
            self.compared[agent] = compared
            if host["complete"]:
                self.complete[agent] = host
            self.hosts[agent] = host
            self.version += 1
            self.refresh()
            self.follow_problems(agent)
            self.find_switches()
            self.changed.notify_all()

    def update_power(self, agent, devices):
        """The page asks for these, it is not loaded again when they change."""
        power.check(devices)
        with self.changed:
            self.power[agent] = devices

    def current_power(self):
        with self.changed:
            return {self.agents[i]["name"]: self.power[i]
                    for i, online in self.online.items() if online and i in self.power}

    def save_topology(self, agent, name, host, now, changes):
        """Saves the topology if it changed. Needs the lock."""
        host = {k: v for k, v in host.items() if k not in lab.FLAGS}
        # The name can be different after the agent is approved again.
        key = agent, name
        last = self.saved.get(key) or self.database.last_topology(name)
        replace = None
        if last and not changes:
            number, old = last
            lab.add_missing(old)
            if old["complete"] or not host["complete"]:
                if history.is_same(old, host):
                    self.saved[key] = last
                    return
            elif agent in self.hosts:
                # The same one, but now the ports and tunnels are known too.
                replace = number
        self.saved[key] = self.database.save_topology(now, name, host, replace), host

    def add_state(self, agent, contents, age=0):
        """Saves the full state that belongs to the topology that was sent right before this."""
        states.check_state(contents)
        with self.changed:
            if agent not in self.agents or agent not in self.hosts:
                return
            name = self.agents[agent]["name"]
            topology = self.topology_of(agent, name)
        if topology is not None:
            self.database.add_state(time.time() - age, name, topology, "change", contents)
            with self.changed:
                self.version += 1  # The page shows the last one
                self.changed.notify_all()
            self.update_problems(name)
            self.add_problem_events(name)
            self.check_settled(name, age)

    def find_problems(self, name, when):
        """Checks how the host was at the given time. Needs the checking lock."""
        return checks.add_kernel(self.check_state(name, when), self.database.warnings(name, when))

    def check_state(self, name, when):
        """Checks the state that was saved at the given time. Needs the checking lock.

        The state has the trace only if it was asked for. Use the last one there is, but only if it
        is from the same boot.
        """
        state = self.database.state_at(name, when)
        if state is None:
            return {**checks.nothing(name, "state of the host was not saved"), "trace": None}
        booted = self.database.boot_time(name, when)
        trace = self.database.trace_at(name, booted, when)
        # The same devices can be there after a boot.
        is_old = state["time"] < booted
        settled = self.is_settled(name, state)
        key = name, state["id"], is_old, trace, settled
        if key not in self.checked:
            try:
                contents = self.database.find_state(state["id"])[2]
                if not is_old and checks.has_trace(contents) and (not trace or trace[1] < state["time"]):
                    trace = found = None
                else:
                    found = self.trace_contents(trace[0]) if trace else (b"", None)
                result = checks.from_contents(name, contents, found, settled)
            except Exception as err:  # It can have anything and the page must still work
                result = checks.nothing(name, f"{err or type(err).__name__}"[:200])
            while len(self.checked) >= MAX_CHECKED:
                del self.checked[next(iter(self.checked))]
            self.checked[key] = {**result, "trace": trace and trace[0]}
        return self.checked[key]

    def is_settled(self, name, state):
        """Returns True if nothing changed right after the state was read."""
        read = state["time"] + SAME_READ
        changed = self.database.next_topology(name, read)
        if (changed or time.time()) - state["time"] >= SETTLED:
            return True
        # It was read again and nothing had changed for a while before that either.
        since = self.database.topology_time(name, read)
        return not changed and since is not None and state["time"] - since >= SETTLED

    def trace_contents(self, number):
        """Returns the raw trace, and time of the last packet."""
        entries = self.database.find_trace(number)["entries"]
        return self.database.find_raw_trace(number)[2], entries[-1]["time"] if entries else None

    def trace_log(self, trace, raw):
        """Returns lines of the kernel log at the time of the trace."""
        start = export.trace_start(raw, trace["entries"])
        if start is None:
            return []
        first, last = trace["entries"][0]["time"], trace["entries"][-1]["time"]
        return export.log_lines(self.database.messages(
            trace["host"], first - export.AROUND, last + export.AROUND), start)

    def export_trace(self, number):
        """Returns the trace with the registers and the kernel log, None if no state was saved."""
        trace = self.database.find_trace(number)
        state = trace and self.database.state_at(trace["host"], trace["time"])
        found = state and self.database.find_state(state["id"])
        if not found:
            return None
        raw = self.database.find_raw_trace(number)[2].decode(errors="replace")
        return export.trace_state(found[2], trace, raw, self.trace_log(trace, raw))

    def trace_page(self, number):
        """Returns the trace as a page of tbtrace, None if there is no such trace."""
        trace = self.database.find_trace(number)
        if trace is None:
            return None
        name = re.sub(r"[^\w.-]", "_", trace["host"]) + time.strftime("-%Y%m%d-%H%M%S", time.localtime(trace["time"]))
        state = self.export_trace(number)
        if state:
            return export.trace_page(name, state)
        # Names of the registers are not known.
        raw = self.database.find_raw_trace(number)[2]
        return export.trace_page(name, raw, self.trace_log(trace, raw.decode(errors="replace")))

    def current_problems(self, names):
        with self.checking:
            self.problems = {n: self.find_problems(n, time.time()) for n in names}
            return list(self.problems.values())

    def update_problems(self, name):
        """The page is loaded again only if there is something new to show."""
        with self.checking:
            before = self.problems.get(name)
            is_changed = before is not None and self.find_problems(name, time.time()) != before
        if is_changed:
            with self.changed:
                self.version += 1
                self.changed.notify_all()

    def check_settled(self, name, age=0):
        """Some of the problems are not told before this. Needed after each state because the last one is used."""
        timer = threading.Timer(max(SETTLED + 1 - age, 0), self.update_settled, (name,))
        timer.daemon = True
        timer.start()

    def update_settled(self, name):
        with contextlib.suppress(sqlite3.ProgrammingError):  # The database was closed
            self.update_problems(name)
            self.add_problem_events(name)

    def add_problem_events(self, name):
        """Adds the problems that were found or are gone to the history. The state must be settled."""
        now = time.time()
        with self.checking:
            state, last = self.database.state_at(name, now), self.database.last_topology(name)
            if not state or not last or not self.is_settled(name, state):
                return
            changes, errors = checks.problem_changes(
                self.database.open_problems(name), self.check_state(name, now), last[1]["nodes"])
            # Before anybody else can find the same ones.
            self.database.add_events(state["time"], name, changes)
        for what, message in errors:
            self.notifier.send("problem", f"{what} of {name}", f"{message}\n{time.ctime(state['time'])}")
        if changes:
            with self.changed:
                self.version += 1
                self.changed.notify_all()

    def follow_problems(self, agent):
        """Finds the problems in the topology. Needs the lock."""
        host = self.hosts[agent]
        if not host["complete"]:
            return
        before, now = self.since.get(agent), time.monotonic()
        self.since[agent] = since = {event: (before or {}).get(event, now) for event in live.events(host)}
        if before != {} or since:
            self.add_lasting_problems(agent)
        if since.keys() - (before or {}).keys():
            timer = threading.Timer(SETTLED + 1, self.update_lasting, (agent,))
            timer.daemon = True
            timer.start()

    def update_lasting(self, agent):
        with self.changed, contextlib.suppress(sqlite3.ProgrammingError):  # The database was closed
            if agent in self.agents and self.online.get(agent):
                self.add_lasting_problems(agent)

    def add_lasting_problems(self, agent):
        """Adds the problems to the history if they did not go away soon. Needs the lock."""
        name, host, limit = self.agents[agent]["name"], self.hosts[agent], time.monotonic() - SETTLED
        lasting = [event for event, since in self.since[agent].items() if since <= limit]
        gone, found = live.changes(self.database.open_problems(name), lasting, host)
        if not gone and not found:
            return
        now = time.time()
        # Nothing else may have changed, and then it would not be there when this time is opened.
        contents = {k: v for k, v in host.items() if k not in lab.FLAGS}
        self.saved[agent, name] = self.database.save_topology(now, name, contents, None), contents
        self.database.add_events(now, name, gone + found)
        self.version += 1
        self.changed.notify_all()
        for _, what, message in found:
            self.notifier.send("problem", f"{what} of {name}", f"{message}\n{time.ctime(now)}")

    def set_version(self, agent, version):
        with self.changed:
            if self.version_of.get(agent) != version:
                self.version_of[agent] = version
                self.version += 1
                self.changed.notify_all()

    def take_request(self, agent, allowed):
        """Waits until there is a request for the agent. Returns None if there is nothing."""
        poll = object()
        end = time.monotonic() + LONG_POLL
        with self.changed:
            self.allowed[agent] = allowed
            self.polls[agent] = poll
            # Only the last one gets it, the others can be from an agent that is not there any more.
            while agent in self.agents and self.polls[agent] is poll:
                self.polled[agent] = time.time()
                self.refresh()
                request = self.requests.get(agent)
                if request and not request["started"]:
                    request["started"] = True
                    self.changed.notify_all()
                    return {"id": request["id"], "command": request["command"]}
                left = end - time.monotonic()
                if left <= 0:
                    break
                self.changed.wait(min(left, 1))
        return None

    def set_result(self, agent, result, offset=0):
        """Offset is how much the clock of the agent is behind."""
        def matches(command):
            if traces.is_read(command):
                return "trace" in result
            if states.is_read(command):
                return "state" in result
            return ("registers" if registers.is_read(command) else "margins") in result

        if isinstance(result, dict):
            changes.add_missing(result.get("margins"))
            for d in result["data"] if isinstance(result.get("data"), list) else []:
                if isinstance(d, dict):
                    d.setdefault("latency", None)  # The first agents did not have it
        if not any(lab.matches(result, r) for r in (
                changes.RESULT, changes.DATA_RESULT, changes.SLEEP_RESULT, changes.DISK_RESULT, registers.RESULT,
                traces.RESULT, states.RESULT)):
            raise ValueError("unexpected data")
        if len(result.get("margins", [])) > changes.MAX_MARGINS:
            raise ValueError("too many margins")
        if len(result.get("data", [])) > 2:
            raise ValueError("too many results")
        if len(result.get("registers", [])) > MAX_REGISTERS:
            raise ValueError("too many registers")
        if result.get("state") is not None:
            states.check_state(result["state"])
        if result.get("trace"):
            traces.check(result["trace"])
            for e in result["trace"]["entries"]:
                e["time"] = round(e["time"] + offset, 6)
        with self.changed:
            request = self.requests.get(agent)
            if (request and request["id"] == result["id"]
                    and matches(request["command"])):
                request["result"] = result
                self.changed.notify_all()

    def log_change(self, name, action, command, who, message="", margins=(), data=(), run=None):
        """Returns time of the event. Needs the lock."""
        now = time.time()
        what = changes.describe(command)
        self.database.add_change(now, name, who, action, command, message, margins, data)
        if run:
            return now  # There is only one event of the whole test
        if streams.is_test(command) and (
                action == "requested" or action == "done" and not streams.describe_data(data)
                or message == streams.IN_USE):
            return now  # There are many of these in one test
        details = (message or changes.describe_margins(margins) or streams.describe_data(data)
                   or f"by {who}")
        self.database.add_events(now, name, [(action, what, details)])
        self.version += 1
        self.changed.notify_all()
        return now

    def change(self, name, command, who):
        """Makes a change on a host and waits for the result."""
        result = self.make_change(name, command, who)
        del result["time"], result["trace"]
        return result

    def make_change(self, name, command, who, run=None):
        """Run is the test this is part of. Returns time of the change and ID of the trace too."""
        changes.check(command)
        with self.changed:
            self.refresh()
            agent = self.find_agent(name)
            if registers.is_write(command):
                if agent not in self.writable:
                    raise Refused("writing registers is not allowed on this host")
            elif agent not in self.changeable:
                raise Refused("changes are not allowed on this host")
            needed = NEEDED.get(command["operation"])
            if suspend.is_suspend(command) and command["state"] == suspend.HIBERNATE:
                needed = "hibernate"
            if needed and needed not in self.allowed[agent]:
                raise Refused("tbtools, the kernel or the agent of this host is not able to do this"
                              if needed == "count" else "the agent is too old for this")
            # The test can be looked at while it is running.
            if not changes.is_trace(command):
                self.check_running([name], run)
            # It must not fail if somebody reads something at the same time.
            self.wait_previous(agent, only_reads=run is None, limit=RESULT_TIMEOUT if run else READ_WAIT)
            if not changes.is_trace(command):
                self.check_running([name], run)  # It can have been started when this was waiting
            # If this fails, for example because the disk is full, nothing is done.
            self.log_change(name, "requested", command, who, run=run)
            request = self.add_request(agent, command)
            requested = time.time()
            self.wait_result(agent, request, suspend.time_limit(command) if suspend.is_suspend(command) else 0)
            result = request["result"]
            if not result:
                result = {"done": False, "margins": [], "message": lab.NO_RESULT
                          if request["started"] else "the host did not answer, nothing was done"}
            trace = None
            if result["done"] and changes.is_trace(command) and agent in self.hosts:
                # The host tells this too but it takes a while.
                self.hosts[agent]["tracing"] = command["enabled"]
            if result["done"] and counters.is_command(command) and agent in self.hosts:
                self.hosts[agent]["counting"] = command["enabled"]
            if result["done"] and command == {"operation": "trace", "enabled": False}:
                # The change was successful even if this is not.
                try:
                    trace = self.read_trace(agent, name, requested)
                except Refused as err:
                    result = {**result, "message": f"could not read the trace: {err}"}
            now = self.log_change(name, "done" if result["done"] else "failed", command, who,
                                  result["message"][:200], result["margins"], result.get("data", []), run)
            contents = None
            if request["result"] and self.is_failure(command, result) and "state" in self.allowed[agent]:
                # Before the next step of the test changes anything.
                try:
                    contents = self.read_state(agent, states.PLAIN)
                    topology = self.topology_of(agent, name)
                except Refused as err:
                    print(f"Could not save state of {name}: {err}", file=sys.stderr)
        if contents:
            number = self.database.add_state(now, name, topology, "failed", contents)
            self.check_settled(name)
            if run:
                run.failed_states[name] = number, now
        kept = ("done", "message", "margins", "data", "sleep", "disks")
        return {**{k: result[k] for k in kept if k in result}, "time": now, "trace": trace}

    def current_switches(self, data):
        """Port is None if nothing is connected, and place if nothing is seen there. Needs the lock."""
        ends = [e for link in links.links(data) for e in link["ends"]]
        found = []
        for name, switch in self.switches.items():
            port = self.positions.get(name)
            place = self.places.get(name, {}).get(port)
            found.append({"name": name, "ports": list(switch.ports), "port": port,
                          "known": name in self.positions, "missing": name in self.missing,
                          "place": place if place in ends else None})
        return found

    def follow_switches(self):
        while True:
            try:
                self.check_switches()
            except OSError as err:  # The disk can be full, but this must continue after that
                print(f"Could not check the switches: {err}", file=sys.stderr)
            time.sleep(SWITCH_CHECK_TIME)

    def check_switches(self):
        """Forgets what is connected if the switch was without power."""
        # This can take a while if something is wrong with the USB, so the others must not wait for it.
        used = dict(self.identities)
        found = {name: s.identity() for name, s in self.switches.items()}
        with self.changed:
            # Not the ones that were used at the same time.
            found = {name: identity for name, identity in found.items()
                     if name not in self.switching and used.get(name) == self.identities.get(name)}
            missing = {name for name, identity in found.items() if identity == ""}
            lost = {name for name, identity in found.items()
                    if name in self.positions and identity != self.identities.get(name)}
            if lost:
                for name in lost:
                    del self.positions[name]
                self.store.write(self.store.positions, self.positions)
            if lost or missing != self.missing:
                self.missing = missing
                self.version += 1
                self.changed.notify_all()

    def find_switches(self):
        """Finds where the switches are from what changed after they were used. Needs the lock."""
        now = time.monotonic()
        # The host can be suspended for a long time during a test.
        tested = {run.switch for run in self.running.values()}
        self.switched = {name: s for name, s in self.switched.items()
                         if now - s["time"] < SWITCH_TIME or name in tested}
        if not self.switched:
            return
        data = lab.combine(self.current_hosts())
        keys = links.link_keys(data)
        for name, used in self.switched.items():
            others = [p for other in self.switched if other != name for p in self.places.get(other, {}).values()]
            places = dict(self.places.get(name, {}))

            def own(ends):
                """Another one can be used at the same time. Then this is known only if it was there before."""
                if len(self.switched) > 1:
                    ends = [e for e in ends if e in places.values() and e not in others]
                return ends[0] if ends else None

            port, previous = self.positions.get(name), used["previous"]
            found = own(links.closest(data, used["stayed"]))
            gone = own(links.closest(used["before"], keys))
            if found and port is not None:
                places[port] = found
                used["done"] = True
            elif gone and previous is not None:
                places[previous] = gone
                used["done"] = port is None and name in self.positions
            # The same ones can come back.
            used["stayed"] &= keys
            if places != self.places.get(name, {}):
                self.places[name] = places
                self.store.write(self.store.places, self.places)

    def set_switch(self, name, port, who, run=None):
        """Connects a port of the switch, or nothing if it is None."""
        with self.changed:
            self.check_stopping(run)
            switch = self.switches.get(name)
            if not switch:
                raise Refused(f"there is no switch called {name}")
            if port is not None and port not in switch.ports:
                raise Refused(f"there is no port {port} in {name}")
            hosts = {p["host"] for p in self.places.get(name, {}).values()}
            # It can be in any of them if it is not known.
            self.check_running(hosts or list(self.running), run)
            for other in self.running.values():
                if other is not run and other.switch == name:
                    raise Refused(f"{name} is running a test: {other.title}")
            if name in self.switching:
                raise Refused(f"{name} is in use")
            self.switching.add(name)
            previous = self.positions.pop(name, None)
            place = self.places.get(name, {}).get(previous if port is None else port)
            data = lab.combine(self.current_hosts())
            # Something else can be connected there now.
            online = {h["name"] for h in data["hosts"] if h["online"]}
            host = place["host"] if place and place["host"] in online else ""
            # What changes after this is not because of the ones that are done.
            self.switched = {other: s for other, s in self.switched.items() if not s["done"]}
            self.switched[name] = {"time": time.monotonic(), "previous": previous, "before": data,
                                   "stayed": links.link_keys(data), "done": False}
            # What is there now cannot be behind a port that is not connected.
            if previous not in (None, port) and any(
                    self.places.get(name, {}).get(port) in link["ends"] for link in links.links(data)):
                del self.places[name][port]
        what = f"Disconnect {name}" if port is None else f"Connect port {port} of {name}"
        action, details, identity = "failed", "the collector failed", ""
        try:
            with self.changed:
                # It is not known if the collector ends during this.
                self.store.write(self.store.positions, self.positions)
            switch.connect(port)
            identity = switch.identity()
            action, details = "done", f"by {who}"
        except switches.Error as err:
            details = str(err)
            raise Refused(details) from None
        finally:
            with self.changed:
                self.switching.remove(name)
                if action == "done":
                    self.positions[name] = port
                    self.identities[name] = identity
                    self.store.write(self.store.identities, self.identities)
                    self.find_switches()
                self.store.write(self.store.positions, self.positions)
                if not run:
                    self.database.add_events(time.time(), host, [(action, what, details)])
                self.version += 1
                self.changed.notify_all()
        return {"name": name, "port": port}

    def follow_outlets(self):
        while True:
            self.read_outlets()
            time.sleep(OUTLET_TIME)

    def read_outlets(self):
        """Somebody can use the buttons of the power strip too."""
        for name, strip in self.strips.items():
            try:
                found = strip.read()
            except strips.Error as err:
                found = str(err)
            with self.changed:
                if found != self.outlets.get(name):
                    self.outlets[name] = found
                    self.version += 1
                    self.changed.notify_all()

    def current_strips(self):
        """Needs the lock."""
        found = []
        for name, strip in self.strips.items():
            state = self.outlets.get(name, "not known yet")
            error = state if isinstance(state, str) else ""
            found.append({"name": name, "error": error, "outlets": [
                {"outlet": outlet, "name": what, "on": None if error else state[outlet]}
                for outlet, what in sorted(strip.outlets.items())]})
        return found

    def set_outlet(self, name, outlet, action, who, run=None):
        """Turns an outlet on or off. The action can be cycle too, that is off and then on."""
        with self.changed:
            self.check_stopping(run)
            strip = self.strips.get(name)
            if not strip or outlet not in strip.outlets:
                raise Refused(f"there is no outlet {outlet} in {name}" if strip
                              else f"there is no power strip called {name}")
            if action not in ("on", "off", "cycle"):
                raise ValueError("no such action")
            target = strip.outlets[outlet]
            known = target in {a["name"] for a in self.agents.values()}
            # It can be something that any of them needs.
            self.check_running([target] if known else list(self.running), run)
            if (name, outlet) in self.turning:
                raise Refused(f"outlet {outlet} of {name} is in use")
            self.turning.add((name, outlet))
        what = f"{ {'on': 'Turn on', 'off': 'Turn off', 'cycle': 'Power cycle'}[action] } {target}"
        result, details = "failed", "the collector failed"
        try:
            if action == "cycle":
                try:
                    strip.set(outlet, False)
                    time.sleep(CUT_TIME)
                finally:
                    # It can be off even if that failed.
                    strip.set(outlet, True)
            else:
                strip.set(outlet, action == "on")
            result, details = "done", f"by {who}"
        except strips.Error as err:
            details = str(err)
            raise Refused(details) from None
        finally:
            with self.changed:
                self.turning.remove((name, outlet))
                if not run:
                    self.database.add_events(time.time(), target if known else "", [(result, what, details)])
            self.read_outlets()
        return {"name": name, "outlet": outlet}

    def check_running(self, names, run=None):
        """Raises Refused if another test uses any of the hosts. Needs the lock."""
        for name in names:
            other = self.running.get(name)
            if other and other is not run:
                raise Refused(f"{name} is running a test: {other.title}")

    def is_busy(self):
        """Is there something that leaves a host without power or a cable disconnected if it does not end. Needs the lock."""
        return bool(self.running or self.switching or self.turning)

    def finish(self):
        """Stops the tests and waits until they have put everything back. Nothing new is started after this."""
        with self.changed:
            self.stopping = True
            for run in self.running.values():
                run.stop.set()
            while self.is_busy():
                self.changed.wait(1)

    def check_stopping(self, run=None):
        """The tests that are running can still do everything. Needs the lock."""
        if self.stopping and not run:
            raise Refused("the collector is stopping")

    def start_run(self, spec, who):
        """Starts a test, returns ID of it."""
        run = tests.create(self, self.topology(), spec, who)
        with self.changed:
            self.check_running(run.hosts)
            for name in run.hosts:
                self.wait_previous(self.find_agent(name), only_reads=True)
            self.check_running(run.hosts)
            self.check_stopping()
            run.last = self.database.last_message()
            run.number = self.database.add_run(run.contents())
            self.running.update(dict.fromkeys(run.hosts, run))
            self.version += 1
            self.changed.notify_all()
        threading.Thread(target=self.do_run, args=(run,), daemon=True).start()
        return {"id": run.number}

    def do_run(self, run):
        run.run()
        self.save_run(run.contents())
        if run.outcome == "passed":
            try:
                self.release_states(run.contents())
            except sqlite3.Error as err:  # The hosts must not be left in the test
                print(f"Could not release states of the earlier tests: {err}", file=sys.stderr)
        with self.changed:
            for name in run.hosts:
                del self.running[name]
            action = "done" if run.outcome in ("passed", "stopped") else "failed"
            details = "; ".join(filter(None, (
                "stopped" if run.outcome == "stopped" else "", run.reason, run.summary)))
            self.database.add_events(run.end, run.hosts[0], [(action, run.title, details or f"by {run.who}")])
            self.version += 1
            self.changed.notify_all()
        if run.outcome != "stopped":  # Somebody is there if it was stopped
            text = [run.reason, run.summary, f"Started by {run.who} {time.ctime(run.time)}"]
            self.notifier.send(run.outcome, f"{run.title} {run.outcome}", "\n".join(filter(None, text)))

    def save_run(self, contents):
        """It would look like the test is still running if this is not done."""
        for left in reversed(range(SAVE_TRIES)):
            try:
                self.database.update_run(contents)
                return
            except sqlite3.Error as err:
                print(f"Could not save results of {contents['title']}: {err}", file=sys.stderr)
                if left:
                    time.sleep(SAVE_PAUSE)

    def earlier_runs(self, run):
        """Yields the same tests that were run before this, the newest first."""
        subject = kernels.subject(run)
        for other in self.database.runs(MAX_RUNS, results=True):
            if other["id"] < run["id"] and kernels.subject(other) == subject:
                yield other

    def release_states(self, run):
        """The states of the previous one that passed are not needed if nothing failed after it."""
        left = set(run["results"]["states"])  # It is not always possible to save all of them
        for other in self.earlier_runs(run):
            if other["outcome"] == "failed" or not left:
                return
            if other["outcome"] == "passed":
                found = {name: s["id"] for name, s in other["results"].get("states", {}).items() if name in left}
                self.database.release_states(found.values())
                left -= found.keys()

    def find_comparable(self, run):
        """Returns states of the hosts when the test passed the last time and when it failed this time."""
        after = run["results"].get("states")
        if run["outcome"] != "failed" or not after:
            return []
        before = {}
        for other in self.earlier_runs(run):
            if other["outcome"] == "passed":
                before = {**other["results"].get("states", {}), **before}
        return [{"host": name, "before": before[name], "after": after[name]} for name in after
                if name in before and self.database.has_states([before[name]["id"], after[name]["id"]])]

    def save_tested(self, name, reason):
        """Saves state of the host after a test. Returns ID and time of it, None if it was not possible."""
        with self.changed:
            agent = self.find_agent(name)
            if agent not in self.readable or "state" not in self.allowed[agent] or agent not in self.hosts:
                return None
            try:
                contents = self.read_state(agent, states.PLAIN)
            except Refused as err:
                print(f"Could not save state of {name}: {err}", file=sys.stderr)
                return None
            now, topology = time.time(), self.topology_of(agent, name)
        number = self.database.add_state(now, name, topology, reason, contents)
        self.check_settled(name)
        return number, now

    def find_running(self, number):
        with self.changed:
            return next((r for r in self.running.values() if r.number == number), None)

    def stop_run(self, number):
        """The test ends after the change that is going on."""
        run = self.find_running(number)
        if not run:
            raise Refused("the test is not running")
        run.stop.set()
        return {"id": number}

    def runs(self, number=None):
        """Returns the latest tests, or everything of one of them."""
        if number is None:
            return self.database.runs(MAX_RUNS)
        run = self.find_running(number)
        if run:
            return [{**run.contents(), "progress": run.progress()}]
        return [{**r, "compare": self.find_comparable(r)} for r in self.database.runs(1, number)]

    def compare_kernels(self):
        return kernels.compare(self.database.runs(MAX_RUNS, results=True))

    def find_linkups(self, days=None):
        """Returns how the links have come up during the last days, or always."""
        runs = sorted(self.database.runs(-1), key=lambda r: r["time"])
        return linkups.find(self.database.link_events(), self.database.port_resets(), runs,
                            time.time() - days * 24 * 3600 if days else 0, self.database.peers())

    def find_trends(self):
        return trends.find(self.database.runs(MAX_RUNS, results=True))

    @staticmethod
    def is_read(command):
        return (registers.is_read(command) or traces.is_read(command) or states.is_read(command)
                or command == lab.REFRESH)

    @staticmethod
    def is_failure(command, result):
        """Is this something that needs to be investigated."""
        if changes.is_trace(command) or counters.is_command(command) or registers.is_write(command):
            return False
        if result["message"] == streams.IN_USE:
            return False
        if "not supported" in result["message"]:
            return False
        return not result["done"] or any(
            d["errors"] or d["lost"] or d["wrong"] or d["problem"] for d in result.get("data", []))

    # These need the lock.
    def find_agent(self, name):
        return next((i for i, a in self.agents.items() if a["name"] == name), None)

    def wait_previous(self, agent, only_reads=False, limit=READ_WAIT):
        """Agents do one thing at a time."""
        end = time.monotonic() + limit
        while agent in self.requests:
            left = end - time.monotonic()
            if left <= 0 or (only_reads and not self.is_read(self.requests[agent]["command"])):
                raise Refused("there is another change going on")
            self.changed.wait(left)

    def add_request(self, agent, command):
        request = {"id": secrets.token_hex(8), "command": command, "time": time.time(), "started": False,
                   "result": None}
        self.requests[agent] = request
        self.changed.notify_all()
        return request

    def wait_result(self, agent, request, extra=0):
        """Extra is how many seconds longer than usual it can take."""
        try:
            begin = time.monotonic()
            while not request["result"]:
                timeout = RESULT_TIMEOUT + extra if request["started"] else START_TIMEOUT
                left = begin + timeout - time.monotonic()
                if left <= 0:
                    break
                self.changed.wait(left)
        finally:
            del self.requests[agent]
            self.polled[agent] = time.time()
            self.changed.notify_all()

    def ask(self, agent, command):
        """Asks something from the host and returns the result. Needs the lock."""
        self.wait_previous(agent)
        request = self.add_request(agent, command)
        self.wait_result(agent, request)
        result = request["result"] or {"done": False, "message": "the host did not answer"}
        if not result["done"]:
            raise Refused(result["message"][:200])
        return result

    def read_trace(self, agent, name, stopped):
        """Gets what was traced and adds it to the database. Returns ID of it. Needs the lock.

        The hosts are stopped at the same time but reading takes longer on some of them.
        """
        return self.database.add_trace(stopped, name, self.ask(agent, traces.READ)["trace"])

    def topology_of(self, agent, name):
        """Returns ID of the current one in the database. Needs the lock."""
        return self.saved.get((agent, name), (None,))[0]

    def read_state(self, agent, command):
        """Returns contents of the state. Needs the lock.

        Save it without the lock because compressing takes a while.
        """
        return self.ask(agent, command)["state"].encode()

    def save_state(self, name, who, **contents):
        """Reads everything from the host and saves it. Returns ID of it."""
        with self.changed:
            self.refresh()
            agent = self.find_agent(name)
            if agent not in self.readable or "state" not in self.allowed[agent]:
                raise Refused("state of this host cannot be saved now")
            state = self.read_state(agent, {"operation": "state", **contents})
            now, topology = time.time(), self.topology_of(agent, name)
        number = self.database.add_state(now, name, topology, "saved", state)
        self.check_settled(name)
        with self.changed:
            self.database.add_events(now, name, [("saved", "State", f"by {who}")])
            self.version += 1
            self.changed.notify_all()
        return {"id": number}

    def add_note(self, name, text, who):
        """Adds a note to the history. The name is empty if it is not about one host."""
        text = " ".join(text.split())
        if not text or len(text) > MAX_NOTE or not text.isprintable():
            raise ValueError("invalid note")
        with self.changed:
            self.refresh()
            if name and self.find_agent(name) is None:
                raise ValueError("no such host")
            self.database.add_events(time.time(), name, [("note", text, f"by {who}")])
            self.version += 1
            self.changed.notify_all()
        return {}

    def set_expected(self, name, save, who):
        """Saves what is connected now as the expected one, or removes what was saved."""
        with self.changed:
            self.refresh()
            agent = self.find_agent(name)
            if agent is None:
                raise ValueError("no such host")
            if save:
                host = self.hosts.get(agent)
                if not host or not self.online.get(agent):
                    raise Refused("the host is offline")
                if not host["complete"] or host["errors"]:
                    raise Refused("the ports and tunnels of the host are not known")
                self.expected[agent] = expected.create(host, round(time.time(), 1), who)
            elif self.expected.pop(agent, None) is None:
                return {}
            self.store.write(self.store.expected, self.expected)
            self.database.add_events(time.time(), name, [
                ("changed", "Expected topology", f"{'saved' if save else 'removed'} by {who}")])
            self.version += 1
            self.changed.notify_all()
        return {}

    def add_current(self, found, hosts, when=None):
        """Returns results of the checks with what is missing or wrong in the topology of the hosts that are online."""
        with self.changed:
            saved = {a["name"]: self.expected.get(i) for i, a in self.agents.items()}
        problems = {h["name"]: live.findings(h) for h in hosts if h["online"]}
        for h in hosts:
            data = saved.get(h["name"])
            if data and h["online"] and (when is None or data["time"] <= when):
                problems[h["name"]] += expected.problems(h["name"], data, h)
        return [{**c, "findings": problems.get(c["host"], []) + c["findings"]} for c in found]

    def compare_states(self, before, after, everything):
        """Returns None if either is not there any more."""
        found = [self.database.find_state(number) for number in (before, after)]
        if None in found:
            return None
        if found[0][0] != found[1][0]:
            raise ValueError("these are from different hosts")
        return compare.compare(found[0][2], found[1][2], everything)

    def saved_registers(self, number, place):
        """Returns registers from a saved state, None if it is not there any more."""
        found = self.database.find_state(number)
        if found is None:
            return None
        name, created, contents = found
        try:
            read = registers.from_contents(contents, {"operation": "registers", **place})
        except (OSError, LookupError) as err:
            raise ValueError(f"not in the saved state: {err}") from None
        return {"host": name, "time": created, **place, "registers": read}

    def read_registers(self, name, command):
        """Reads registers of a host. Returns the same as Database.find_read()."""
        registers.check(command)
        with self.changed:
            self.refresh()
            agent = self.find_agent(name)
            if agent not in self.readable:
                raise Refused("registers of this host cannot be read now")
            result = self.ask(agent, command)
        place = {"host": name, **{k: v for k, v in command.items() if k != "operation"}}
        return self.database.find_read(
            self.database.add_read(time.time(), place, result["registers"]))

    def read_topology(self, name):
        """Asks the host to read the topology. This does not wait for it."""
        with self.changed:
            self.refresh()
            agent = self.find_agent(name)
            if agent not in self.readable or "refresh" not in self.allowed[agent]:
                raise Refused("this host cannot be read now")
            self.ask(agent, lab.REFRESH)
        return {}

    def add_log(self, agent, data):
        """Returns number of the message that is needed next."""
        if not lab.matches(data, LOG) or len(data["messages"]) > MAX_MESSAGES:
            raise ValueError("unexpected data")
        if not re.fullmatch(r"[\w-]{1,64}", data["boot"], flags=re.ASCII):
            raise ValueError("invalid boot")
        if data["now"] is not None and not math.isfinite(data["now"]):
            raise ValueError("invalid time")
        # Clocks of the hosts can be different.
        offset = self.clock_offset(agent, time.time() - data["now"]) if data["now"] is not None else 0
        for m in data["messages"]:
            if (not 0 <= m["seq"] < 1 << 62 or not math.isfinite(m["time"])
                    or not math.isfinite(m["timestamp"]) or not 0 <= (m["level"] or 0) <= 7
                    or len(m["text"]) > kernellog.MAX_TEXT):
                raise ValueError("invalid message")
            m["time"] += offset
        with self.changed:
            if agent not in self.agents:
                raise ValueError("not approved any more")
            name = self.agents[agent]["name"]
        messages = data["messages"]
        before = self.database.next_message(name, data["boot"])
        changes = []
        if messages and before is None and self.database.has_log(name):
            booted = messages[0]["time"] - messages[0]["timestamp"]
            changes.append((booted, ("booted", "Host", "")))
            self.end_suspend(agent, booted)
        needed = self.database.add_log(name, data["boot"], messages)
        if any(checks.is_crash(m["text"]) for m in messages):
            changes += self.new_problems(name, [m for m in messages if m["seq"] >= (before or 0)])
            self.update_problems(name)
        self.add_kernel_events(name, changes)
        return needed

    def end_suspend(self, agent, booted):
        """There will not be a result if the host was started again after it was suspended."""
        with self.changed:
            request = self.requests.get(agent)
            if (request and request["started"] and not request["result"] and booted > request["time"]
                    and suspend.is_suspend(request["command"])):
                request["result"] = {"id": request["id"], "done": False, "margins": [],
                                     "message": "the host started again instead of resuming"}
                self.changed.notify_all()

    def add_crash(self, agent, data):
        """Adds what the kernel saved when it crashed. The agent sends these each time it starts."""
        if (not lab.matches(data, CRASH) or not 0 < len(data["messages"]) <= MAX_MESSAGES
                or not math.isfinite(data["now"])):
            raise ValueError("unexpected data")
        offset = time.time() - data["now"]
        for m in data["messages"]:
            if (not math.isfinite(m["time"]) or not math.isfinite(m["timestamp"])
                    or not 0 <= m["level"] <= 7 or len(m["text"]) > kernellog.MAX_TEXT):
                raise ValueError("invalid message")
            m["time"] += offset
        with self.changed:
            if agent not in self.agents:
                raise ValueError("not approved any more")
            name = self.agents[agent]["name"]
        self.add_kernel_events(name, self.new_problems(name, self.database.add_crash(name, data["messages"])))

    def new_problems(self, name, messages):
        """Returns events of what was not reported earlier during the same boot."""
        if not messages:
            return []
        found = checks.kernel_findings(name, self.database.warnings(name, messages[-1]["time"]))
        new = {m["timestamp"] for m in messages}
        return [(f["first"]["time"], (f["severity"], "Kernel", f["message"]))
                for f in reversed(found) if f["first"]["timestamp"] in new]

    def add_kernel_events(self, name, changes):
        """Adds events from the kernel log. Each has its own time."""
        for when, change in changes:
            self.database.add_events(when, name, [change])
            if change[0] == "error" and time.time() - when < notify.MAX_AGE:
                self.notifier.send("crash", f"Kernel of {name} crashed", f"{change[2]}\n{time.ctime(when)}")
        if changes:
            with self.changed:
                self.version += 1
                self.changed.notify_all()

    def crashes(self, after=None):
        """Returns what the kernels have reported after the given ID, and ID of the last message."""
        last = self.database.last_message()
        found = {} if after is None else self.database.warnings_after(after)
        return {"last": last, "findings": [
            f for name, messages in sorted(found.items()) for f in checks.kernel_findings(name, messages)]}

    def sequence(self):
        return f"{self.instance}-{self.version}"

    def current_hosts(self):
        """Needs the lock."""
        self.refresh()
        outlets = {o["name"]: {"strip": s["name"], "outlet": o["outlet"], "on": o["on"]}
                   for s in self.current_strips() for o in s["outlets"]}
        hosts = [
            {
                # This is shared by the threads and combine() adds to the nodes.
                **self.hosts[i], "nodes": [dict(n) for n in self.hosts[i]["nodes"]],
                "name": self.agents[i]["name"],
                "online": online,
                "readable": i in self.readable,
                "changeable": i in self.changeable,
                **{flag: i in self.changeable and word in self.allowed[i] for flag, word in CHANGEABLE.items()},
                "refreshable": i in self.readable and "refresh" in self.allowed[i],
                "saveable": i in self.readable and "state" in self.allowed[i],
                "writable": i in self.writable,
                "outlet": outlets.get(self.agents[i]["name"]),
                "last_seen": int(self.seen.get(i, 0)),
                "power": self.power.get(i, []) if online else [],
                "agent": self.version_of.get(i),
                "agent_current": self.version_of.get(i) == self.agent_version,
            }
            for i, online in self.online.items()
        ]
        return sorted(hosts, key=lambda h: h["name"])

    def topology(self):
        """Returns only the hosts and how they are connected."""
        with self.changed:
            data = lab.combine(self.current_hosts())
            return {**data, "switches": self.current_switches(data)}

    def lab(self):
        with self.changed:
            saved = {self.agents[i]["name"]: expected.describe(e) for i, e in self.expected.items() if i in self.agents}
            hosts = [{**h, "state": self.database.last_state(h["name"]), "expected": saved.get(h["name"])}
                     for h in self.current_hosts()]
            sequence = self.sequence()
            awaited = self.awaited
            pending = [{"id": i[:16], "host": p["host"], "address": p["address"]}
                       for i, p in self.pending.items()]
            running = {r.number: {"id": r.number, "title": r.title, "hosts": r.hosts}
                       for r in self.running.values()}
            events = self.database.events(SHOWN_EVENTS)
            combined = lab.combine(hosts)
            combined["switches"] = self.current_switches(combined)
            combined["strips"] = self.current_strips()
        return {**combined, "checks": self.add_current(self.current_problems([h["name"] for h in hosts]), hosts),
                "sequence": sequence, "history": events, "awaited": awaited, "names": names.find(hosts),
                "pending": pending,
                "running": list(running.values()), "tests": [t.describe() for t in tests.TESTS.values()],
                "available": tests.available(combined), "tbtrace": export.find_tbtrace() is not None,
                "saved_since": self.database.first_topology()}

    def past_lab(self, when):
        """Returns the same as lab() but how it was at the given time."""
        hosts = []
        with self.changed:
            approved = {a["name"] for a in self.agents.values()}
        for name, host in self.database.find_topologies(when).items():
            offline = self.database.offline_since(name, when)
            # It was not there any more, and it has been removed after that. That was not always saved.
            if name not in approved and (offline is not None or when > self.database.last_change(name) + 1):
                continue
            hosts.append({**host, "name": name, "online": offline is None,
                          "last_seen": int(offline or 0),
                          "state": self.database.state_at(name, when)})
        with self.checking:
            found = [self.find_problems(h["name"], when) for h in hosts]
        found = self.add_current(found, hosts, when)
        return {**lab.combine(hosts), "checks": found, "sequence": self.sequence(), "past": when,
                "names": names.find(hosts),
                "tbtrace": export.find_tbtrace() is not None,
                "history": self.database.events_around(when, SHOWN_EVENTS),
                "saved_since": self.database.first_topology()}

    def wait(self, sequence):
        """Returns True if there is something newer."""
        end = time.monotonic() + LONG_POLL
        with self.changed:
            while True:
                self.refresh()
                if self.sequence() != sequence:
                    return True
                left = end - time.monotonic()
                if left <= 0:
                    return False
                # The rest of the changes are not notified.
                self.changed.wait(min(left, 1))


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "vasama"
    sys_version = ""
    timeout = 40

    def setup(self):
        # Not done when accepting the connection because that would block the others.
        self.request.settimeout(self.timeout)
        self.request.do_handshake()
        super().setup()

    def log_message(self, format, *args):
        pass

    def reply(self, status, body=b"", content_type="text/plain; charset=utf-8", headers=()):
        self.send_response(status)
        if status != http.HTTPStatus.NO_CONTENT:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        # The timeout is for each write, and the big ones can take longer.
        for i in range(0, len(body), WRITE_SIZE):
            self.wfile.write(body[i:i + WRITE_SIZE])

    def reply_json(self, data):
        self.reply(http.HTTPStatus.OK, json.dumps(data).encode(), "application/json")

    def refuse(self, status, headers=()):
        # What was sent has not been read so the connection cannot be used after this.
        self.close_connection = True
        self.reply(status, headers=[("Connection", "close"), *headers])

    def is_viewer(self):
        """If the shared password is used the name can be anything, it is only for the log."""
        self.may_change = True
        scheme, _, value = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "basic":
            return False
        try:
            user, _, password = base64.b64decode(value, validate=True).partition(b":")
        except binascii.Error:
            return False
        self.user = re.sub(r"[^\w.@-]", "_", user.decode(errors="replace"))[:32]
        if hmac.compare_digest(password, self.server.password):
            return True
        # These can be changed when the collector is running.
        known = self.server.store.read(self.server.store.users)
        self.may_change = users.can_change(known, self.user)
        return users.is_right(known, self.user, password)

    def is_changer(self):
        """The password is asked again for the changes, a user has only one."""
        if not self.may_change:
            return False
        password = urllib.parse.unquote_to_bytes(self.headers.get("X-Change-Password", ""))
        return (hmac.compare_digest(password, self.server.change_password)
                or users.is_right(self.server.store.read(self.server.store.users), self.user, password))

    def who(self):
        return f"{self.user or 'unknown'} ({self.client_address[0]})"

    def read_body(self, limit):
        length = self.headers.get("Content-Length", "")
        if not re.fullmatch("[0-9]{1,10}", length) or int(length) > limit:
            self.refuse(http.HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return None
        return self.rfile.read(int(length))

    def change(self, schema, make):
        """Handles request that needs the password for changes."""
        if not self.is_viewer():
            self.refuse(http.HTTPStatus.UNAUTHORIZED)
            return
        # Other sites cannot send this header, so they cannot make the browser do changes.
        if not self.is_changer():
            print(f"Wrong password for changes from {self.client_address[0]}", file=sys.stderr)
            time.sleep(1)
            self.refuse(http.HTTPStatus.FORBIDDEN)
            return
        self.do_request(schema, make)

    def read_host(self, schema, read):
        """Handles request to read something of a host, there is no need to allow changes."""
        if not self.is_viewer():
            self.refuse(http.HTTPStatus.UNAUTHORIZED)
            return
        # Other sites cannot send this type without asking first.
        if self.headers.get("Content-Type") != "application/json":
            self.refuse(http.HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
            return
        self.do_request(schema, read)

    def do_request(self, schema, make):
        body = self.read_body(MAX_CHANGE)
        if body is None:
            return
        try:
            request = lab.loads(body)
            if not lab.matches(request, schema):
                raise ValueError("unexpected data")
            result = make(self.server.collector, request, self.who())
        except (ValueError, RecursionError) as err:
            self.reply(http.HTTPStatus.BAD_REQUEST, str(err).encode())
        except Refused as err:
            self.reply(http.HTTPStatus.CONFLICT, str(err).encode())
        else:
            self.reply_json(result)

    def find_reads(self, query):
        """Finds what has been read earlier, either one of them or all from the same place."""
        reads = self.server.collector.database

        def number(name):
            text = query.get(name, [""])[0]
            if text and not re.fullmatch("[0-9]{1,18}", text):
                raise ValueError("invalid number")
            return int(text) if text else None

        try:
            if "state" in query:
                place = {k: query.get(k, [""])[0] for k in ("device", "uuid", "space")}
                found = self.server.collector.saved_registers(number("state") or 0, {
                    **place, "adapter": number("adapter"), "retimer": number("retimer")})
            elif "id" in query:
                found = reads.find_read(number("id"))
            else:
                place = {k: query.get(k, [""])[0] for k in ("host", "device", "uuid", "space")}
                found = reads.reads({**place, "adapter": number("adapter"),
                                     "retimer": number("retimer")})
        except ValueError as err:
            self.reply(http.HTTPStatus.BAD_REQUEST, str(err).encode())
            return
        if found is None:
            self.reply(http.HTTPStatus.NOT_FOUND)
        else:
            self.reply_json(found)

    def find_latency(self, query):
        """Finds the latest latencies of a link."""
        try:
            place = [query[k][0] for k in ("host", "device", "uuid")]
        except KeyError:
            self.reply(http.HTTPStatus.BAD_REQUEST)
            return
        found = self.server.collector.database.latencies(*place)
        self.reply_json(found)

    def find_speeds(self, query):
        """Finds speeds of the latest data tests of a link."""
        try:
            place = [query[k][0] for k in ("host", "device", "uuid")]
        except KeyError:
            self.reply(http.HTTPStatus.BAD_REQUEST)
            return
        found = self.server.collector.database.speeds(*place, query.get("both") == ["1"])
        self.reply_json(found)

    def find_margins(self, query):
        """Finds the latest margins of a receiver."""
        uuid, adapter, retimer = (query.get(k, [""])[0] for k in ("uuid", "adapter", "retimer"))
        if not re.fullmatch("[0-9]{1,2}", adapter) or not re.fullmatch("[0-9]{0,2}", retimer):
            self.reply(http.HTTPStatus.BAD_REQUEST)
            return
        found = self.server.collector.database.margins(uuid, int(adapter),
                                                       int(retimer) if retimer else None)
        self.reply_json(found)

    def download(self, contents, host, created, suffix, content_type):
        name = f"{host}-{time.strftime('%Y%m%d-%H%M%S', time.localtime(created))}.{suffix}"
        self.reply(http.HTTPStatus.OK, contents, content_type,
                   [("Content-Disposition", f'attachment; filename="{ascii(name)[1:-1]}"')])

    def find_state(self, query):
        """Lists the saved states of a host, or gives one as a file for tbdump --input."""
        if "host" in query:
            found = self.server.collector.database.states(query["host"][0])
            self.reply_json(found)
            return
        number = query.get("id", [""])[0]
        if not re.fullmatch("[0-9]{1,18}", number):
            self.reply(http.HTTPStatus.BAD_REQUEST)
            return
        found = self.server.collector.database.find_state(int(number))
        if found is None:
            self.reply(http.HTTPStatus.NOT_FOUND)
            return
        host, created, contents = found
        self.download(contents, host, created, "json", "application/json")

    def create_report(self, query):
        """Gives a report as a file. It is about a test, or how the hosts were at the given time."""
        def number(name, pattern="[0-9]{1,11}"):
            value = query.get(name, [None])[0]
            if value is not None and not re.fullmatch(pattern, value, flags=re.ASCII):
                raise ValueError(f"invalid {name}")
            return value

        try:
            run, when = number("run"), number("time", r"[0-9]{1,11}(\.[0-9]{1,6})?")
            before = int(number("before") or 600)
            if not 0 < before <= report.MAX_BEFORE:
                raise ValueError("invalid before")
            if run is None and "host" not in query:
                raise ValueError("no hosts")
            name, contents = report.create(
                self.server.collector, query.get("host", []), None if when is None else float(when), before,
                None if run is None else int(run))
        except ValueError as err:
            self.reply(http.HTTPStatus.BAD_REQUEST, str(err).encode())
            return
        self.reply(http.HTTPStatus.OK, contents.encode(), "text/html; charset=utf-8",
                   [("Content-Disposition", f'attachment; filename="{name}"')])

    def search_registers(self, query):
        text = query.get("text", [""])[0]
        try:
            if len(text) > MAX_TEXT:
                raise ValueError("the name is too long")
            found = search.find(self.server.collector.database, text)
        except ValueError as err:
            self.reply(http.HTTPStatus.BAD_REQUEST, str(err).encode())
            return
        self.reply_json(found)

    def find_linkups(self, query):
        days = query.get("days", [""])[0]
        if not re.fullmatch("[0-9]{0,4}", days, flags=re.ASCII):
            self.reply(http.HTTPStatus.BAD_REQUEST)
            return
        self.reply_json(self.server.collector.find_linkups(int(days or 0)))

    def compare_states(self, query):
        numbers = [query.get(k, [""])[0] for k in ("before", "after")]
        if not all(re.fullmatch("[0-9]{1,18}", n) for n in numbers):
            self.reply(http.HTTPStatus.BAD_REQUEST)
            return
        try:
            found = self.server.collector.compare_states(*map(int, numbers), "all" in query)
        except ValueError as err:
            self.reply(http.HTTPStatus.BAD_REQUEST, str(err).encode())
            return
        if found is None:
            self.reply(http.HTTPStatus.NOT_FOUND)
        else:
            self.reply_json(found)

    def find_traces(self, query):
        """Finds the traces of a host, or contents of one of them."""
        number = query.get("id", [""])[0]
        database = self.server.collector.database
        if "host" in query:
            around = query.get("around", [None])[0]
            if around is not None and not re.fullmatch(r"[0-9]{1,12}(\.[0-9]{1,6})?", around):
                self.reply(http.HTTPStatus.BAD_REQUEST)
                return
            found = database.traces(query["host"][0], None if around is None else float(around))
        elif not re.fullmatch("[0-9]{1,18}", number):
            self.reply(http.HTTPStatus.BAD_REQUEST)
            return
        elif query.get("raw") == ["html"]:
            try:
                page = self.server.collector.trace_page(int(number))
            except ValueError as err:
                self.reply(http.HTTPStatus.INTERNAL_SERVER_ERROR, str(err).encode())
                return
            if page is None:
                self.reply(http.HTTPStatus.NOT_FOUND)
            else:
                self.reply(http.HTTPStatus.OK, page, "text/html; charset=utf-8",
                           [("Content-Security-Policy", PAGE_POLICY)])
            return
        elif "raw" in query:
            found = database.find_raw_trace(int(number))
            if found:
                host, created, contents = found
                suffix, content_type = "trace", "text/plain; charset=utf-8"
                if query["raw"] == ["full"]:
                    contents = self.server.collector.export_trace(int(number))
                    suffix, content_type = "json", "application/json"
                if contents is None:
                    self.reply(http.HTTPStatus.NOT_FOUND)
                else:
                    self.download(contents, host, created, suffix, content_type)
                return
        else:
            found = database.find_trace(int(number))
            if found:
                # The page of tbtrace has this clock.
                raw = database.find_raw_trace(int(number))[2].decode(errors="replace")
                found["start"] = export.trace_start(raw, found["entries"])
        if found is None:
            self.reply(http.HTTPStatus.NOT_FOUND)
        else:
            self.reply_json(found)

    def find_events(self, query):
        """Returns more of the history than what is in the page."""
        values = {k: v[0] for k, v in query.items()}
        show, text = values.get("show", ""), values.get("text", "")
        numbers = {"count": str(SHOWN_EVENTS), **{k: v for k, v in values.items() if k not in ("show", "text")}}
        if (show not in database.SHOWN or len(text) > MAX_TEXT
                or not numbers.keys() <= {"count", "around", "before", "before_id", "newer", "newer_id"}
                or not all(re.fullmatch(r"[0-9]{1,18}(\.[0-9]{1,6})?", v, flags=re.ASCII)
                           for v in numbers.values())):
            self.reply(http.HTTPStatus.BAD_REQUEST, b"invalid value")
            return

        def place(name):
            return (float(numbers[name]), int(float(numbers.get(f"{name}_id", "0")))) if name in numbers else None

        events, count = self.server.collector.database, min(int(float(numbers["count"])), MAX_EVENTS)
        found = (events.events_around(float(numbers["around"]), count, show, text) if "around" in numbers
                 else events.events(count, show, place("before"), place("newer"), text))
        self.reply_json(found)

    def find_log(self, query):
        def value(name, convert):
            return convert(query[name][0]) if name in query else None

        def number(text):
            if not math.isfinite(float(text)):
                raise ValueError("invalid number")
            return float(text)

        def identifier(text):
            if not re.fullmatch("[0-9]{1,18}", text):
                raise ValueError("invalid ID")
            return int(text)

        try:
            def message(name):
                return ((value(name, number), value(f"{name}_id", identifier) or 0)
                        if name in query else None)

            messages, last = self.server.collector.database.find_log(
                hosts=query.get("host", [])[:MAX_HOSTS], text=value("text", str),
                level=value("level", identifier), before=message("before"), newer=message("newer"),
                after=value("after", identifier), count=value("count", identifier) or 1000)
        except ValueError as err:
            self.reply(http.HTTPStatus.BAD_REQUEST, str(err).encode(errors="replace"))
            return
        self.reply_json({"messages": messages, "last": last})

    def find_runs(self, query):
        try:
            number = int(query["id"][0]) if "id" in query else None
            found = self.server.collector.runs(number)
        except (ValueError, OverflowError):
            self.reply(http.HTTPStatus.BAD_REQUEST)
            return
        if number is not None and not found:
            self.reply(http.HTTPStatus.NOT_FOUND)
            return
        self.reply_json(found if number is None else found[0])

    def find_crashes(self, query):
        after = query.get("after", [None])[0]
        if after is not None and not re.fullmatch("[0-9]{1,18}", after):
            self.reply(http.HTTPStatus.BAD_REQUEST, b"invalid ID")
            return
        found = self.server.collector.crashes(None if after is None else int(after))
        self.reply_json(found)

    def wait_changes(self, query):
        changed = self.server.collector.wait(query.get("after", [""])[0])
        self.reply(http.HTTPStatus.OK if changed else http.HTTPStatus.NO_CONTENT)

    def show_page(self, query):
        data = self.find_lab(query)
        if data:
            self.reply(http.HTTPStatus.OK, page.render(data).encode(), "text/html; charset=utf-8")

    def show_lab(self, query):
        data = self.find_lab(query)
        if data:
            self.reply_json(data)

    def find_lab(self, query):
        """Returns how it is now, or how it was if there is time. None if the time is not valid."""
        when = query.get("time", [None])[0]
        collector = self.server.collector
        if when is None:
            data = collector.lab()
        elif re.fullmatch(r"[0-9]{1,11}(\.[0-9]{1,6})?", when, flags=re.ASCII):
            data = collector.past_lab(float(when))
        else:
            self.reply(http.HTTPStatus.BAD_REQUEST, b"invalid time")
            return None
        if not self.may_change:
            # There is no use to show buttons that do not work. The requests are checked too.
            for host in data["hosts"]:
                host.update({k: False for k in CHANGES if k in host})
            data = {**data, "available": {}, "view_only": True}
        return data

    def do_GET(self):
        if self.path == "/collector.crt":
            # This is not a secret. Firefox asks to import it.
            self.reply(http.HTTPStatus.OK, self.server.certificate, "application/x-x509-ca-cert")
            return
        if not self.is_viewer():
            self.refuse(http.HTTPStatus.UNAUTHORIZED,
                        [("WWW-Authenticate", 'Basic realm="vasama", charset="UTF-8"')])
            return
        url = urllib.parse.urlsplit(self.path)
        show = VIEWS.get(url.path)
        if show:
            show(self, urllib.parse.parse_qs(url.query))
        else:
            self.reply(http.HTTPStatus.NOT_FOUND)

    def do_POST(self):
        if self.path in CHANGERS:
            self.change(*CHANGERS[self.path])
            return
        if self.path in READERS:
            self.read_host(*READERS[self.path])
            return
        scheme, _, key = self.headers.get("Authorization", "").partition(" ")
        if scheme != "Bearer" or not re.fullmatch("[0-9a-f]{64}", key):
            self.refuse(http.HTTPStatus.UNAUTHORIZED)
            return
        agent = hashlib.sha256(key.encode()).hexdigest()
        name = re.sub(r"[^\w.-]", "_", self.headers.get("X-Host-Name", ""), flags=re.ASCII)[:64]
        collector = self.server.collector
        if not collector.is_approved(agent, name, self.client_address[0]):
            self.refuse(http.HTTPStatus.FORBIDDEN)
            return
        version = self.headers.get("X-Version", "")
        collector.set_version(agent, version if re.fullmatch("[0-9a-f]{8}", version) else None)

        try:
            offset = time.time() - float(self.headers.get("X-Time", "nan"))
        except ValueError:
            offset = math.nan
        offset = collector.clock_offset(agent, offset) if math.isfinite(offset) else 0
        body = self.read_body(MAX_RESULT if self.path in ("/agent/result", "/agent/full-state")
                              else MAX_STATE)
        if body is None:
            return

        if self.path == "/agent/ping":
            has_state = collector.has_state(agent)
            self.reply(http.HTTPStatus.NO_CONTENT if has_state else http.HTTPStatus.CONFLICT)
        elif self.path == "/agent/command":
            # Earlier agents only ask if changes are allowed.
            request = collector.take_request(agent, self.headers.get("X-Allow", "changes").split(", "))
            if request:
                self.reply_json(request)
            else:
                self.reply(http.HTTPStatus.NO_CONTENT)
        elif self.path in MESSAGES:
            what, add = MESSAGES[self.path]
            try:
                answer = add(self, agent, body, offset)
            except (ValueError, RecursionError) as err:
                print(f"Invalid {what} from {agent[:16]}: {err}", file=sys.stderr)
                self.reply(http.HTTPStatus.BAD_REQUEST)
                return
            if answer is None:
                self.reply(http.HTTPStatus.NO_CONTENT)
            else:
                self.reply_json(answer)
        else:
            self.reply(http.HTTPStatus.NOT_FOUND)

    def age(self):
        """Returns how many seconds ago the agent read what it sent."""
        age = float(self.headers.get("X-Age", 0))
        if not 0 <= age <= 7 * 24 * 3600:
            raise ValueError("invalid age")
        return age


# What can be asked. To add something new add it to one of these.
VIEWS = {
    "/": Handler.show_page,
    "/api/lab": Handler.show_lab,
    "/api/changes": Handler.wait_changes,
    "/api/power": lambda self, query: self.reply_json(self.server.collector.current_power()),
    "/api/log": Handler.find_log,
    "/api/events": Handler.find_events,
    "/api/runs": Handler.find_runs,
    "/api/kernels": lambda self, query: self.reply_json(self.server.collector.compare_kernels()),
    "/api/linkups": Handler.find_linkups,
    "/api/trends": lambda self, query: self.reply_json(self.server.collector.find_trends()),
    "/api/crashes": Handler.find_crashes,
    "/api/registers": Handler.find_reads,
    "/api/state": Handler.find_state,
    "/api/search": Handler.search_registers,
    "/api/compare": Handler.compare_states,
    "/api/report": Handler.create_report,
    "/api/latency": Handler.find_latency,
    "/api/speeds": Handler.find_speeds,
    "/api/margins": Handler.find_margins,
    "/api/trace": Handler.find_traces,
}
# These need the password for changes. What the request must have, and what is done with it.
CHANGERS = {
    "/api/change": ({"host": str, "command": None}, lambda collector, request, who:
                    collector.change(request["host"], request["command"], who)),
    "/api/run": (tests.SPEC, lambda collector, request, who: collector.start_run(request, who)),
    "/api/switch": ({"name": str, "port": (str, type(None))}, lambda collector, request, who:
                    collector.set_switch(request["name"], request["port"], who)),
    "/api/outlet": ({"name": str, "outlet": str, "action": str}, lambda collector, request, who:
                    collector.set_outlet(request["name"], request["outlet"], request["action"], who)),
    "/api/stop": ({"id": int}, lambda collector, request, who: collector.stop_run(request["id"])),
}
# These do not.
READERS = {
    "/api/registers": ({"host": str, "command": None}, lambda collector, request, who:
                       collector.read_registers(request["host"], request["command"])),
    "/api/state": ({"host": str, "sideband": bool, "trace": bool, "log": bool}, lambda collector, request, who:
                   collector.save_state(request.pop("host"), who, **request)),
    "/api/note": ({"host": str, "text": str}, lambda collector, request, who:
                  collector.add_note(request["host"], request["text"], who)),
    "/api/expected": ({"host": str, "save": bool}, lambda collector, request, who:
                      collector.set_expected(request["host"], request["save"], who)),
    "/api/refresh": ({"host": str}, lambda collector, request, who: collector.read_topology(request["host"])),
}
# What the agents send. Offset is between the clocks.
MESSAGES = {
    "/agent/state": ("state", lambda self, agent, body, offset:
                     self.server.collector.update(agent, lab.loads(body), self.age(), offset)),
    "/agent/power": ("power status", lambda self, agent, body, offset:
                     self.server.collector.update_power(agent, lab.loads(body))),
    "/agent/full-state": ("full state", lambda self, agent, body, offset:
                          self.server.collector.add_state(agent, body, self.age())),
    "/agent/log": ("log", lambda self, agent, body, offset:
                   {"next": self.server.collector.add_log(agent, lab.loads(body))}),
    "/agent/crash": ("crash", lambda self, agent, body, offset:
                     self.server.collector.add_crash(agent, lab.loads(body))),
    "/agent/result": ("result", lambda self, agent, body, offset:
                      self.server.collector.set_result(agent, lab.loads(body), offset)),
}


class Server(http.server.ThreadingHTTPServer):
    def __init__(self, address, store, notifier=None):
        self.store = store
        self.certificate = store.certificate.read_bytes()
        store.create_change_password()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(store.server_certificate)
        super().__init__(address, Handler)
        # The collector changes the files, so it must not be started if another one uses the port.
        try:
            self.collector = Collector(store, notifier)
        except BaseException:
            self.server_close()
            raise
        self.socket = context.wrap_socket(
            self.socket, server_side=True, do_handshake_on_connect=False
        )

    # These are replaced when the first user is added.
    @property
    def password(self):
        return self.store.password.read_bytes().strip()

    @property
    def change_password(self):
        return self.store.change_password.read_bytes().strip()

    def handle_error(self, request, client_address):
        err = sys.exc_info()[1]
        # Scanners, browsers that do not like the certificate, and so on.
        if not isinstance(err, OSError):
            super().handle_error(request, client_address)


def own_names():
    """Returns address and name of this system."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        # Does not send anything, only selects the address. This one is for documentation.
        s.connect(("192.0.2.1", 9))
        address = s.getsockname()[0]
    name = socket.gethostname()
    names = [address, "127.0.0.1", "localhost"]
    return names + [name] if re.fullmatch(r"[\w.-]+", name, flags=re.ASCII) else names


def create(args):
    store = Store(args.directory)
    try:
        store.create(args.name or own_names())
    except subprocess.CalledProcessError as err:
        sys.exit(f"Error: {err.stderr.decode(errors='replace')}")
    except (OSError, ValueError) as err:
        sys.exit(f"Error: {err}")
    print(f"Copy {store.certificate} to the agents")


def run(args):
    store = Store(args.directory)
    if not ssl.HAS_TLSv1_3:
        sys.exit("Error: this Python does not support TLS 1.3, use a newer one")
    if not store.certificate.exists():
        create(argparse.Namespace(directory=args.directory, name=None))
    try:
        server = Server((args.address, args.port), store, notify.Notifier(args.notify))
    except (OSError, ValueError, sqlite3.Error) as err:
        sys.exit(f"Error: {err}")
    url = certificates.url(store.certificate, args.port)
    print(f"Open {url} with a browser\n"
          f"Certificate to import: {url}/collector.crt\n"
          f"SHA-256 of it: {certificates.fingerprint(store.certificate)}\n"
          f"Password for the page: {store.password}\n"
          f"Password for changes:  {store.change_password}", file=sys.stderr)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        finish(server)


def finish(server):
    """Hosts must not be left without power or traced, and so on."""
    with server.collector.changed:
        is_busy = server.collector.is_busy()
    if is_busy:
        print("Stopping the tests, press Ctrl-C again to quit right now", file=sys.stderr)
    # The tests need the agents for that.
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with contextlib.suppress(KeyboardInterrupt):
        server.collector.finish()


def reset(args):
    store = Store(args.directory)
    # The earlier versions had these in files.
    old = [p for name in (store.events, store.changes) for p in (name, name.with_name(name.name + ".old"))]
    if not any(p.exists() for p in (store.database, *old)):
        print("There is nothing to remove")
        return
    if not args.yes:
        print(f"This removes everything collected to {store.database}:\n"
              "history, margins and other changes, kernel logs, registers and traces.\n"
              "The certificate, passwords and approved agents are kept.")
        try:
            answer = input("Remove? [y/N] ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            sys.exit("Nothing was removed")
    try:
        database.remove(store.database)
        for path in old:
            path.unlink(missing_ok=True)
    except BlockingIOError:
        sys.exit("Error: the database is in use, stop the collector first")
    except (OSError, sqlite3.Error) as err:
        sys.exit(f"Error: {err}")
    print("Removed, the collector creates a new one when it is started")


def agents(args):
    store = Store(args.directory)
    for agent, data in store.read(store.agents).items():
        print(f"{agent[:16]}  approved  {data['name']}")
    for agent, data in store.read(store.pending).items():
        print(f"{agent[:16]}  waiting   {data['host']} from {data['address']}")


def find(agents, prefix):
    found = [a for a in agents if a.startswith(prefix)]
    if len(prefix) < 16 or len(found) != 1:
        sys.exit(f"Error: no such agent: {prefix}")
    return found[0]


def approve(args):
    store = Store(args.directory)
    approved = store.read(store.agents)
    agent = find(store.read(store.pending), args.id)
    if any(a["name"] == args.name for a in approved.values()):
        sys.exit(f"Error: there is already a host called {args.name}, remove it first")
    approved[agent] = {"name": args.name}
    store.write(store.agents, approved)


def remove(args):
    store = Store(args.directory)
    approved = store.read(store.agents)
    del approved[find(approved, args.id)]
    store.write(store.agents, approved)


def add_user(args):
    store = Store(args.directory)
    if not store.certificate.exists():
        sys.exit("Error: use 'vasama collector init' first")
    known = store.read(store.users)
    is_first = not known
    try:
        password = users.create(known, args.name, args.allow_changes)
    except ValueError as err:
        sys.exit(f"Error: {err}")
    store.write(store.users, known)
    if is_first:
        # Somebody may know the shared ones.
        store.replace_passwords()
        print("The shared passwords were replaced, the new ones are only for this system", file=sys.stderr)
    print(f"Password of {args.name}, it is not shown again:", file=sys.stderr)
    print(password)


def remove_user(args):
    store = Store(args.directory)
    known = store.read(store.users)
    if args.name not in known:
        sys.exit(f"Error: there is no user called {args.name}")
    del known[args.name]
    store.write(store.users, known)


def list_users(args):
    store = Store(args.directory)
    for name, user in sorted(store.read(store.users).items()):
        print(f"{name}  {'changes' if user['changes'] else 'view only'}")


def install(args):
    store = Store(args.directory)
    if not store.certificate.exists():
        sys.exit("Error: use 'vasama collector init' first")
    try:
        url = args.url or certificates.url(store.certificate)
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/"):
            sys.exit("Error: address of the collector must be https://HOST[:PORT]")
        store.create_image_secret()
        image.create(args.output, url, store.certificate, store.image_secret, args.allow_changes,
                     args.allow_register_writes)
    except (OSError, subprocess.CalledProcessError) as err:
        sys.exit(f"Error: {err}")
    print(f"Installed to {args.output}, using collector {url}")


def trust(args):
    store = Store(args.directory)
    if not store.certificate.exists():
        sys.exit("Error: use 'vasama collector run' first")
    certificates.trust(store.certificate)


def untrust(args):
    certificates.untrust()
