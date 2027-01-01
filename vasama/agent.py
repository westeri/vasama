# SPDX-License-Identifier: MIT
"""Sends topology of this host to the collector.

There are two processes. The one that runs as root reads the hardware and only
writes to a pipe. The other one does everything that has to do with the network
and does not have any privileges.

There is also a socket between the two. The one that runs as root checks
everything that comes from it. Only registers can be read unless changes are
allowed.
"""

import collections
import hashlib
import hmac
import http.client
import itertools
import json
import math
import os
import pathlib
import platform
import pwd
import queue
import re
import secrets
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

from . import (buses, changes, counters, disks, displays, kernellog, lab, power, reboot, registers, states, streams, suspend,
               topology, traces)

BUS = pathlib.Path("/sys/bus/thunderbolt")  # Not there if the driver is not loaded

# Reading the topology wakes up the hardware and takes seconds, so do not do it all the time.
MIN_INTERVAL = 10
SETTLE = 1
MAX_SETTLE = 10

HEARTBEAT = 30
PENDING_RETRY = 5
MAX_CRASH = 500  # Messages of a single crash
MAX_RETRY = 60
MAX_QUEUED = 50
MAX_STATES = 3  # These are around 1 MB each
STATE = b"+"  # Lines that have the full state start with this

POWER = b"~"  # Same for the runtime PM status
POWER_INTERVAL = 5
POWER_REFRESH = 30  # The times change even if nothing else does

BUSES_INTERVAL = 5
BUSES_SETTLE = 1  # Finding everything that is behind a hub takes a while

MAX_LOG = 50000
LOG_BATCH = 500

PRODUCT_UUID = "/sys/class/dmi/id/product_uuid"
VPD_SERIAL = "/sys/firmware/vpd/ro/serial_number"  # Chromebooks do not have the UUID

MAX_COMMAND = 16384
MAX_ANSWER = 15 << 20
MAX_PART = 65536  # Of the answer, all of it does not fit to the socket
SEND_TIMEOUT = 10
CHANGE_TIMEOUT = 30
SUSPEND_TIMEOUT = 90  # The sleep is not in this, but some devices can take very long

# If something takes longer than this it has most likely stopped responding.
READ_LIMIT = 100
CHANGE_LIMIT = 100
LOOP_LIMIT = 150


def log(message):
    print(message, file=sys.stderr, flush=True)


def read_key(path):
    """Returns the key that identifies this host, creates it if there is none."""
    path = pathlib.Path(path)
    try:
        key = path.read_text(encoding="ascii").strip()
        if not re.fullmatch("[0-9a-f]{64}", key):
            raise ValueError(f"{path} is not a valid key")
        return key
    except FileNotFoundError:
        pass
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(key + "\n")
    return key


class NoIdentity(ValueError):
    """There is nothing in the system that tells it apart from the others."""


def system_identity(product_uuid=PRODUCT_UUID, vpd_serial=VPD_SERIAL):
    """Returns what is different in each system and stays the same."""
    def read(path):
        try:
            return pathlib.Path(path).read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError):
            return ""

    uuid = read(product_uuid).lower()
    digits = uuid.replace("-", "")
    # Some systems do not have a real one.
    if (re.fullmatch("[0-9a-f]{32}", digits) and len(set(digits)) > 1
            and uuid != "03000200-0400-0500-0006-000700080009"):
        return uuid
    serial = read(vpd_serial)
    if len(set(serial)) > 1:
        return f"serial {serial}"
    raise NoIdentity("this system does not have a unique UUID or serial number")


def derive_key(secret, **paths):
    """Returns key that is the same after each boot, even if nothing can be stored.

    The secret can be shared by many hosts, identity of the system makes the key different.
    """
    secret = pathlib.Path(secret).read_text(encoding="ascii").strip()
    if not re.fullmatch("[0-9a-f]{64}", secret):
        raise ValueError("the secret is not valid")
    identity = system_identity(**paths)
    return hmac.new(bytes.fromhex(secret), identity.encode(), hashlib.sha256).hexdigest()


def find_key(secret, path):
    """Returns the derived key, or the one that is stored if there is nothing to derive it from."""
    if not secret:
        return read_key(path)
    try:
        return derive_key(secret)
    except NoIdentity as err:
        log(f"Using the key in {path}, {err}")
        return read_key(path)


def agent_id(key):
    return hashlib.sha256(key.encode()).hexdigest()


def tunnel_ends(tunnel):
    """Returns ends of the tunnel in the same format as in the events."""
    return frozenset(end.split("-", 1)[1] for end in (tunnel["src"], tunnel["dst"]))


def is_change(event, host):
    """Is this something that is not in the topology that was read the last time.

    All the tunnels are activated again when the hardware wakes up. It does that also when the
    topology is read, so this would never end if these were taken as changes.
    """
    if event.tunnel_event != "activated" or not host:
        return True
    ends = re.match(r"([0-9a-f]+:\d+) <-> ([0-9a-f]+:\d+) ", event.tunnel_details or "")
    if not ends:
        return True
    domain = f"{event.device.domain}-"
    return not any(
        t["src"].startswith(domain) and tunnel_ends(t) == frozenset(ends.groups())
        for t in host["tunnels"]
    )


def present(devices):
    """Returns the devices that were there when they were read.

    The others can have only some of the attributes, and there will be an event about them. The kernel
    removes uevent first.
    """
    return [d for d in devices if (BUS / "devices" / d.kernel_name / "uevent").exists()]


class Reader:
    """Reads the topology each time it changes. This is the part that needs root."""

    def __init__(self, output, name, commands=None, log=None, log_output=None,
                 allow_changes=False, allow_writes=False):
        self.output = output
        self.log = log
        self.log_output = log_output
        self.commands = commands
        self.allow_changes = allow_changes
        self.allow_writes = allow_writes
        self.change = None  # Process that makes a change or reads registers
        self.keeps_topology = False
        self.tracing = False
        self.counting = []  # What keeps the driver counting packets
        self.suspending = False
        self.write_time = 0  # When the host is hibernated
        self.name = name
        self.host = None
        self.changed = True
        self.read_at = 0  # Not before this
        self.settled_at = 0
        self.asked = False  # Send it even if nothing changed
        self.settle_end = 0
        self.discarded = 0
        self.power = None
        self.power_read = self.power_sent = -math.inf
        self.buses = self.new_buses = None
        self.buses_read_at = 0
        # These are for the full read.
        self.pipe = None
        self.contents = b""
        self.activated = []

    def send(self, host, state=None):
        """State is everything that was read at the same time."""
        host = {k: v for k, v in host.items() if k not in lab.FLAGS}
        host["buses"] = self.buses
        host["hibernation"] = suspend.hibernation()
        if self.tracing:
            host["tracing"] = True
        if self.counting:
            host["counting"] = True
        # Time is different each time.
        if self.host and {**host, "time": None} == {**self.host, "time": None}:
            return
        self.host = host
        self.output.write(json.dumps(host).encode() + b"\n")
        if state:
            self.output.write(STATE + state + b"\n")
        self.output.flush()

    def empty_host(self):
        return {
            "name": self.name, "complete": True, "kernel": platform.release(), "build": platform.version(),
            "time": time.time(), "errors": [], "nodes": [], "tunnels": [],
            "buses": None, "hibernation": None, "displays": None,
        }

    def send_power(self):
        """Sends the runtime PM status if it changed. This does not wake up the hardware."""
        now = time.monotonic()
        if now - self.power_read < POWER_INTERVAL:
            return
        self.power_read = now
        found = power.read()
        if power.is_same(self.power, found) and now - self.power_sent < POWER_REFRESH:
            return
        self.power, self.power_sent = found, now
        self.output.write(POWER + json.dumps(found).encode() + b"\n")
        self.output.flush()

    def update_buses(self):
        """Sends the PCI and USB devices if they changed, after they are the same twice."""
        now = time.monotonic()
        if now < self.buses_read_at:
            return
        found = buses.read()
        if found == self.buses:
            self.new_buses = None
        elif found != self.new_buses:
            self.new_buses = found
        else:
            self.buses, self.new_buses = found, None
            if self.host:
                self.send(self.host)
        self.buses_read_at = now + (BUSES_SETTLE if self.new_buses else BUSES_INTERVAL)

    def send_quick(self, events=()):
        """Sends what can be found out without waking up the hardware."""
        import tbtools

        try:
            host = topology.quick_host(present(tbtools.find_devices()),
                                       self.host or {**self.empty_host(), "time": None})
        except OSError:
            # Something was removed at the same time, there will be an event about it.
            return
        host = topology.update_tunnels(host, events)
        if not self.host or any(host[k] != self.host[k] for k in ("nodes", "tunnels")):
            self.send(host)

    def start_full(self):
        """Starts reading everything.

        This takes several seconds so use another process to be able to handle the events at the
        same time.
        """
        import tbtools

        if not BUS.exists():
            # Some systems have the host controller only when something is connected, and the driver
            # is not loaded before that. There will be an event when it is.
            self.changed = False
            self.finish_full(self.empty_host())
            return

        read_end, write_end = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                signal.alarm(READ_LIMIT)
                os.close(read_end)
                state = tbtools.State.capture()
                host = {**topology.host(self.name, state), "build": platform.version(), "displays": displays.read()}
                contents = json.dumps(host) + "\n" + states.to_line(state)
                with os.fdopen(write_end, "wb") as f:
                    f.write(contents.encode())
            except BaseException as err:  # Must not continue as the parent
                log(f"Failed to read the topology: {err}")
            finally:
                os._exit(0)
        os.close(write_end)
        self.pipe, self.contents, self.reader = read_end, b"", pid
        self.activated = []
        self.changed = False

    def continue_full(self):
        data = os.read(self.pipe, 1 << 20)
        if data:
            self.contents += data
            return
        os.close(self.pipe)
        self.pipe = None
        failed = os.waitpid(self.reader, 0)[1]
        self.read_at = time.monotonic() + MIN_INTERVAL
        if failed or not self.contents:
            self.contents = b""
            self.changed = True
            return
        # If there were changes this can have any mix of old and new. However, do not wait forever
        # if something changes all the time.
        if self.changed and self.discarded < 3:
            self.discarded += 1
            return
        host, _, state = self.contents.partition(b"\n")
        self.contents = b""
        self.finish_full(json.loads(host), state)
        self.handle(self.activated)

    def finish_full(self, host, state=None):
        self.discarded = 0
        if self.asked:
            self.asked = False
            self.host = None
            self.buses = buses.read()
        self.send(host, state)

    def handle(self, events):
        if self.pipe is not None:
            # Reading causes these. After it is done we know if there was anything new.
            self.activated += [e for e in events if e.tunnel_event == "activated"]
            events = [e for e in events if e.tunnel_event != "activated"]
        if not any(is_change(e, self.host) for e in events):
            return
        now = time.monotonic()
        # There are many events when something is connected.
        if not self.changed:
            self.settle_end = now + MAX_SETTLE
        self.changed = True
        self.settled_at = min(now + SETTLE, self.settle_end)
        self.send_quick(events)

    def send_log(self, messages, boot):
        for i in range(0, len(messages), LOG_BATCH):
            batch = {"boot": boot, "messages": messages[i:i + LOG_BATCH]}
            self.log_output.write(json.dumps(batch).encode() + b"\n")
        self.log_output.flush()

    def start_change(self):
        """Makes a change in another process, so it is completed even if this one is stopped.

        Reading registers can take a while so it is done in the same way.
        """
        data = self.commands.recv(MAX_COMMAND)
        if not data:
            self.commands = None
            return
        # The previous one ends right after it has sent the answer.
        for _ in range(10):
            self.end_change()
            if self.change is None:
                break
            time.sleep(0.05)
        else:
            log("Refused a change, there is one already")
            send_answer(self.commands, {**empty_answer(parse_request(data)),
                                        "message": "the previous change or read has not finished, the host may be stuck"})
            return
        request = parse_request(data)
        if request["command"] == lab.REFRESH:
            self.refresh(request)
            return
        if counters.is_command(request["command"]):
            # This must be here because it ends when the process does.
            send_answer(self.commands, make_change(request, self.allow_changes, run=self.set_counting))
            if self.host:
                self.send(self.host)
            return
        if changes.is_trace(request["command"]) and self.allow_changes:
            # Otherwise these are in the trace.
            while self.pipe is not None:
                self.continue_full()
            self.tracing = True
        self.suspending = suspend.is_suspend(request["command"]) and self.allow_changes
        self.write_time = suspend.write_time(request["command"]) if self.suspending else 0
        # The processes are stopped almost immediately, so the next round is too late for this.
        signal.alarm(LOOP_LIMIT + self.write_time)
        # Must not be in the middle of this when the hardware goes to sleep.
        while self.suspending and self.pipe is not None:
            self.continue_full()
        pid = os.fork()
        if pid:
            self.change = pid
            self.keeps_topology = (is_read(request["command"]) or changes.is_trace(request["command"])
                                   or disks.is_read(request["command"]) or streams.is_test(request["command"])
                                   and request["command"].get("step") != "open")
            return
        try:
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            # This must not just end, otherwise a port can be left in reset.
            signal.signal(signal.SIGALRM, change_takes_too_long)
            signal.alarm(CHANGE_LIMIT + self.write_time)
            send_answer(self.commands, answer(request, self.allow_changes, self.allow_writes))
        except BaseException as err:  # Must not continue as the parent
            log(f"Failed to answer to the collector: {err}")
        finally:
            os._exit(0)

    def refresh(self, request):
        """Reads the topology now. It is sent when it is ready, like all the others."""
        result = {"id": request["id"], "done": not self.tracing, "margins": [],
                  "message": "not possible when tracing" if self.tracing else ""}
        if not self.tracing:
            self.asked = True
            # It may be read already.
            if self.pipe is None:
                self.changed = True
                self.read_at = self.settled_at = 0
        send_answer(self.commands, result)

    def set_counting(self, command):
        if not command["enabled"]:
            counters.stop(self.counting)
        elif not self.counting:
            self.counting = counters.start()
        return []

    def end_change(self):
        if self.change is None or os.waitpid(self.change, os.WNOHANG)[0] == 0:
            return
        self.change = None
        self.suspending = False
        self.write_time = 0
        self.update_tracing()
        if self.keeps_topology:
            return
        # There may not be an event about it.
        self.changed = True
        self.settle_end = time.monotonic() + MAX_SETTLE
        self.settled_at = time.monotonic() + SETTLE
        self.send_quick()

    def update_tracing(self):
        self.tracing = traces.is_enabled()
        if self.host:
            self.send(self.host)

    def run(self, network):
        import tbtools

        tbtools.mount_debugfs()
        traces.prepare()
        # This must be before the first read so that nothing is missed.
        monitor = tbtools.Monitor()
        self.buses = buses.read()
        self.send_quick()

        while os.waitpid(network, os.WNOHANG)[0] == 0:
            timeout = POWER_INTERVAL
            # Ends the whole process if it does not get here again, the init script starts it again.
            # This works also when it is stuck in tbtools.
            signal.alarm(LOOP_LIMIT + self.write_time)
            if self.change is None:
                # This can be started by others too.
                self.update_tracing()
            self.send_power()
            # Many of the devices come and go when the system is suspended.
            if not self.suspending:
                self.update_buses()
                if self.new_buses:
                    timeout = BUSES_SETTLE
            # Reading the topology would fill the trace.
            if self.changed and self.pipe is None and not self.tracing and not self.suspending:
                left = max(self.read_at, self.settled_at) - time.monotonic()
                if left <= 0:
                    self.start_full()
                else:
                    timeout = min(timeout, left)
            waiting = [monitor.fileno()] + ([self.pipe] if self.pipe is not None else [])
            if self.commands:
                waiting.append(self.commands)
            if self.log:
                waiting.append(self.log)
            if self.change is not None:
                timeout = min(timeout, 0.2)
            ready = select.select(waiting, [], [], timeout)[0]
            self.end_change()
            if self.log in ready:
                self.send_log(self.log.read(), self.log.boot)
            if self.commands in ready:
                self.start_change()
            if self.pipe in ready:
                self.continue_full()
            if monitor.fileno() in ready:
                try:
                    self.handle(monitor.read(timeout=0))
                except OSError as err:
                    # Most likely there were too many events.
                    log(f"Failed to read events: {err}")
                    self.changed = True
                    self.send_quick()
        sys.exit("Error: network process ended")


def change_takes_too_long(*args):
    raise TimeoutError("this takes too long")


def parse_request(data):
    """Data comes from the process that does not have privileges."""
    try:
        request = json.loads(data)
        if lab.matches(request, {"id": str, "command": None}):
            return request
    except (ValueError, RecursionError):
        pass
    return {"id": "", "command": None}


def is_read(command):
    return registers.is_read(command) or traces.is_read(command) or states.is_read(command)


def answer(request, allow_changes, allow_writes=False):
    if traces.is_read(request["command"]):
        return read_trace(request)
    if states.is_read(request["command"]):
        return read_state(request)
    if registers.is_read(request["command"]):
        return read_registers(request)
    return make_change(request, allow_changes, allow_writes)


def answer_header(request):
    return json.dumps(request["id"]).encode() + b"\n"


def send_answer(commands, result):
    """Sends the answer in parts, the last one is marked with a dot."""
    header, data = answer_header(result), encode_answer(result)
    for i in range(0, len(data), MAX_PART):
        last = i + MAX_PART >= len(data)
        commands.send(header + (b"." if last else b"+") + data[i:i + MAX_PART])


def receive_answer(commands, request):
    """Returns None if the other end is not there any more."""
    header, data = answer_header(request), b""
    while True:
        part = commands.recv(MAX_COMMAND + MAX_PART)
        if not part:
            return None
        # Skip the ones that were too late.
        if part.startswith(header):
            data += part[len(header) + 1:]
            if part[len(header):len(header) + 1] == b".":
                return data


def encode_answer(result):
    data = json.dumps(result, separators=(",", ":")).encode()
    if len(data) > MAX_ANSWER:
        result = {**result, "done": False, "message": "there is too much data",
                  **({"trace": None} if "trace" in result else {"state": None} if "state" in result
                     else {"registers": []})}
        data = json.dumps(result).encode()
    return data


def read_registers(request):
    result = {"id": request["id"], "done": False, "message": "", "registers": []}
    try:
        result["registers"] = registers.run(request["command"])
        result["done"] = True
    except (OSError, LookupError, TypeError, ValueError) as err:
        result["message"] = str(err)[:200] or type(err).__name__
    return result


def read_trace(request):
    result = {"id": request["id"], "done": False, "message": "", "trace": None}
    try:
        result["trace"] = traces.read()
        result["done"] = True
    except (OSError, LookupError, TypeError, ValueError) as err:
        result["message"] = str(err)[:200] or type(err).__name__
    return result


def read_state(request):
    result = {"id": request["id"], "done": False, "message": "", "state": None}
    try:
        result["state"] = states.read(request["command"])
        result["done"] = True
    except (OSError, LookupError, TypeError, ValueError) as err:
        result["message"] = str(err)[:200] or type(err).__name__
    return result


def make_change(request, allow_changes=True, allow_writes=False, run=None):
    result = {"id": request["id"], "done": False, "message": "", "margins": []}
    try:
        if registers.is_write(request["command"]):
            if not allow_writes:
                raise ValueError("writing registers is not allowed on this host")
        elif not allow_changes:
            raise ValueError("changes are not allowed on this host")
        changes.check(request["command"])
        log(f"{changes.describe(request['command'])}: started")
        if streams.is_test(request["command"]):
            result["data"] = streams.run(request["command"])
        elif disks.is_read(request["command"]):
            result["disks"] = disks.run(request["command"])
        elif suspend.is_suspend(request["command"]):
            result["sleep"] = suspend.run(request["command"])
        elif reboot.is_reboot(request["command"]) or reboot.is_power_off(request["command"]):
            reboot.run(request["command"])
        else:
            result["margins"] = (run or changes.run)(request["command"])
        result["done"] = True
    except (OSError, LookupError, TypeError, ValueError, RecursionError, subprocess.SubprocessError) as err:
        result["message"] = str(err)[:200] or type(err).__name__
    log(f"Change {'done' if result['done'] else 'failed: ' + result['message']}")
    return result


class Client:
    """Talks to the collector."""

    def __init__(self, url, ca, key):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/"):
            raise ValueError("address of the collector must be https://HOST[:PORT]")
        self.address = (parts.hostname, parts.port or 8443)
        self.context = ssl.create_default_context(cafile=ca)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.headers = {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "X-Host-Name": re.sub(r"[^\w.-]", "_", socket.gethostname(), flags=re.ASCII),
            "X-Version": lab.agent_version(),
        }

    def post(self, path, body=b"", age=0):
        return self.request(path, body, age)[0]

    def request(self, path, body=b"", age=0, headers=None):
        """Returns status and contents of the response.

        Age tells how long ago it happened, clocks of the systems can be different.
        """
        connection = http.client.HTTPSConnection(*self.address, timeout=30, context=self.context)
        try:
            connection.connect()
            # The collector finds out from the time how different the clocks are.
            connection.request("POST", path, body, {**self.headers, "X-Age": f"{age:.1f}",
                                                   "X-Time": f"{time.time():.6f}",
                                                   **(headers or {})})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()


def is_state(line):
    return line.startswith(STATE)


def is_topology(line):
    return not line.startswith((STATE, POWER))


def uptime():
    """Unlike the monotonic clock this runs also when the host sleeps."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def empty_answer(request):
    """Returns what tells that the request was not done."""
    command = request["command"]
    contents = ({"trace": None} if traces.is_read(command) else {"state": None} if states.is_read(command)
                else {"registers": []} if registers.is_read(command) else {"margins": []})
    return {"id": request["id"], "done": False, "message": lab.NO_ANSWER, **contents}


def send_all(client, queue):
    """Sends everything in the queue. Returns the last status."""
    while queue:
        added, state = queue[0]
        age = uptime() - added
        if is_state(state):
            status = client.post("/agent/full-state", state[len(STATE):], age)
            if status == http.HTTPStatus.NOT_FOUND:
                status = http.HTTPStatus.NO_CONTENT  # Earlier collectors do not need these
        elif state.startswith(POWER):
            status = client.post("/agent/power", state[len(POWER):])
            if status == http.HTTPStatus.NOT_FOUND:
                status = http.HTTPStatus.NO_CONTENT
        else:
            status = client.post("/agent/state", state, age)
        if status == http.HTTPStatus.FORBIDDEN:
            # Only what is there when we are approved matters.
            while any(is_topology(line) for _, line in itertools.islice(queue, 1, None)):
                queue.popleft()
            break
        if status not in (http.HTTPStatus.NO_CONTENT, http.HTTPStatus.BAD_REQUEST,
                          http.HTTPStatus.REQUEST_ENTITY_TOO_LARGE):
            break
        # There is no use to send the same again if it was refused.
        queue.popleft()
    return status


def forward_change(commands, data):
    """Passes the request to the process that runs as root. Returns the result."""
    request = json.loads(data)
    commands.send(json.dumps(request).encode())
    commands.settimeout(SUSPEND_TIMEOUT + suspend.write_time(request["command"])
                        if suspend.is_suspend(request["command"]) else CHANGE_TIMEOUT)
    try:
        return receive_answer(commands, request)
    except TimeoutError:
        return json.dumps(empty_answer(request)).encode()


def command_loop(client, commands, allow_changes=True, allow_writes=False, can_count=False):
    """Waits for requests from the collector, so there is no need to listen on any port."""
    allowed = ["registers", "refresh", "state"]
    if allow_changes:
        allowed += ["changes", "trace", "data", "suspend", "hibernate", "reboot", "power-off", "clear",
                    "disks"]
        if can_count:
            allowed.append("count")
    if allow_writes:
        allowed.append("writes")
    headers = {"X-Allow": ", ".join(allowed)}
    retry = 1
    while True:
        wait = 0
        try:
            status, data = client.request("/agent/command", headers=headers)
            retry = 1
            if status == http.HTTPStatus.OK:
                result = forward_change(commands, data)
                if result is None:
                    return
                # The change itself can cut the network for a while.
                end = time.monotonic() + (suspend.RETRY_TIME if b'"sleep"' in result else 10)
                while time.monotonic() < end:
                    try:
                        client.post("/agent/result", result)
                        break
                    except (OSError, http.client.HTTPException):
                        time.sleep(1)
            elif status == http.HTTPStatus.FORBIDDEN:
                wait = PENDING_RETRY
            elif status != http.HTTPStatus.NO_CONTENT:
                wait = MAX_RETRY
        except (OSError, http.client.HTTPException):
            # The other loop tells about these.
            wait = retry
            retry = min(retry * 2, MAX_RETRY)
        except (ValueError, LookupError, TypeError) as err:
            log(f"Invalid request from the collector: {err}")
            wait = 1
        time.sleep(wait)


class LogQueue:
    """Messages of the kernel log that have not been sent yet."""

    def __init__(self, pipe):
        self.changed = threading.Condition()
        self.messages = collections.deque(maxlen=MAX_LOG)
        self.boot = None
        self.closed = False
        # Reading must not wait for the network because the other end is the one that also reads
        # the topology.
        threading.Thread(target=self.read, args=(pipe,), daemon=True).start()

    def read(self, pipe):
        with os.fdopen(pipe, "rb") as f:
            for line in f:
                batch = json.loads(line)
                with self.changed:
                    self.boot = batch["boot"]
                    self.messages.extend(batch["messages"])
                    self.changed.notify_all()
        with self.changed:
            self.closed = True
            self.changed.notify_all()

    def wait(self, needed):
        """Waits for messages that are needed, or for any if that is not known yet.

        Returns None if there will not be more of them.
        """
        with self.changed:
            while True:
                while needed is not None and self.messages and self.messages[0]["seq"] < needed:
                    self.messages.popleft()
                if self.messages:
                    return list(itertools.islice(self.messages, LOG_BATCH))
                if self.closed:
                    return None
                self.changed.wait()


def log_loop(client, pipe, live=True):
    """Sends the kernel log. The collector tells where to continue from."""
    queue = LogQueue(pipe)
    needed = None
    retry = 1

    while True:
        batch = queue.wait(needed)
        if batch is None:
            return
        # Ask first what it has already.
        body = {"boot": queue.boot, "now": time.time() if live else None,
                "messages": [] if needed is None else batch}
        try:
            status, data = client.request("/agent/log", json.dumps(body).encode())
            retry = 1
            if status == http.HTTPStatus.OK:
                needed = json.loads(data)["next"]
                # There are usually many at the same time.
                wait = 0 if len(batch) == LOG_BATCH else 0.2
            elif status == http.HTTPStatus.BAD_REQUEST and needed is not None:
                # There is no use to send the same again.
                needed = batch[-1]["seq"] + 1
                wait = 0
            elif status == http.HTTPStatus.FORBIDDEN:
                needed = None
                wait = PENDING_RETRY
            else:
                wait = MAX_RETRY
        except (OSError, http.client.HTTPException):
            # The other loop tells about these.
            wait = retry
            retry = min(retry * 2, MAX_RETRY)
        time.sleep(wait)


def send_crashes(client, crashes):
    """Sends what was saved when the kernel crashed. The collector knows what it has already."""
    retry = 1
    for messages in crashes:
        while True:
            body = {"now": time.time(), "messages": messages[-MAX_CRASH:]}
            try:
                status = client.post("/agent/crash", json.dumps(body).encode())
                if status != http.HTTPStatus.FORBIDDEN:
                    # Older collectors do not know these.
                    break
                wait = PENDING_RETRY
            except (OSError, http.client.HTTPException):
                wait = retry
                retry = min(retry * 2, MAX_RETRY)
            time.sleep(wait)


def read_lines(pipe, lines):
    """Puts lines from the pipe to a queue, None is the last one."""
    with os.fdopen(pipe, "rb") as f:
        for line in f:
            lines.put((uptime(), line.rstrip(b"\n")))
    lines.put(None)


def add_lines(waiting, lines):
    waiting.extend(lines)
    for old in [e for e in waiting if is_state(e[1])][:-MAX_STATES]:
        waiting.remove(old)
    # Only the last one of these matters.
    for old in [e for e in waiting if e[1].startswith(POWER)][:-1]:
        waiting.remove(old)


def send_loop(client, pipe):
    """Sends what comes from the pipe."""
    # Same as with the log, the other end must not wait for the network.
    lines = queue.SimpleQueue()
    threading.Thread(target=read_lines, args=(pipe, lines), daemon=True).start()
    waiting = collections.deque(maxlen=MAX_QUEUED)
    last = None
    status = None
    retry = 1
    wait = None

    while True:
        try:
            new = [lines.get(timeout=wait)]
            while not lines.empty():
                new.append(lines.get())
        except queue.Empty:
            new = []
        if None in new:
            return
        add_lines(waiting, new)
        last = next((line for _, line in reversed(new) if is_topology(line)), last)

        previous, wait = status, HEARTBEAT
        try:
            # The runtime PM status is sent all the time and the answer does not tell about the topology.
            if all(line.startswith(POWER) for _, line in waiting):
                status = client.post("/agent/ping")
                if last and status in (http.HTTPStatus.CONFLICT, http.HTTPStatus.FORBIDDEN):
                    # The collector was restarted and does not have it any more.
                    waiting.append((uptime(), last))
            if waiting:
                status = send_all(client, waiting)
            retry = 1
            if status == http.HTTPStatus.FORBIDDEN:
                wait = PENDING_RETRY
            elif waiting:
                wait = MAX_RETRY
        except (OSError, http.client.HTTPException) as err:
            status = str(err)
            wait = retry
            retry = min(retry * 2, MAX_RETRY)

        if status != previous:
            if status == http.HTTPStatus.NO_CONTENT:
                log("Connected to the collector")
            elif status == http.HTTPStatus.FORBIDDEN:
                log("Waiting to be approved in the collector")
            else:
                log(f"Failed to send to the collector: {status}")


def end_process(args):
    """Without one of the threads this would look like working even if it does not."""
    log(f"Error: {args.exc_type.__name__}: {args.exc_value}")
    os._exit(1)


def drop_privileges(user):
    if os.getuid() != 0:
        return
    entry = pwd.getpwnam(user)
    if entry.pw_uid == 0:
        raise ValueError("the network process cannot run as root")
    os.setgroups([])
    os.setgid(entry.pw_gid)
    os.setuid(entry.pw_uid)


def run(args):
    try:
        key = find_key(args.secret, args.key)
        client = Client(args.collector, args.ca, key)
        saved, log_reader, saved_log, crashes = None, None, [], []
        if args.input:
            state = topology.read_state(args.input)
            saved = topology.host("", state)
            saved_log = kernellog.from_state(state)
            saved_boot = f"state-{state.boot_time or 0}"
        else:
            crashes = kernellog.saved_crashes()
            try:
                log_reader = kernellog.KernelLog(not args.short_log)
            except OSError as err:
                log(f"Failed to open the kernel log: {err}")
    except (OSError, ValueError) as err:
        sys.exit(f"Error: {err}")

    log(f"Agent ID {agent_id(key)[:16]} on {platform.node()}")

    if (args.allow_changes or args.allow_register_writes) and args.input:
        sys.exit("Error: saved state cannot be changed")

    if args.allow_changes:
        log("Changes are allowed")
    if args.allow_register_writes:
        log("Writing registers is allowed")
    ours, theirs = None, None
    if not saved:
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        # If nobody waits for the answer any more.
        ours.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("ll", SEND_TIMEOUT, 0))

    # The network process may not be able to read tbtools.
    can_count = ours is not None and args.allow_changes and counters.is_supported()
    read_end, write_end = os.pipe()
    log_read_end, log_write_end = os.pipe()
    network = os.fork()
    if network == 0:
        code = 1
        try:
            os.close(write_end)
            os.close(log_write_end)
            if log_reader:
                os.close(log_reader.fileno())
            drop_privileges(args.user)
            threading.excepthook = end_process
            sender = threading.Thread(target=log_loop, args=(client, log_read_end, not saved),
                                      daemon=True)
            sender.start()
            if crashes:
                threading.Thread(target=send_crashes, args=(client, crashes), daemon=True).start()
            if theirs:
                ours.close()
                threading.Thread(target=command_loop, args=(client, theirs, args.allow_changes,
                                                             args.allow_register_writes, can_count),
                                 daemon=True).start()
            send_loop(client, read_end)
            code = 0
        except KeyboardInterrupt:
            pass
        except Exception as err:  # Must not continue as the parent
            log(f"Error: {type(err).__name__}: {err}")
        finally:
            os._exit(code)

    os.close(read_end)
    os.close(log_read_end)
    if theirs:
        theirs.close()
    try:
        with os.fdopen(write_end, "wb") as output, os.fdopen(log_write_end, "wb") as log_output:
            reader = Reader(output, "", ours, log_reader, log_output, args.allow_changes,
                            args.allow_register_writes)
            if saved:
                reader.send(saved)
                reader.send_log(saved_log, saved_boot)
                os.waitpid(network, 0)
            else:
                reader.run(network)
    except KeyboardInterrupt:
        pass
    except OSError as err:
        sys.exit(f"Error: {err}")
