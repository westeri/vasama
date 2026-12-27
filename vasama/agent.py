"""Sends topology of this host to the collector.

There are two processes. The one that runs as root reads the hardware and only
writes to a pipe. The other one does everything that has to do with the network
and does not have any privileges.
"""

import hashlib
import http.client
import json
import os
import pathlib
import platform
import pwd
import re
import secrets
import select
import socket
import ssl
import sys
import time
import urllib.parse

from . import topology

# Reading the topology wakes up the hardware and takes seconds, so do not do it all the time.
MIN_INTERVAL = 10
SETTLE = 1
MAX_SETTLE = 10

HEARTBEAT = 30
PENDING_RETRY = 5
MAX_RETRY = 60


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


class Reader:
    """Reads the topology each time it changes. This is the part that needs root."""

    def __init__(self, output, name):
        self.output = output
        self.name = name
        self.host = None

    def send(self, host):
        # Time is different each time.
        if self.host and {**host, "time": None} == {**self.host, "time": None}:
            return
        self.host = host
        self.output.write(json.dumps(host).encode() + b"\n")
        self.output.flush()

    def send_quick(self):
        """Sends what can be found out without waking up the hardware."""
        import tbtools

        empty = {
            "name": self.name, "kernel": platform.release(), "time": None, "errors": [],
            "nodes": [], "tunnels": [],
        }
        try:
            host = topology.quick_host(tbtools.find_devices(), self.host or empty)
        except OSError:
            # Something was removed at the same time, there will be an event about it.
            return
        # Changes in the tunnels cannot be seen here.
        if not self.host or any(host[k] != self.host[k] for k in ("nodes", "tunnels")):
            self.send(host)

    def run(self, network):
        import tbtools

        tbtools.mount_debugfs()
        # This must be before the first read so that nothing is missed.
        monitor = tbtools.Monitor()
        self.send_quick()
        changed = True
        not_before = 0

        while os.waitpid(network, os.WNOHANG)[0] == 0:
            if changed and time.monotonic() >= not_before:
                try:
                    self.send(topology.host(self.name, tbtools.State.capture()))
                    changed = False
                except OSError as err:
                    log(f"Failed to read the topology: {err}")
                not_before = time.monotonic() + MIN_INTERVAL
            timeout = max(0, not_before - time.monotonic()) if changed else 5
            changed |= self.wait(monitor, min(timeout, 5))
        sys.exit("Error: network process ended")

    def wait(self, monitor, timeout):
        """Returns True if there were changes."""
        try:
            changed = any([is_change(e, self.host) for e in monitor.read(timeout=timeout)])
            if not changed:
                return False
            self.send_quick()
            # There are many events when something is connected.
            end = time.monotonic() + MAX_SETTLE
            while time.monotonic() < end and monitor.read(timeout=SETTLE):
                self.send_quick()
            return True
        except OSError as err:
            # Most likely there were too many events.
            log(f"Failed to read events: {err}")
            time.sleep(1)
            return True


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
        }

    def post(self, path, body=b""):
        connection = http.client.HTTPSConnection(*self.address, timeout=30, context=self.context)
        try:
            connection.request("POST", path, body, self.headers)
            return connection.getresponse().status
        finally:
            connection.close()


def send_loop(client, pipe):
    """Sends what comes from the pipe, only the last one matters."""
    state, sent = None, False
    status = None
    retry = 1
    wait = None
    pending = b""

    while True:
        if select.select([pipe], [], [], wait)[0]:
            data = os.read(pipe, 1 << 20)
            if not data:
                return
            *lines, pending = (pending + data).split(b"\n")
            if not lines:
                continue
            state, sent = lines[-1], False

        previous, wait = status, HEARTBEAT
        try:
            if sent:
                status = client.post("/agent/ping")
                if status == http.HTTPStatus.CONFLICT:
                    # The collector was restarted and does not have it any more.
                    sent = False
            if state and not sent:
                status = client.post("/agent/state", state)
                sent = status == http.HTTPStatus.NO_CONTENT
            retry = 1
            if status == http.HTTPStatus.FORBIDDEN:
                sent, wait = False, PENDING_RETRY
            elif not sent:
                wait = MAX_RETRY
        except (OSError, http.client.HTTPException) as err:
            status = str(err)
            wait = retry
            retry = min(retry * 2, MAX_RETRY)

        if status != previous:
            if sent:
                log("Connected to the collector")
            elif status == http.HTTPStatus.FORBIDDEN:
                log("Waiting to be approved in the collector")
            else:
                log(f"Failed to send to the collector: {status}")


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
        key = read_key(args.key)
        client = Client(args.collector, args.ca, key)
        saved = topology.host("", topology.read_state(args.input)) if args.input else None
    except (OSError, ValueError) as err:
        sys.exit(f"Error: {err}")

    log(f"Agent ID {agent_id(key)[:16]} on {platform.node()}")

    read_end, write_end = os.pipe()
    network = os.fork()
    if network == 0:
        code = 1
        try:
            os.close(write_end)
            drop_privileges(args.user)
            send_loop(client, read_end)
            code = 0
        except KeyboardInterrupt:
            pass
        except Exception as err:  # Must not continue as the parent
            log(f"Error: {type(err).__name__}: {err}")
        finally:
            os._exit(code)

    os.close(read_end)
    try:
        with os.fdopen(write_end, "wb") as output:
            reader = Reader(output, "")
            if saved:
                reader.send(saved)
                os.waitpid(network, 0)
            else:
                reader.run(network)
    except KeyboardInterrupt:
        pass
    except OSError as err:
        sys.exit(f"Error: {err}")
