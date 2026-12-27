"""Sends topology of this host to the collector.

There are two processes. The one that runs as root reads the hardware and only
writes to a pipe. The other one does everything that has to do with the network
and does not have any privileges.
"""

import collections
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
MAX_QUEUED = 50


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
        self.changed = True
        self.read_at = 0  # Not before this
        self.settled_at = 0
        self.settle_end = 0
        self.discarded = 0
        # These are for the full read.
        self.pipe = None
        self.contents = b""
        self.activated = []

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

    def start_full(self):
        """Starts reading everything.

        This takes several seconds so use another process to be able to handle the events at the
        same time.
        """
        import tbtools

        read_end, write_end = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(read_end)
                host = topology.host(self.name, tbtools.State.capture())
                with os.fdopen(write_end, "wb") as f:
                    f.write(json.dumps(host).encode())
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
        os.waitpid(self.reader, 0)
        self.read_at = time.monotonic() + MIN_INTERVAL
        if not self.contents:
            self.changed = True
            return
        # If there were changes this can have any mix of old and new. However, do not wait forever
        # if something changes all the time.
        if self.changed and self.discarded < 3:
            self.discarded += 1
            return
        self.discarded = 0
        self.send(json.loads(self.contents))
        self.handle(self.activated)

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
        self.send_quick()

    def run(self, network):
        import tbtools

        tbtools.mount_debugfs()
        # This must be before the first read so that nothing is missed.
        monitor = tbtools.Monitor()
        self.send_quick()

        while os.waitpid(network, os.WNOHANG)[0] == 0:
            timeout = 5
            if self.changed and self.pipe is None:
                left = max(self.read_at, self.settled_at) - time.monotonic()
                if left <= 0:
                    self.start_full()
                else:
                    timeout = min(timeout, left)
            waiting = [monitor.fileno()] + ([self.pipe] if self.pipe is not None else [])
            ready = select.select(waiting, [], [], timeout)[0]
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

    def post(self, path, body=b"", age=0):
        """Age tells how long ago it happened, clocks of the systems can be different."""
        connection = http.client.HTTPSConnection(*self.address, timeout=30, context=self.context)
        try:
            connection.request("POST", path, body, {**self.headers, "X-Age": f"{age:.1f}"})
            return connection.getresponse().status
        finally:
            connection.close()


def send_all(client, queue):
    """Sends everything in the queue. Returns the last status."""
    while queue:
        added, state = queue[0]
        status = client.post("/agent/state", state, time.monotonic() - added)
        if status == http.HTTPStatus.FORBIDDEN:
            # Only what is there when we are approved matters.
            while len(queue) > 1:
                queue.popleft()
            break
        if status not in (http.HTTPStatus.NO_CONTENT, http.HTTPStatus.BAD_REQUEST,
                          http.HTTPStatus.REQUEST_ENTITY_TOO_LARGE):
            break
        # There is no use to send the same again if it was refused.
        queue.popleft()
    return status


def send_loop(client, pipe):
    """Sends what comes from the pipe."""
    queue = collections.deque(maxlen=MAX_QUEUED)
    last = None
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
            queue.extend((time.monotonic(), line) for line in lines)
            last = lines[-1]

        previous, wait = status, HEARTBEAT
        try:
            if not queue:
                status = client.post("/agent/ping")
                if status in (http.HTTPStatus.CONFLICT, http.HTTPStatus.FORBIDDEN):
                    # The collector was restarted and does not have it any more.
                    queue.append((time.monotonic(), last))
            if queue:
                status = send_all(client, queue)
            retry = 1
            if status == http.HTTPStatus.FORBIDDEN:
                wait = PENDING_RETRY
            elif queue:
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
