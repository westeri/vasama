"""Collects topologies from the agents and shows them.

Agents identify themselves with a key they have created. Only hash of it is
kept here, and nothing is accepted from an agent before it is approved.
"""

import argparse
import base64
import binascii
import datetime
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

from . import changes, history, image, lab, page

MAX_STATE = 4 << 20
MAX_PENDING = 100
PENDING_TIMEOUT = 600
OFFLINE = 75  # Agents send something at least every 30 s
LONG_POLL = 25
SHOWN_EVENTS = 200

MAX_CHANGE = 4096
POLL_TIMEOUT = 10  # Agents that allow changes wait for them all the time
START_TIMEOUT = 5  # Never do these late, something else can be connected then
RESULT_TIMEOUT = 45


class Refused(Exception):
    pass


class Store:
    """Files of the collector."""

    def __init__(self, directory):
        self.directory = pathlib.Path(directory)
        self.certificate = self.directory / "collector.pem"
        self.signing_key = self.directory / "collector.key"  # Removed after it is used
        self.server_certificate = self.directory / "server.pem"  # Has the private key too
        self.password = self.directory / "password"
        self.change_password = self.directory / "change-password"
        self.change_log = self.directory / "changes.jsonl"
        self.image_secret = self.directory / "image-secret"
        self.agents = self.directory / "agents.json"
        self.pending = self.directory / "pending.json"
        self.history = self.directory / "history.jsonl"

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
        """Creates certificate for the given names and IP addresses."""
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.certificate.exists():
            raise FileExistsError(f"{self.certificate} exists already")
        alternatives = []
        for name in names:
            if not re.fullmatch(r"[\w.:-]+", name, flags=re.ASCII):
                raise ValueError(f"invalid name: {name}")
            is_address = ":" in name or re.fullmatch(r"[\d.]+", name)
            alternatives.append(f"{'IP' if is_address else 'DNS'}:{name}")
        # Clocks of the hosts can be behind.
        start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
        end = start + datetime.timedelta(days=3650)
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-noenc", "-not_before", f"{start:%Y%m%d%H%M%SZ}",
                "-not_after", f"{end:%Y%m%d%H%M%SZ}", "-subj", "/CN=vasama collector",
                "-addext", f"subjectAltName={','.join(alternatives)}",
                "-addext", "keyUsage=critical,keyCertSign",
                "-addext", "extendedKeyUsage=serverAuth",
                "-keyout", self.signing_key, "-out", self.certificate,
            ],
            check=True, stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, umask=0o077,
        )
        self.create_server_certificate(alternatives, start, end)
        self.write(self.password, secrets.token_urlsafe(16) + "\n")

    def create_server_certificate(self, alternatives, start, end):
        """Creates the certificate that the server uses.

        Browsers do not accept the same certificate both as an authority and for the server. The
        key that signs this is removed, so the certificate that is imported to the browsers and
        given to the agents cannot be used to create certificates for other sites.
        """
        with tempfile.TemporaryDirectory(dir=self.directory) as directory:
            key, certificate = (pathlib.Path(directory) / n for n in ("key", "certificate"))
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-CA", self.certificate, "-CAkey", self.signing_key,
                    "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
                    "-not_before", f"{start:%Y%m%d%H%M%SZ}", "-not_after", f"{end:%Y%m%d%H%M%SZ}",
                    "-subj", "/CN=vasama",
                    "-addext", f"subjectAltName={','.join(alternatives)}",
                    "-addext", "basicConstraints=critical,CA:FALSE",
                    "-addext", "keyUsage=critical,digitalSignature",
                    "-addext", "extendedKeyUsage=serverAuth",
                    "-keyout", key, "-out", certificate,
                ],
                check=True, stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, umask=0o077,
            )
            self.write(self.server_certificate, key.read_text() + certificate.read_text())
        self.signing_key.unlink()

    def create_change_password(self):
        if not self.change_password.exists():
            self.write(self.change_password, secrets.token_urlsafe(16) + "\n")

    def create_image_secret(self):
        # The hosts need to be approved again if this changes.
        if not self.image_secret.exists():
            self.write(self.image_secret, secrets.token_hex(32) + "\n")


class Collector:
    """State of all the hosts. This is used from many threads."""

    def __init__(self, store):
        self.store = store
        self.changed = threading.Condition()
        self.hosts = {}
        self.complete = {}  # Last ones that had tunnels too
        self.history = history.History(store.history)
        self.seen = {}
        self.pending = {}
        self.agents = {}
        self.online = {}
        self.polls = {}
        self.polled = {}
        self.changeable = set()  # Agents that allow changes
        self.requests = {}
        self.modified = None
        # Not to be confused with the one before restart.
        self.instance = secrets.token_hex(4)
        self.version = 0
        store.write(store.pending, {})

    def refresh(self):
        """Updates what depends on time and on the other commands. Needs the lock."""
        try:
            modified = self.store.agents.stat().st_mtime_ns
        except FileNotFoundError:
            modified = None
        if modified != self.modified:
            self.agents = self.store.read(self.store.agents)
            self.modified = modified
            self.version += 1

        now = time.time()
        online = {i: now - self.seen.get(i, 0) < OFFLINE for i in self.agents if i in self.hosts}
        if online != self.online:
            for i in online.keys() & self.online.keys():
                if online[i] != self.online[i]:
                    change = ("added" if online[i] else "removed", "Agent",
                              "online" if online[i] else "offline")
                    self.history.add(now if online[i] else self.seen[i], self.agents[i]["name"],
                                     [change])
            self.online = online
            self.version += 1

        # They do not wait when they are doing one.
        changeable = {i for i, t in self.polled.items()
                      if online.get(i) and (now - t < POLL_TIMEOUT or i in self.requests)}
        if changeable != self.changeable:
            self.changeable = changeable
            self.version += 1

        pending = {
            i: p for i, p in self.pending.items()
            if i not in self.agents and now - p["last_seen"] < PENDING_TIMEOUT
        }
        if pending.keys() != self.pending.keys():
            self.pending = pending
            self.store.write(self.store.pending, pending)

    def is_approved(self, agent, name, address):
        with self.changed:
            self.refresh()
            if agent in self.agents:
                self.seen[agent] = time.time()
                return True
            if agent in self.pending or len(self.pending) < MAX_PENDING:
                new = agent not in self.pending
                self.pending[agent] = {
                    "host": name, "address": address, "last_seen": int(time.time())
                }
                if new:
                    self.store.write(self.store.pending, self.pending)
            return False

    def has_state(self, agent):
        with self.changed:
            return agent in self.hosts

    def update(self, agent, host, age=0):
        lab.check_host(host)
        with self.changed:
            if agent not in self.agents:
                return
            changes = []
            if agent in self.hosts:
                changes += history.device_changes(self.hosts[agent], host)
            if host["complete"]:
                if agent in self.complete:
                    changes += history.tunnel_changes(self.complete[agent], host)
                self.complete[agent] = host
            self.history.add(time.time() - age, self.agents[agent]["name"], changes)
            self.hosts[agent] = host
            self.version += 1
            self.refresh()
            self.changed.notify_all()

    def take_request(self, agent):
        """Waits until there is a change for the agent. Returns None if there is nothing."""
        poll = object()
        end = time.monotonic() + LONG_POLL
        with self.changed:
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

    def set_result(self, agent, result):
        if not lab.matches(result, changes.RESULT) or len(result["margins"]) > changes.MAX_MARGINS:
            raise ValueError("unexpected data")
        with self.changed:
            request = self.requests.get(agent)
            if request and request["id"] == result["id"]:
                request["result"] = result
                self.changed.notify_all()

    def log_change(self, name, action, command, who, message="", margins=()):
        """Needs the lock."""
        now = time.time()
        what = changes.describe(command)
        with open(self.store.change_log, "a", encoding="utf-8") as f:
            f.write(json.dumps({"time": round(now, 1), "host": name, "who": who, "action": action,
                                "command": command, "message": message,
                                **({"margins": margins} if margins else {})}) + "\n")
        details = message or changes.describe_margins(margins) or f"by {who}"
        self.history.add(now, name, [(action, what, details)])
        self.version += 1
        self.changed.notify_all()

    def change(self, name, command, who):
        """Makes a change on a host and waits for the result."""
        changes.check(command)
        with self.changed:
            self.refresh()
            agent = next((i for i, a in self.agents.items() if a["name"] == name), None)
            if agent not in self.changeable:
                raise Refused("changes are not allowed on this host")
            if agent in self.requests:
                raise Refused("there is another change going on")
            request = {"id": secrets.token_hex(8), "command": command, "started": False,
                       "result": None}
            self.log_change(name, "requested", command, who)
            self.requests[agent] = request
            try:
                begin = time.monotonic()
                while not request["result"]:
                    timeout = RESULT_TIMEOUT if request["started"] else START_TIMEOUT
                    left = begin + timeout - time.monotonic()
                    if left <= 0:
                        break
                    self.changed.wait(left)
            finally:
                del self.requests[agent]
                self.polled[agent] = time.time()
            result = request["result"]
            if not result:
                result = {"done": False, "margins": [], "message": "no result, it may have been done"
                          if request["started"] else "the host did not answer, nothing was done"}
            self.log_change(name, "done" if result["done"] else "failed", command, who,
                            result["message"][:200], result["margins"])
        return {k: result[k] for k in ("done", "message", "margins")}

    def sequence(self):
        return f"{self.instance}-{self.version}"

    def lab(self):
        with self.changed:
            self.refresh()
            hosts = [
                {
                    # This is shared by the threads and combine() adds to these.
                    **json.loads(json.dumps(self.hosts[i])),
                    "name": self.agents[i]["name"],
                    "online": online,
                    "changeable": i in self.changeable,
                    "last_seen": int(self.seen.get(i, 0)),
                }
                for i, online in self.online.items()
            ]
            sequence = self.sequence()
            events = self.history.last(SHOWN_EVENTS)
        hosts.sort(key=lambda h: h["name"])
        return {**lab.combine(hosts), "sequence": sequence, "history": events}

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
        self.wfile.write(body)

    def refuse(self, status, headers=()):
        # What was sent has not been read so the connection cannot be used after this.
        self.close_connection = True
        self.reply(status, headers=[("Connection", "close"), *headers])

    def is_viewer(self):
        """The user name can be anything, it is only for the log."""
        scheme, _, value = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "basic":
            return False
        try:
            user, _, password = base64.b64decode(value, validate=True).partition(b":")
        except binascii.Error:
            return False
        self.user = re.sub(r"[^\w.@-]", "_", user.decode(errors="replace"))[:32]
        return hmac.compare_digest(password, self.server.password)

    def read_body(self, limit):
        length = self.headers.get("Content-Length", "")
        if not re.fullmatch("[0-9]{1,10}", length) or int(length) > limit:
            self.refuse(http.HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return None
        return self.rfile.read(int(length))

    def change(self):
        if not self.is_viewer():
            self.refuse(http.HTTPStatus.UNAUTHORIZED)
            return
        # Other sites cannot send this header, so they cannot make the browser do changes.
        password = urllib.parse.unquote_to_bytes(self.headers.get("X-Change-Password", ""))
        if not hmac.compare_digest(password, self.server.change_password):
            print(f"Wrong password for changes from {self.client_address[0]}", file=sys.stderr)
            time.sleep(1)
            self.refuse(http.HTTPStatus.FORBIDDEN)
            return
        body = self.read_body(MAX_CHANGE)
        if body is None:
            return
        who = f"{self.user or 'unknown'} ({self.client_address[0]})"
        try:
            request = json.loads(body)
            if not lab.matches(request, {"host": str, "command": None}):
                raise ValueError("unexpected data")
            result = self.server.collector.change(request["host"], request["command"], who)
        except (ValueError, RecursionError) as err:
            self.reply(http.HTTPStatus.BAD_REQUEST, str(err).encode())
        except Refused as err:
            self.reply(http.HTTPStatus.CONFLICT, str(err).encode())
        else:
            self.reply(http.HTTPStatus.OK, json.dumps(result).encode(), "application/json")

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
        collector = self.server.collector
        if url.path == "/":
            self.reply(http.HTTPStatus.OK, page.render(collector.lab()).encode(),
                       "text/html; charset=utf-8")
        elif url.path == "/api/lab":
            self.reply(http.HTTPStatus.OK, json.dumps(collector.lab()).encode(), "application/json")
        elif url.path == "/api/changes":
            after = urllib.parse.parse_qs(url.query).get("after", [""])[0]
            changed = collector.wait(after)
            self.reply(http.HTTPStatus.OK if changed else http.HTTPStatus.NO_CONTENT)
        else:
            self.reply(http.HTTPStatus.NOT_FOUND)

    def do_POST(self):
        if self.path == "/api/change":
            self.change()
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

        body = self.read_body(MAX_STATE)
        if body is None:
            return

        if self.path == "/agent/ping":
            has_state = collector.has_state(agent)
            self.reply(http.HTTPStatus.NO_CONTENT if has_state else http.HTTPStatus.CONFLICT)
        elif self.path == "/agent/state":
            try:
                age = float(self.headers.get("X-Age", 0))
                if not 0 <= age <= 7 * 24 * 3600:
                    raise ValueError("invalid age")
                collector.update(agent, json.loads(body), age)
            except (ValueError, RecursionError) as err:
                print(f"Invalid state from {agent[:16]}: {err}", file=sys.stderr)
                self.reply(http.HTTPStatus.BAD_REQUEST)
                return
            self.reply(http.HTTPStatus.NO_CONTENT)
        elif self.path == "/agent/command":
            request = collector.take_request(agent)
            if request:
                self.reply(http.HTTPStatus.OK, json.dumps(request).encode(), "application/json")
            else:
                self.reply(http.HTTPStatus.NO_CONTENT)
        elif self.path == "/agent/result":
            try:
                collector.set_result(agent, json.loads(body))
            except (ValueError, RecursionError) as err:
                print(f"Invalid result from {agent[:16]}: {err}", file=sys.stderr)
                self.reply(http.HTTPStatus.BAD_REQUEST)
                return
            self.reply(http.HTTPStatus.NO_CONTENT)
        else:
            self.reply(http.HTTPStatus.NOT_FOUND)


class Server(http.server.ThreadingHTTPServer):
    def __init__(self, address, store):
        self.collector = Collector(store)
        self.certificate = store.certificate.read_bytes()
        self.password = store.password.read_bytes().strip()
        store.create_change_password()
        self.change_password = store.change_password.read_bytes().strip()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(store.server_certificate)
        super().__init__(address, Handler)
        self.socket = context.wrap_socket(
            self.socket, server_side=True, do_handshake_on_connect=False
        )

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
    if not store.certificate.exists():
        create(argparse.Namespace(directory=args.directory, name=None))
    try:
        server = Server((args.address, args.port), store)
    except (OSError, ValueError) as err:
        sys.exit(f"Error: {err}")
    url = certificate_url(store.certificate, args.port)
    print(f"Open {url} with a browser\n"
          f"Certificate to import: {url}/collector.crt\n"
          f"SHA-256 of it: {fingerprint(store.certificate)}\n"
          f"Password for the page: {store.password}\n"
          f"Password for changes:  {store.change_password}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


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


def fingerprint(certificate):
    der = ssl.PEM_cert_to_DER_cert(certificate.read_text(encoding="ascii"))
    return hashlib.sha256(der).digest().hex(":").upper()


def certificate_url(certificate, port=8443):
    """Returns address of the collector, the first one that was given when it was created."""
    output = subprocess.run(
        ["openssl", "x509", "-in", certificate, "-noout", "-ext", "subjectAltName"],
        check=True, stdin=subprocess.DEVNULL, capture_output=True, text=True,
    ).stdout
    name = re.search(r"(?:DNS|IP Address):([^,\s]+)", output)[1]
    return f"https://{f'[{name}]' if ':' in name else name}:{port}"


def install(args):
    store = Store(args.directory)
    if not store.certificate.exists():
        sys.exit("Error: use 'vasama collector init' first")
    try:
        url = args.url or certificate_url(store.certificate)
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/"):
            sys.exit("Error: address of the collector must be https://HOST[:PORT]")
        store.create_image_secret()
        image.create(args.output, url, store.certificate, store.image_secret, args.allow_changes)
    except (OSError, subprocess.CalledProcessError) as err:
        sys.exit(f"Error: {err}")
    print(f"Installed to {args.output}, using collector {url}")


NICKNAME = "vasama collector"


def certutil(database, *args, **kwargs):
    try:
        return subprocess.run(["certutil", *args, "-d", f"sql:{database}", "-n", NICKNAME],
                              stdin=subprocess.DEVNULL, **kwargs)
    except FileNotFoundError:
        sys.exit("Error: certutil is needed, it is in libnss3-tools or nss-tools")


def browser_databases():
    """Returns where the browsers of the current user keep their certificates."""
    home = pathlib.Path.home()
    databases = [
        path.parent
        for pattern in (".mozilla/firefox/*/cert9.db", ".config/mozilla/firefox/*/cert9.db",
                        "snap/firefox/common/.mozilla/firefox/*/cert9.db",
                        ".pki/nssdb/cert9.db", "snap/chromium/current/.pki/nssdb/cert9.db")
        for path in sorted(home.glob(pattern))
    ]
    if not databases:
        sys.exit("Error: no browsers found")
    return databases


def remove_trusted(database):
    """Removes all our certificates, also the ones that are not used anymore."""
    removed = False
    # There can be many with the same name and this removes one of them.
    while certutil(database, "-L", capture_output=True).returncode == 0:
        if certutil(database, "-D").returncode:
            sys.exit(f"Error: failed to remove the certificate from {database}")
        removed = True
    return removed


def trust(args):
    """Adds the certificate to the browsers of the current user, replaces the previous one."""
    store = Store(args.directory)
    if not store.certificate.exists():
        sys.exit("Error: use 'vasama collector run' first")
    for database in browser_databases():
        removed = remove_trusted(database)
        if certutil(database, "-A", "-t", "C,,", "-i", store.certificate).returncode:
            sys.exit(f"Error: failed to add the certificate to {database}")
        print(f"{'Replaced in' if removed else 'Added to'} {database}")
    print("Restart the browser if it is running")


def untrust(args):
    """Removes the certificate from the browsers of the current user."""
    for database in browser_databases():
        if remove_trusted(database):
            print(f"Removed from {database}")
        else:
            print(f"Not in {database}")
    print("Restart the browser if it is running")
