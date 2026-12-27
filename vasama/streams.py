"""Tests a link between two hosts, or a loop, by sending data through it with USB4STREAM.

The streams are opened once and kept open by a separate process until the link is disconnected.
Nothing is sent before both ends are open.
"""

import array
import contextlib
import errno
import json
import os
import pathlib
import random
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import time

# One end of the link. The device is the other host. In a loop both ends are on the same host, and
# with a dongle there is only one that has the same HopID in both directions. Run is any number that
# is the same in both ends, it tells the data apart from what was sent earlier.
END = {"device": str, "uuid": str, "in_hopid": int, "out_hopid": int, "send": bool, "receive": bool}
COMMAND = {"operation": str, "step": str, "ends": [END], "seconds": int, "run": int}
STEPS = ("reserve", "open", "run")
# Rates are bits in a second. Lost and wrong are frames, errors are failed reads.
DATA = {
    "device": str, "sent": int, "received": int, "errors": int, "lost": int, "wrong": int,
    "send_rate": (int, float, type(None)), "rate": (int, float, type(None)), "problem": str,
}
MAX_SECONDS = 15  # The agent has to answer before the collector stops waiting
IN_USE = "HopID is in use"  # The page tries others

DEVICES = pathlib.Path("/sys/bus/thunderbolt/devices")
CONFIGFS = pathlib.Path("/sys/kernel/config")
CONFIG = CONFIGFS / "thunderbolt/stream"
NAME = "vasama"
SOCKET = "/run/vasama-streams"
SERVICE_TIME = 12  # The hosts tell about the new service to each other

FRAME = 4096
FRAMES = 16
CHUNK = FRAME * FRAMES
HEADER = struct.Struct("<QII")  # Which run, number of the chunk and frame in it
LAST = 0xffffffff
START_TIME = 8
IDLE_TIME = 3
EXTRA_TIME = 9
MAX_ERRORS = 100


def is_test(command):
    return isinstance(command, dict) and command.get("operation") == "test-data"


def check(command):
    """Raises ValueError if the command is not valid. The types have been checked already."""
    ends = command["ends"]
    if command["step"] not in STEPS:
        raise ValueError("no such step")
    if not 0 < len(ends) <= 2 or len({e["device"] for e in ends}) != len(ends):
        raise ValueError("invalid ends")
    for e in ends:
        if not re.fullmatch(r"[0-9]{1,3}-[0-9a-f]{1,16}", e["device"], flags=re.ASCII):
            raise ValueError("invalid device")
        if not re.fullmatch(r"[0-9a-fA-F-]{1,64}", e["uuid"], flags=re.ASCII):
            raise ValueError("invalid UUID")
        if not all(8 <= e[k] < 64 for k in ("in_hopid", "out_hopid")):
            raise ValueError("invalid HopID")
    if not (1 if command["step"] == "run" else 0) <= command["seconds"] <= MAX_SECONDS:
        raise ValueError("invalid time")
    if not 0 <= command["run"] < 1 << 53:
        raise ValueError("invalid run")


def describe(command):
    what = {"reserve": "Prepare data test", "open": "Open streams", "run": "Send data"}[command["step"]]
    return f"{what} of {' and '.join(e['device'] for e in command['ends'])}"


def describe_data(data):
    """Returns the result in a few words."""
    found = []
    for d in data:
        if d["rate"] is None and not d["problem"]:
            continue
        failed = d["errors"] + d["lost"] + d["wrong"]
        found.append(f"{d['device']}: " + ", ".join(filter(None, (
            d["rate"] and f"{d['rate'] / 1e9:.1f} Gb/s", f"{d['received'] / 1e9:.1f} GB",
            f"{failed} errors" if failed else "no errors", d["problem"]))))
    return "; ".join(found)


def random_data():
    """Returns a chunk and the place for its number."""
    r = random.Random(1)
    data = bytearray(b"".join(HEADER.pack(0, 0, i) + r.randbytes(FRAME - HEADER.size)
                              for i in range(FRAMES)))
    return data, memoryview(data).cast("I")[2::FRAME // 4]


def set_run(data, run):
    for i in range(FRAMES):
        struct.pack_into("<Q", data, i * FRAME, run)


class Receiver:
    """Checks what comes from the other end."""

    def __init__(self, fd, run):
        self.fd, self.run = fd, run
        self.expected, self.numbers = random_data()
        set_run(self.expected, run)
        self.position = 0  # Next frame
        self.total = None
        self.received = self.errors = self.lost = self.wrong = 0
        self.first = self.last = None
        self.poll = select.poll()
        self.poll.register(fd, select.POLLIN)

    def set_number(self, number):
        self.numbers[:] = array.array("I", [number]) * FRAMES

    def read(self, view):
        """Fills the buffer. Frames that had an error are not there."""
        done = 0
        while done < len(view):
            limit = START_TIME if self.first is None else IDLE_TIME
            if not self.poll.poll(limit * 1000):
                raise TimeoutError("nothing was received" if self.first is None else "data stopped coming")
            try:
                n = os.readv(self.fd, [view[done:]])
            except OSError as err:
                if err.errno != errno.EIO:
                    raise
                self.errors += 1
                if self.errors >= MAX_ERRORS:
                    raise ValueError("too many errors") from None
                continue
            if not n:
                raise ValueError("the other end was closed")
            self.last = time.monotonic()
            if self.first is None:
                self.first = self.last
            done += n
        self.received += done

    def check_frame(self, frame):
        """Used only if there is something unexpected."""
        run, number, i = HEADER.unpack_from(frame)
        if run != self.run or i >= FRAMES:
            # There can be something left from the previous run.
            if self.position:
                self.wrong += 1
                self.position += 1
            else:
                self.received -= FRAME
            return
        if number == LAST:
            if self.total is None:
                self.total = struct.unpack_from("<Q", frame, HEADER.size)[0] if i == 0 else self.position
                self.lost += max(0, self.total - self.position)
                self.position = 0
            return
        position = number * FRAMES + i
        self.lost += max(0, position - self.position)
        self.position = position + 1
        self.set_number(number)
        if frame != self.expected[i * FRAME:(i + 1) * FRAME]:
            self.wrong += 1

    def receive(self):
        data = bytearray(CHUNK)
        view = memoryview(data)
        while self.total is None:
            self.read(view)
            self.set_number(self.position // FRAMES)
            if data == self.expected and self.position % FRAMES == 0:
                self.position += FRAMES
                continue
            for i in range(FRAMES):
                self.check_frame(data[i * FRAME:(i + 1) * FRAME])
            # If something was lost the next chunk does not start from the beginning of the buffer.
            while self.total is None and self.position % FRAMES:
                self.read(view[:FRAME])
                self.check_frame(data[:FRAME])

    def result(self):
        time = self.last - self.first if self.first is not None else 0
        # The ones that had an error are missing from the data too.
        lost = max(0, self.lost - self.errors)
        return {"received": self.received, "errors": self.errors, "lost": lost, "wrong": self.wrong,
                "rate": round(self.received * 8 / time) if time > 0.01 else None}


def receive(fd, run, seconds):
    receiver = Receiver(fd, run)
    problem = ""
    try:
        receiver.receive()
    except (OSError, ValueError) as err:
        problem = str(err)
    return {**receiver.result(), "problem": problem}


def send(fd, run, seconds):
    data, numbers = random_data()
    set_run(data, run)
    view = memoryview(data)
    sent = number = 0

    def write():
        done = 0
        while done < CHUNK:
            done += os.write(fd, view[done:])

    start = time.monotonic()
    try:
        while time.monotonic() - start < seconds:
            numbers[:] = array.array("I", [number]) * FRAMES
            write()
            number += 1
            sent += CHUNK
        took = time.monotonic() - start
        numbers[:] = array.array("I", [LAST]) * FRAMES
        struct.pack_into("<Q", data, HEADER.size, number * FRAMES)
        write()
    except OSError as err:
        return {"sent": sent, "send_rate": None, "problem": f"could not send: {err}"}
    return {"sent": sent, "send_rate": round(sent * 8 / took), "problem": ""}


def start(function, fd, run, seconds):
    """Runs the function in another process. Returns it and where the result comes from."""
    ours, theirs = os.pipe()
    pid = os.fork()
    if pid:
        os.close(theirs)
        return pid, ours
    try:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.alarm(seconds + EXTRA_TIME + 1)  # If there is nobody to stop this
        os.write(theirs, json.dumps(function(fd, run, seconds)).encode())
    finally:
        os._exit(0)


def run_test(streams, ends, run, seconds):
    """Sends and receives at the same time in all the ends that are wanted. Returns the results."""
    results = {e["device"]: {"device": e["device"], "sent": 0, "received": 0, "errors": 0, "lost": 0,
                             "wrong": 0, "send_rate": None, "rate": None, "problem": ""} for e in ends}
    started = {}
    # The receivers first.
    for function, key in ((receive, "receive"), (send, "send")):
        for e in ends:
            if e[key]:
                pid, pipe = start(function, streams[e["device"]], run, seconds)
                started[pipe] = (pid, function, e["device"])
        time.sleep(0.2)
    end = time.monotonic() + seconds + EXTRA_TIME
    while started:
        ready = select.select(list(started), [], [], max(0, end - time.monotonic()))[0]
        for pipe in ready or list(started):
            pid, function, device = started.pop(pipe)
            if not ready:
                os.kill(pid, signal.SIGKILL)
            data = b"" if not ready else os.read(pipe, 4096)
            os.close(pipe)
            os.waitpid(pid, 0)
            found = json.loads(data) if data else {"problem": "it got stuck"}
            result = results[device]
            problem = "; ".join(filter(None, (result["problem"], found.pop("problem"))))
            result.update(found, problem=problem)
            if function is receive and result["problem"]:
                # Nobody reads what the others send.
                end = min(end, time.monotonic() + 1)
    return list(results.values())


# The process that keeps the streams open


def open_stream(device):
    index = int((config(device) / "index").read_text())
    return os.open(f"/dev/tbstream{index}", os.O_RDWR | os.O_CLOEXEC)


def hopids(device):
    return [int((config(device) / name).read_text()) for name in ("in_hopid", "out_hopid")]


class Keeper:
    def __init__(self, listener):
        self.listener = listener
        self.streams = {}  # Device: file descriptor

    def close(self, device):
        os.close(self.streams.pop(device))

    def close_disconnected(self):
        poll = select.poll()
        for fd in self.streams.values():
            poll.register(fd, 0)
        gone = {fd for fd, _ in poll.poll(0)}
        for device in [d for d, fd in self.streams.items() if fd in gone]:
            self.close(device)

    def answer(self, request):
        self.close_disconnected()
        if request["step"] == "status":
            return {"open": {device: hopids(device) for device in self.streams}}
        if request["step"] == "open":
            # Always in the same order so they get the same rings.
            for e in sorted(request["ends"], key=lambda e: e["device"]):
                if e["device"] not in self.streams:
                    self.streams[e["device"]] = open_stream(e["device"])
            return {"data": []}
        if any(e["device"] not in self.streams for e in request["ends"]):
            raise ValueError("the stream is not open any more")
        return {"data": run_test(self.streams, request["ends"], request["run"], request["seconds"])}

    def serve(self):
        while True:
            if not select.select([self.listener], [], [], 2)[0]:
                had = bool(self.streams)
                self.close_disconnected()
                if had and not self.streams:
                    return
                continue
            connection = self.listener.accept()[0]
            with connection:
                try:
                    answer = self.answer(json.loads(connection.recv(65536)))
                except (OSError, LookupError, ValueError) as err:
                    answer = {"error": str(err)}
                with contextlib.suppress(OSError):
                    connection.send(json.dumps(answer).encode())


def keep_streams():
    """Starts the process that keeps the streams open."""
    pid = os.fork()
    if pid:
        os.waitpid(pid, 0)
        return
    try:
        # It must not end with the agent, or have anything that is only for it.
        os.setsid()
        if os.fork():
            os._exit(0)
        signal.alarm(0)
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM):
            signal.signal(number, signal.SIG_DFL)
        os.closerange(3, os.sysconf("SC_OPEN_MAX"))
        with contextlib.suppress(FileNotFoundError):
            os.unlink(SOCKET)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        mask = os.umask(0o177)
        listener.bind(SOCKET)
        os.umask(mask)
        listener.listen()
        Keeper(listener).serve()
        os.unlink(SOCKET)
    except BaseException as err:  # Must not continue as the parent
        print(f"Streams: {err}", file=sys.stderr, flush=True)
    finally:
        os._exit(0)


def ask(request, timeout=5):
    """Asks the process that keeps the streams. Raises ConnectionError if there is none."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
        s.settimeout(timeout)
        try:
            s.connect(SOCKET)
        except FileNotFoundError:
            raise ConnectionRefusedError from None
        s.send(json.dumps(request).encode())
        data = s.recv(65536)
    if not data:
        raise ConnectionResetError("the streams were closed")
    answer = json.loads(data)
    if "error" in answer:
        raise ValueError(answer["error"])
    return answer


# Configuration


def find_service(device, uuid):
    """Returns the stream service between the hosts, None if there is not any yet."""
    try:
        if (DEVICES / device / "unique_id").read_text().strip() != uuid:
            raise ValueError("the other host is not there any more")
    except FileNotFoundError:
        raise ValueError("the other host is not there any more") from None
    for path in sorted(DEVICES.glob(f"{device}.*")):
        with contextlib.suppress(OSError):
            if (path / "key").read_text().strip() == "stream":
                return path.name
    return None


def config(device):
    """Returns configuration of the stream that has been reserved."""
    found = next(CONFIG.glob(f"{device}.*/{NAME}"), None)
    if found is None:
        raise ValueError("the stream has not been reserved")
    return found


def reserve(ends):
    if not CONFIG.exists():
        subprocess.run(["modprobe", "thunderbolt_stream"], capture_output=True, timeout=10, check=False)
        if not os.path.ismount(CONFIGFS):
            subprocess.run(["mount", "-t", "configfs", "none", str(CONFIGFS)], capture_output=True,
                           timeout=10, check=False)
        if not CONFIG.exists():
            raise ValueError("the kernel does not have USB4STREAM")
    deadline = time.monotonic() + SERVICE_TIME
    while not all(found := [find_service(e["device"], e["uuid"]) for e in ends]):
        if time.monotonic() > deadline:
            raise ValueError("the other end does not have USB4STREAM")
        time.sleep(0.2)
    try:
        opened = ask({"step": "status"})["open"]
    except ConnectionError:
        opened = {}
    for service, e in zip(found, ends):
        wanted = {"in_hopid": e["in_hopid"], "out_hopid": e["out_hopid"]}
        if e["device"] in opened:
            if opened[e["device"]] != list(wanted.values()):
                raise ValueError(IN_USE)
            continue
        path = CONFIG / service / NAME
        path.mkdir(parents=True, exist_ok=True)
        try:
            # They can be there even if they were not reserved, so clear them first.
            for name in wanted:
                (path / name).write_text("0")
            for name, value in wanted.items():
                (path / name).write_text(str(value))
        except OSError as err:
            if err.errno == errno.EBUSY:
                raise ValueError(IN_USE) from None
            raise


def run(command):
    """Runs one step of the test. Needs root. Returns the results, one for each end."""
    ends = command["ends"]
    if command["step"] == "reserve":
        reserve(ends)
        return []
    for e in ends:
        find_service(e["device"], e["uuid"])
        if hopids(e["device"]) != [e["in_hopid"], e["out_hopid"]]:
            raise ValueError(IN_USE)
    try:
        ask({"step": "status"})
    except ConnectionError:
        if command["step"] != "open":
            raise ValueError("the stream is not open any more") from None
        keep_streams()
        for _ in range(50):
            with contextlib.suppress(ConnectionError):
                ask({"step": "status"})
                break
            time.sleep(0.05)
    return ask(command, command["seconds"] + EXTRA_TIME + 5)["data"]
