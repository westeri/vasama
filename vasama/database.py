# SPDX-License-Identifier: MIT
"""Database of the collector.

All the SQL is here so that it is possible to use another database later.

The tables are only for the collector and can change in any version. They are:

events      What is shown in the history: devices and tunnels that came or went, problems, notes and
            what was asked from here.
changes     Each command that was sent to a host. There is one row with action "requested", and then
            "done" or "failed". Command, margins and data are JSON, the last two have the results of
            the margining and data tests. The charts of a link are made from these.
boots, log  Kernel log. Boot is the boot ID of the kernel, or "crash-" and a time if the messages came
            from a crash and it is not known which boot that was. Seq is the order in one boot,
            timestamp is the one of the kernel in seconds.
reads       Registers that were read from the Registers tab. Compressed JSON.
traces      Recorded control packets. Trace is compressed JSON and raw is the compressed text from
            the kernel.
topologies  What the agent sent each time it changed, compressed JSON. The history uses this to show
            how everything was connected at a given time.
states      Everything that can be read from the host, in the format of tbtools. Topology is ID in
            topologies, or NULL. That one may have been removed already. If the host is read many
            times with the same topology, the first and the last one with reason "change" are kept, and
            the ones that have the same time as a "found" or "gone" event.
runs        Tests that the collector has run. Link, hosts, settings and results are JSON.

Times are seconds since 1970 in the clock of the collector. Hosts are names, not IDs of the agents.
JSON is compressed with zlib. States use LZMA if Python has it, see decompress_state().

The oldest rows of log, reads, traces and topologies are removed when there are more than the limits
below, and so are the oldest states with reason "change". The last topology and state of each host are
always kept. States of failed tests and the ones the user saved are never removed, and neither is
anything in events, changes, boots and runs. If a test passes its states have the reason "passed" until
it passes again. They stay like that if it failed in between, to be able to compare to them.

To change the tables increase VERSION and add the SQL to ADDED. The existing ones must stay as they are
because that is how the older databases get to the current version, and new ones are created by running
all of them.
"""

import contextlib
import json
import os
import pathlib
import sqlite3
import threading
import zlib

try:
    import lzma
except ImportError:
    lzma = None  # Some builds of Python do not have it, the states are bigger then

from . import changes, history, kernellog, lab

VERSION = 8
SCHEMA = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, host TEXT NOT NULL, action TEXT NOT NULL,
    what TEXT NOT NULL, details TEXT NOT NULL
);
CREATE INDEX events_time ON events (time);
CREATE TABLE changes (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, host TEXT NOT NULL, who TEXT NOT NULL,
    action TEXT NOT NULL, command TEXT NOT NULL, message TEXT NOT NULL, margins TEXT NOT NULL
);
CREATE TABLE boots (
    id INTEGER PRIMARY KEY, host TEXT NOT NULL, boot TEXT NOT NULL, UNIQUE (host, boot)
);
CREATE TABLE log (
    id INTEGER PRIMARY KEY, boot INTEGER NOT NULL REFERENCES boots (id), seq INTEGER NOT NULL,
    time REAL NOT NULL, timestamp REAL NOT NULL, level INTEGER, text TEXT NOT NULL,
    UNIQUE (boot, seq)
);
CREATE INDEX log_time ON log (time, id);
"""
# Added in version 2. Registers are compressed JSON.
READS = """
CREATE TABLE reads (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, host TEXT NOT NULL, device TEXT NOT NULL,
    uuid TEXT NOT NULL, adapter INTEGER NOT NULL, space TEXT NOT NULL, retimer INTEGER,
    registers BLOB NOT NULL
);
CREATE INDEX reads_place ON reads (host, device, uuid, adapter, space, retimer, id);
"""
# Added in version 3. Both are compressed, the raw one is text from the kernel.
TRACES = """
CREATE TABLE traces (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, host TEXT NOT NULL, packets INTEGER NOT NULL,
    trace BLOB NOT NULL, raw BLOB NOT NULL
);
CREATE INDEX traces_host ON traces (host, id);
"""
# Added in version 4. What a host sent, compressed JSON.
TOPOLOGIES = """
CREATE TABLE topologies (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, host TEXT NOT NULL, topology BLOB NOT NULL
);
CREATE INDEX topologies_host ON topologies (host, time, id);
"""
# Added in version 5. Results of the data test.
DATA = "ALTER TABLE changes ADD COLUMN data TEXT NOT NULL DEFAULT '[]';"
# Added in version 6. Everything from a host when it had the given topology, compressed. Reason is
# "change", "failed" or "saved".
STATES = """
CREATE TABLE states (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, host TEXT NOT NULL, topology INTEGER,
    reason TEXT NOT NULL, state BLOB NOT NULL
);
CREATE INDEX states_topology ON states (topology);
CREATE INDEX states_host ON states (host, time);
CREATE INDEX states_reason ON states (reason, id);
"""
# Added in version 7. Tests that the collector has run. Outcome is "running", "passed", "failed",
# "stopped" or "interrupted". The rest is JSON.
RUNS = """
CREATE TABLE runs (
    id INTEGER PRIMARY KEY, time REAL NOT NULL, end REAL, test TEXT NOT NULL, who TEXT NOT NULL,
    title TEXT NOT NULL, link TEXT NOT NULL, hosts TEXT NOT NULL, settings TEXT NOT NULL,
    outcome TEXT NOT NULL, reason TEXT NOT NULL, summary TEXT NOT NULL, results TEXT NOT NULL
);
"""
# Added in version 8. Finding the last event of a host that has been away read all of them.
EVENTS_HOST = "CREATE INDEX events_host ON events (host, time);"
ADDED = {2: READS, 3: TRACES, 4: TOPOLOGIES, 5: DATA, 6: STATES, 7: RUNS, 8: EVENTS_HOST}
PLACE = ("host", "device", "uuid", "adapter", "space", "retimer")

# Around 200 MB
MAX_LOG = 1000000
MAX_ID = (1 << 63) - 1
# A USB device can have the same name as a router. See history.bus_changes().
NOT_BUS = "details NOT IN ('USB', 'PCIe') AND details NOT LIKE 'USB, %' AND details NOT LIKE 'PCIe, %'"
RUN = ("id", "time", "end", "test", "who", "title", "link", "hosts", "settings", "outcome", "reason",
       "summary", "results")
RUN_JSON = ("link", "hosts", "settings", "results")
EVENT = ("id", "time", "host", "action", "what", "details")
# What can be selected from the events.
SHOWN = {
    "": "1",
    "changes": "action NOT IN ('requested', 'done', 'failed')",
    "problems": "action IN ('error', 'warning', 'booted')",
    "found": "action IN ('found', 'gone')",
    "notes": "action = 'note'",
}
INTERRUPTED = "the collector was restarted"
CRASH_TIME = 24 * 3600  # The clock of the log does not run during sleep
PRUNE = 10000
MAX_FOUND = 1000
MAX_READS = 5000  # Less than 100 MB
SAME_TEST = 2  # Seconds between the parts of a data test
SHOWN_READS = 100
MAX_TRACES = 500
SHOWN_TRACES = 50
SHOWN_STATES = 1000
MAX_TOPOLOGIES = 20000  # Around 60 MB
MAX_STATES = 5000  # Around 150 MB, only the ones that were saved because of a change
ROUNDED = .05  # Precision of the times is 0.1 seconds
NEAR_STATE = 15  # Seconds, it is read after everything has settled


def read_lines(path):
    """Returns contents of a file that has JSON on each line."""
    lines = []
    with contextlib.suppress(FileNotFoundError), open(path, encoding="utf-8") as f:
        for line in f:
            # The last one may not be complete.
            with contextlib.suppress(ValueError):
                lines.append(json.loads(line))
    return lines


def like(text):
    """Returns the pattern that finds the text anywhere, needs ESCAPE."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def compress_state(contents):
    return lzma.compress(contents) if lzma else zlib.compress(contents)


def read_topology(data):
    topology = json.loads(zlib.decompress(data))
    lab.add_missing(topology)
    return topology


def decompress_state(data):
    if data.startswith(b"\xfd7zXZ"):
        if not lzma:
            raise ValueError("Python of the collector does not support LZMA")
        return lzma.decompress(data)
    return zlib.decompress(data)


def remove(path):
    """Removes the database. Raises BlockingIOError if somebody is using it."""
    path = pathlib.Path(path)
    if path.exists():
        with contextlib.closing(sqlite3.connect(path, timeout=1)) as db:
            try:
                # Not possible if there is anyone else, even if they are not doing anything.
                db.execute("PRAGMA journal_mode = DELETE")
            except sqlite3.OperationalError as err:
                raise BlockingIOError(f"{path}: {err}") from None
            except sqlite3.DatabaseError:
                pass  # Broken, this is one way to get rid of it
            path.unlink()
    for suffix in ("-wal", "-shm"):
        path.with_name(path.name + suffix).unlink(missing_ok=True)


class Database:
    def __init__(self, path):
        self.path = pathlib.Path(path)
        # Only the current user can read it. The other files get the same permissions.
        os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
        self.lock = threading.Lock()
        self.connection = sqlite3.connect(self.path, check_same_thread=False)
        self.connection.execute("PRAGMA journal_mode = WAL")
        self.connection.execute("PRAGMA synchronous = NORMAL")
        version = self.connection.execute("PRAGMA user_version").fetchone()[0]
        if not 0 <= version <= VERSION:
            self.connection.close()
            raise ValueError(f"{self.path} is from another version of vasama")
        if version != VERSION:
            missing = "" if version else SCHEMA
            missing += "".join(tables for added, tables in ADDED.items() if added > version)
            self.connection.executescript(
                f"BEGIN; {missing} PRAGMA user_version = {VERSION}; COMMIT;")
        self.added = PRUNE
        self.next_trace = 0
        self.peers_lock = threading.Lock()
        self.last_read = 0  # Last topology that is in these
        self.owners, self.seen = {}, {}  # Hosts by UUID, and UUIDs of the hosts that the others have seen

    def close(self):
        with self.lock:  # Python crashes if another thread is using it
            self.connection.close()

    def import_files(self, events, changes):
        """Moves what the earlier versions had in files to the database."""
        with self.lock, self.connection as db:
            db.executemany(
                "INSERT INTO events (time, host, action, what, details) VALUES (?, ?, ?, ?, ?)",
                [[e[k] for k in ("time", "host", "action", "what", "details")]
                 for e in read_lines(events)])
            for c in read_lines(changes):
                self.insert_change(db, c["time"], c["host"], c["who"], c["action"], c["command"],
                                   c["message"], c.get("margins", []))
        for path in (events, changes):
            with contextlib.suppress(FileNotFoundError):
                os.replace(path, f"{path}.old")

    def add_events(self, time, host, changes):
        with self.lock, self.connection as db:
            db.executemany(
                "INSERT INTO events (time, host, action, what, details) VALUES (?, ?, ?, ?, ?)",
                [(round(time, 1), host, *change) for change in changes])

    def events(self, count, show="", before=None, newer=None, text=""):
        """Returns last events, the newest first. They can be added later than they happened.

        Show is one of SHOWN. Before and newer are time and ID of an event, and the ones closest to
        it are returned. All the words of the text need to be there.
        """
        where, values = [SHOWN[show]], []
        for word in text.split():
            where.append("host || ' ' || action || ' ' || what || ' ' || details LIKE ? ESCAPE '\\'")
            values.append(like(word))
        if before is not None:
            where.append("(time, id) < (?, ?)")
            values.extend(before)
        if newer is not None:
            where.append("(time, id) > (?, ?)")
            values.extend(newer)
        order = "DESC" if newer is None else "ASC"
        with self.lock:
            rows = self.connection.execute(
                f"SELECT {', '.join(EVENT)} FROM events WHERE {' AND '.join(where)} "
                f"ORDER BY time {order}, id {order} LIMIT ?", (*values, count)).fetchall()
        return [dict(zip(EVENT, row)) for row in (rows if newer is None else reversed(rows))]

    def events_around(self, time, count, show="", text=""):
        """Returns events before and after the given time, the newest first."""
        place = time, MAX_ID
        return (self.events(count // 2, show, newer=place, text=text)
                + self.events(count // 2, show, before=place, text=text))

    def events_between(self, since, until, limit):
        """Returns what has happened between the times, the newest first."""
        with self.lock:
            rows = self.connection.execute(
                f"SELECT {', '.join(EVENT)} FROM events WHERE time BETWEEN ? AND ? "
                "ORDER BY time DESC, id DESC LIMIT ?", (since, until, limit)).fetchall()
        return [dict(zip(EVENT, row)) for row in rows]

    def link_events(self):
        """Returns time, host, action, what and details of the events that tell about the links."""
        with self.lock:
            return self.connection.execute(
                "SELECT time, host, action, what, details FROM events WHERE action IN "
                "('added', 'removed', 'changed', 'requested', 'done', 'failed', 'booted') "
                f"AND {NOT_BUS} ORDER BY time, id").fetchall()

    def peers(self):
        """Returns names of the hosts that were connected to the others, by time, host and device.

        Reading all the topologies takes a while so only the new ones are read after the first time.
        """
        with self.peers_lock:
            while True:
                with self.lock:
                    rows = self.connection.execute(
                        "SELECT id, time, host, topology FROM topologies WHERE id > ? ORDER BY id LIMIT 500",
                        (self.last_read,)).fetchall()
                if not rows:
                    break
                for number, time, host, data in rows:
                    for n in json.loads(zlib.decompress(data))["nodes"]:
                        if n["kind"] == "xdomain":
                            self.seen[time, host, n["id"]] = n["uuid"]
                        elif not n["route"] and n["uuid"]:
                            self.owners[n["uuid"]] = host
                    self.last_read = number
            return {place: self.owners[uuid] for place, uuid in self.seen.items() if uuid in self.owners}

    def port_resets(self):
        """Returns time, host, device and adapter of the ports that were reset."""
        with self.lock:
            rows = self.connection.execute(
                "SELECT time, host, command FROM changes WHERE action = 'done' AND command LIKE '%\"reset-port\"%' "
                "ORDER BY time, id").fetchall()
        found = [(time, host, json.loads(command)) for time, host, command in rows]
        return [(time, host, c["device"], c["adapter"]) for time, host, c in found]

    def open_problems(self, host):
        """Returns what and details of the problems that have been found but are not gone."""
        with self.lock:
            # The others are from the same row as the maximum.
            rows = self.connection.execute(
                "SELECT what, details, action, MAX(id) FROM events WHERE host = ? "
                "AND action IN ('found', 'gone') GROUP BY what, details ORDER BY 4", (host,)).fetchall()
        return [(what, details) for what, details, action, _ in rows if action == "found"]

    def offline_since(self, host, time):
        """Returns when the host went offline, None if it was online at the given time.

        If anything changed there after that it must have been online again. What is done from here
        does not tell that, the switch can be used without the host.
        """
        with self.lock:
            row = self.connection.execute(
                "SELECT time, action, what FROM events WHERE host = ? AND time <= ? "
                "AND action NOT IN ('note', 'error', 'warning', 'found', 'gone', 'requested', 'done', 'failed') "
                "AND what != 'Expected topology' "
                "ORDER BY time DESC, id DESC LIMIT 1", (host, time)).fetchone()
        return row[0] if row and row[1:] == ("removed", "Agent") else None

    def last_change(self, host):
        """Returns time of the last topology or event of the host."""
        with self.lock:
            return max(self.connection.execute(f"SELECT MAX(time) FROM {table} WHERE host = ?", (host,)).fetchone()[0] or 0
                       for table in ("topologies", "events"))

    def save_topology(self, time, host, topology, replace=None):
        """Adds topology of the host, or replaces an earlier one. Returns ID of it."""
        data = zlib.compress(json.dumps(topology, separators=(",", ":")).encode())
        with self.lock, self.connection as db:
            if replace is not None:
                db.execute("UPDATE topologies SET topology = ? WHERE id = ?", (data, replace))
                return replace
            # Precision is the same as in the events.
            number = db.execute("INSERT INTO topologies (time, host, topology) VALUES (?, ?, ?)",
                                (round(time, 1), host, data)).lastrowid
            # Keep the last one of each host, it may not have changed for a long time.
            db.execute("DELETE FROM topologies WHERE id <= ? AND id NOT IN "
                       "(SELECT MAX(id) FROM topologies GROUP BY host)", (number - MAX_TOPOLOGIES,))
        return number

    def last_topology(self, host):
        """Returns ID and the topology, None if there is nothing."""
        with self.lock:
            row = self.connection.execute(
                "SELECT id, topology FROM topologies WHERE host = ? ORDER BY id DESC LIMIT 1",
                (host,)).fetchone()
        return row and (row[0], json.loads(zlib.decompress(row[1])))

    def topology_at(self, host, time):
        """Returns ID of the topology that was there at the given time, None if it is not known. Needs the lock.

        If the clock was set backwards the earlier ones can look newer than the last one.
        """
        last = self.connection.execute(
            "SELECT id FROM topologies WHERE id = (SELECT MAX(id) FROM topologies WHERE host = ?) AND time <= ?",
            (host, time)).fetchone()
        found = last or self.connection.execute(
            "SELECT id FROM topologies WHERE host = ? AND time <= ? ORDER BY time DESC, id DESC LIMIT 1",
            (host, time)).fetchone()
        return found and found[0]

    def find_topologies(self, time):
        """Returns topology of each host as it was at the given time."""
        with self.lock:
            hosts = self.connection.execute("SELECT DISTINCT host FROM topologies ORDER BY host").fetchall()
            rows = [self.connection.execute("SELECT host, topology FROM topologies WHERE id = ?", (number,)).fetchone()
                    for number in (self.topology_at(host, time) for host, in hosts) if number is not None]
        return {host: json.loads(zlib.decompress(data)) for host, data in rows}

    def topologies_after(self, host, time):
        """Returns time and topology of each change after the given time."""
        with self.lock:
            rows = self.connection.execute(
                "SELECT time, topology FROM topologies WHERE host = ? AND time >= ? ORDER BY time, id",
                (host, round(time, 1))).fetchall()
        return [(when, json.loads(zlib.decompress(data))) for when, data in rows]

    def first_topology(self):
        """Returns when the oldest one was saved."""
        with self.lock:
            return self.connection.execute("SELECT MIN(time) FROM topologies").fetchone()[0]

    def add_state(self, time, host, topology, reason, contents):
        """Adds a saved state. Returns ID of it."""
        data = compress_state(contents)
        with self.lock, self.connection as db:
            number = db.execute(
                "INSERT INTO states (time, host, topology, reason, state) VALUES (?, ?, ?, ?, ?)",
                (round(time, 1), host, topology, reason, data)).lastrowid
            db.execute("DELETE FROM states WHERE reason = 'change' AND id <= (SELECT id FROM states "
                       "WHERE reason = 'change' ORDER BY id DESC LIMIT 1 OFFSET ?) "
                       # The others can change so often that there would be nothing from a quiet host.
                       "AND id NOT IN (SELECT MAX(id) FROM states GROUP BY host)", (MAX_STATES,))
            if reason == "change":
                # It is read many times. The first and the last one are enough for each topology, and the
                # ones where a problem was found or was gone.
                db.execute("DELETE FROM states WHERE topology = ? AND reason = 'change' AND id != ? AND id != "
                           "(SELECT MIN(id) FROM states WHERE topology = ? AND reason = 'change') AND time NOT IN "
                           "(SELECT time FROM events WHERE host = ? AND action IN ('found', 'gone'))",
                           (topology, number, topology, host))
        return number

    def release_states(self, numbers):
        """After this these are removed like the ones that were saved because of a change."""
        with self.lock, self.connection as db:
            db.executemany("UPDATE states SET reason = 'change' WHERE id = ? AND reason = 'passed'",
                           [(n,) for n in numbers])

    def has_states(self, numbers):
        with self.lock:
            return all(self.connection.execute("SELECT 1 FROM states WHERE id = ?", (n,)).fetchone() for n in numbers)

    def state_at(self, host, time):
        """Returns ID, time and reason of the state that tells how the host was at the given time.

        None if there is nothing that was saved with the same topology, or right after. PCIe and USB
        devices can be different.
        """
        time += ROUNDED  # The one that was just saved can look newer than this
        with self.lock:
            found = topology = None
            # Without the index they do not need to be sorted, only the first ones are read.
            for number, data in self.connection.execute(
                    "SELECT id, topology FROM topologies NOT INDEXED WHERE host = ? AND time <= ? AND id <= ? "
                    "ORDER BY id DESC", (host, time, self.topology_at(host, time) or 0)):
                if topology is None:
                    topology = read_topology(data)
                elif not history.is_same_state(read_topology(data), topology):
                    break
                found = self.connection.execute(
                    "SELECT id, time, reason FROM states WHERE topology = ? AND host = ? "
                    "ORDER BY time > ?, abs(time - ?), id DESC LIMIT 1", (number, host, time, time)).fetchone()
                if found:
                    break
            if not found:
                found = self.connection.execute(
                    "SELECT id, time, reason FROM states WHERE host = ? AND time BETWEEN ? AND ? "
                    "ORDER BY time, id LIMIT 1", (host, time, time + NEAR_STATE)).fetchone()
        return dict(zip(("id", "time", "reason"), found)) if found else None

    def next_topology(self, host, time):
        """Returns when the topology changed after the given time, None if it has not.

        Changes of the PCIe and USB devices are not counted.
        """
        with self.lock:
            number = self.topology_at(host, time) or 0
            row = self.connection.execute("SELECT topology FROM topologies WHERE id = ?", (number,)).fetchone()
            topology = row and read_topology(row[0])
            for changed, data in self.connection.execute(
                    "SELECT time, topology FROM topologies WHERE host = ? AND time > ? AND id > ? ORDER BY time, id",
                    (host, time, number)):
                if not topology or not history.is_same_state(topology, read_topology(data)):
                    return changed
        return None

    def topology_time(self, host, time):
        """Returns when the topology that was there at the given time was saved, None if it is not known."""
        with self.lock:
            return self.connection.execute("SELECT MAX(time) FROM topologies WHERE host = ? AND time <= ?",
                                           (host, time)).fetchone()[0]

    def last_state(self, host):
        """Returns the same as state_at() of the newest state, None if there is nothing."""
        return next(iter(self.states(host, 1)), None)

    def states(self, host, count=SHOWN_STATES):
        """Returns states of the host without the contents, the newest first."""
        with self.lock:
            rows = self.connection.execute(
                "SELECT id, time, reason FROM states WHERE host = ? ORDER BY time DESC, id DESC LIMIT ?",
                (host, count)).fetchall()
        return [dict(zip(("id", "time", "reason"), row)) for row in rows]

    def routers_of_states(self):
        """Yields ID, host and time of the states, the newest first, and nodes of the routers they have.

        The nodes are None if the topology is not known.
        """
        with self.lock:
            rows = self.connection.execute(
                "SELECT states.id, states.host, states.time, topologies.topology FROM states "
                "LEFT JOIN topologies ON topologies.id = states.topology "
                "ORDER BY states.time DESC, states.id DESC").fetchall()
        for number, host, time, data in rows:
            nodes = json.loads(zlib.decompress(data))["nodes"] if data else None
            yield number, host, time, nodes and [n for n in nodes if n["kind"] == "router"]

    def find_state(self, number):
        """Returns name of the host, time and the contents. None if it is not there any more."""
        with self.lock:
            row = self.connection.execute(
                "SELECT host, time, state FROM states WHERE id = ?", (number,)).fetchone()
        return row and (row[0], row[1], decompress_state(row[2]))

    @staticmethod
    def insert_change(db, time, host, who, action, command, message, margins,
                      data=()):
        db.execute(
            "INSERT INTO changes (time, host, who, action, command, message, margins, data) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (round(time, 1), host, who, action, json.dumps(command), message, json.dumps(margins),
             json.dumps(data)))

    def add_change(self, *args):
        with self.lock, self.connection as db:
            self.insert_change(db, *args)

    def changes(self):
        with self.lock:
            rows = self.connection.execute(
                "SELECT time, host, who, action, command, message, margins, data FROM changes ORDER BY id"
            ).fetchall()
        return [
            {"time": time, "host": host, "who": who, "action": action,
             "command": json.loads(command), "message": message, "margins": json.loads(margins),
             **({"data": json.loads(data)} if data != "[]" else {})}
            for time, host, who, action, command, message, margins, data in rows
        ]

    def margins(self, uuid, adapter, retimer, limit=100):
        """Returns the latest margins of a receiver, the newest first."""
        with self.lock:
            rows = self.connection.execute(
                "SELECT time, command, margins FROM changes WHERE action = 'done' AND margins != '[]' "
                "AND instr(command, ?) ORDER BY id DESC", (uuid,)).fetchall()
        found = []
        for time, command, margins in rows:
            command, margins = json.loads(command), json.loads(margins)
            if (command.get("uuid"), command.get("adapter"), command.get("retimer")) != (
                    uuid, adapter, retimer):
                continue
            changes.add_missing(margins)
            found.append({"time": time, "test": command["test"], "margins": margins})
            if len(found) == limit:
                break
        return found

    def latencies(self, host, device, uuid, limit=50):
        """Returns the latest latencies of a link from the given host, the newest first."""
        with self.lock:
            rows = self.connection.execute(
                "SELECT time, command, data FROM changes WHERE host = ? AND action = 'done' "
                "AND data LIKE '%\"typical\"%' ORDER BY id DESC", (host,)).fetchall()
        found = []
        for time, command, data in rows:
            if any((e["device"], e["uuid"]) == (device, uuid) for e in json.loads(command)["ends"]):
                found += [{"time": time, **d["latency"]} for d in json.loads(data)
                          if d["device"] == device and d["latency"]]
            if len(found) >= limit:
                break
        return found

    def speeds(self, host, device, uuid, both, limit=20):
        """Returns speeds of the latest data tests of a link to the given host, the newest first.
        If both is set, data was sent to the other direction at the same time."""
        with self.lock:
            rows = self.connection.execute(
                "SELECT time, command, data FROM changes WHERE host = ? AND action = 'done' "
                "AND command LIKE '%test-data%' AND instr(command, ?) ORDER BY id DESC LIMIT 1000",
                (host, uuid)).fetchall()
        found, begin = [], None
        for time, command, data in rows:
            command = json.loads(command)
            if command["step"] != "run" or not any(
                    (e["device"], e["uuid"], e["receive"], e["send"]) == (device, uuid, True, both)
                    for e in command["ends"]):
                continue
            rate = next((d["rate"] for d in json.loads(data)
                         if d["device"] == device and not d["problem"]), None)
            if rate is None:
                continue
            seconds = command["seconds"]
            # Longer tests are made in parts. There is always the latency between two tests.
            if begin is not None and begin - time < SAME_TEST:
                last = found[-1]
                total = last["seconds"] + seconds
                last["rate"] = (last["rate"] * last["seconds"] + rate * seconds) / total
                last["seconds"] = total
            elif len(found) == limit:
                break
            else:
                found.append({"time": time, "rate": rate, "seconds": seconds})
            begin = time - seconds
        return found

    def add_read(self, time, place, registers):
        """Adds registers that were read. Returns ID of it."""
        data = zlib.compress(json.dumps(registers, separators=(",", ":")).encode())
        with self.lock, self.connection as db:
            number = db.execute(
                f"INSERT INTO reads (time, {', '.join(PLACE)}, registers) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (time, *(place[k] for k in PLACE), data)).lastrowid
            db.execute("DELETE FROM reads WHERE id <= ?", (number - MAX_READS,))
        return number

    def reads(self, place):
        """Returns ID and time of what has been read from the same place, the newest first."""
        with self.lock:
            rows = self.connection.execute(
                f"SELECT id, time FROM reads WHERE {' AND '.join(f'{k} IS ?' for k in PLACE)} "
                "ORDER BY id DESC LIMIT ?", (*(place[k] for k in PLACE), SHOWN_READS)).fetchall()
        return [{"id": number, "time": time} for number, time in rows]

    def find_read(self, number):
        """Returns None if it is not there any more."""
        with self.lock:
            row = self.connection.execute(
                f"SELECT id, time, {', '.join(PLACE)}, registers FROM reads WHERE id = ?",
                (number,)).fetchone()
        if row is None:
            return None
        return {**dict(zip(("id", "time", *PLACE), row)),
                "registers": json.loads(zlib.decompress(row[-1]))}

    def add_trace(self, time, host, trace):
        """Adds a trace. Returns ID of it."""
        raw = zlib.compress(trace["raw"].encode())
        data = zlib.compress(json.dumps({k: v for k, v in trace.items() if k != "raw"},
                                        separators=(",", ":")).encode())
        with self.lock, self.connection as db:
            # The page can still show one that was removed, so do not use the ID of it again.
            number = max(self.next_trace, db.execute("SELECT IFNULL(MAX(id), 0) + 1 FROM traces").fetchone()[0])
            self.next_trace = number + 1
            db.execute("INSERT INTO traces (id, time, host, packets, trace, raw) VALUES (?, ?, ?, ?, ?, ?)",
                       (number, time, host, len(trace["entries"]), data, raw))
            db.execute("DELETE FROM traces WHERE id <= (SELECT id FROM traces ORDER BY id DESC LIMIT 1 OFFSET ?)",
                       (MAX_TRACES,))
        return number

    def remove_trace(self, number):
        with self.lock, self.connection as db:
            db.execute("DELETE FROM traces WHERE id = ?", (number,))

    def traces(self, host, around=None):
        """Returns traces of the host without the contents, the newest first.

        These are the last ones, or the ones before and after the given time.
        """
        def find(where, order, *values):
            return self.connection.execute(
                f"SELECT id, time, packets FROM traces WHERE host = ? AND {where} "
                f"ORDER BY {order} LIMIT ?", (host, *values)).fetchall()
        with self.lock:
            if around is None:
                rows = find("1", "id DESC", SHOWN_TRACES)
            else:
                rows = (find("time >= ?", "time, id", around, SHOWN_TRACES // 2)[::-1]
                        + find("time < ?", "time DESC, id DESC", around, SHOWN_TRACES // 2))
        return [dict(zip(("id", "time", "packets"), row)) for row in rows]

    def trace_at(self, host, since, until):
        """Returns ID and time of the last trace between the times, None if there is nothing."""
        with self.lock:
            return self.connection.execute(
                "SELECT id, time FROM traces WHERE host = ? AND time BETWEEN ? AND ? "
                "ORDER BY time DESC, id DESC LIMIT 1", (host, since, until)).fetchone()

    def find_trace(self, number):
        """Returns None if it is not there any more."""
        with self.lock:
            row = self.connection.execute(
                "SELECT id, time, host, trace FROM traces WHERE id = ?", (number,)).fetchone()
        if row is None:
            return None
        return {"id": row[0], "time": row[1], "host": row[2], **json.loads(zlib.decompress(row[3]))}

    def find_raw_trace(self, number):
        """Returns name of the host, time and the contents. None if it is not there any more."""
        with self.lock:
            row = self.connection.execute(
                "SELECT host, time, raw FROM traces WHERE id = ?", (number,)).fetchone()
        return row and (row[0], row[1], zlib.decompress(row[2]))

    def add_log(self, host, boot, messages):
        """Adds messages of the kernel log. Returns sequence number of the next one."""
        with self.lock, self.connection as db:
            db.execute("INSERT OR IGNORE INTO boots (host, boot) VALUES (?, ?)", (host, boot))
            number = db.execute(
                "SELECT id FROM boots WHERE host = ? AND boot = ?", (host, boot)).fetchone()[0]
            db.executemany(
                "INSERT OR IGNORE INTO log (boot, seq, time, timestamp, level, text) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [(number, *(m[k] for k in ("seq", "time", "timestamp", "level", "text")))
                 for m in messages])
            self.added += len(messages)
            if self.added >= PRUNE:
                self.added = 0
                db.execute("DELETE FROM log WHERE id <= (SELECT MAX(id) FROM log) - ?", (MAX_LOG,))
            last = db.execute("SELECT MAX(seq) FROM log WHERE boot = ?", (number,)).fetchone()[0]
        return 0 if last is None else last + 1

    def next_message(self, host, boot):
        """Returns sequence number after the last message of the boot, None if there are not any."""
        with self.lock:
            last = self.connection.execute(
                "SELECT MAX(seq) FROM log JOIN boots ON boots.id = log.boot "
                "WHERE host = ? AND boots.boot = ?", (host, boot)).fetchone()[0]
        return None if last is None else last + 1

    def add_crash(self, host, messages):
        """Adds messages that were saved when the kernel crashed. Returns the ones that are new.

        Some of them were usually sent before the crash, so that tells which boot it was.
        """
        def key(m):
            return round(m["timestamp"], 6), m["text"]

        with self.lock:
            # One query for all of them because it goes through the whole log of the host.
            times, timestamps = [m["time"] for m in messages], [m["timestamp"] for m in messages]
            sent = {}
            for *row, time, timestamp, text in self.connection.execute(
                    "SELECT log.boot, boots.boot, log.time, timestamp, text FROM log "
                    "JOIN boots ON boots.id = log.boot WHERE host = ? AND log.time BETWEEN ? AND ? "
                    "AND timestamp BETWEEN ? AND ?",
                    (host, min(times) - CRASH_TIME, max(times) + CRASH_TIME,
                     min(timestamps) - 1e-6, max(timestamps) + 1e-6)):
                sent.setdefault((round(timestamp, 6), text), []).append((time, row))
            number, boot = next(
                (row for m in messages for time, row in sent.get(key(m), ())
                 if abs(time - m["time"]) <= CRASH_TIME),
                (None, f"crash-{round(messages[0]['time'] - messages[0]['timestamp'])}"))
            rows = self.connection.execute(
                "SELECT timestamp, text FROM log WHERE boot = ?", (number,)).fetchall()
        there = {(round(timestamp, 6), text) for timestamp, text in rows}
        new = [m for m in messages if key(m) not in there]
        number = self.next_message(host, boot) or 0
        self.add_log(host, boot, [{**m, "seq": number + i} for i, m in enumerate(new)])
        return new

    def has_log(self, host):
        with self.lock:
            return self.connection.execute(
                "SELECT 1 FROM log JOIN boots ON boots.id = log.boot WHERE host = ? LIMIT 1",
                (host,)).fetchone() is not None

    def boot_time(self, host, time):
        """Returns when the host was booted the last time before this, zero if it is not known."""
        with self.lock:
            rows = self.connection.execute(
                "SELECT (SELECT time - timestamp FROM log WHERE boot = boots.id ORDER BY seq LIMIT 1) "
                "FROM boots WHERE host = ?", (host,)).fetchall()
        return max((started for started, in rows if started is not None and started <= time), default=0)

    def messages(self, host, since, until):
        """Returns the kernel log between the times. All of it is from the same boot."""
        with self.lock:
            rows = self.connection.execute(
                "SELECT log.boot, log.time, timestamp, level, text FROM log JOIN boots ON boots.id = log.boot "
                "WHERE host = ? AND log.time BETWEEN ? AND ? ORDER BY log.boot, seq",
                (host, since, until)).fetchall()
        return [dict(zip(("time", "timestamp", "level", "text"), row[1:])) for row in rows
                if row[0] == rows[-1][0]]

    def log_between(self, host, since, until, limit, newest=True):
        """Returns the kernel log of the host between the times, the oldest first. If there are more
        messages than the limit only the newest, or the oldest ones are returned."""
        order = "DESC" if newest else "ASC"
        with self.lock:
            rows = self.connection.execute(
                "SELECT host, log.time, timestamp, level, text FROM log JOIN boots ON boots.id = log.boot "
                "WHERE host = ? AND log.time BETWEEN ? AND ? "
                f"ORDER BY log.time {order}, log.boot {order}, seq {order} LIMIT ?",
                (host, since, until, limit)).fetchall()
        return [dict(zip(("host", "time", "timestamp", "level", "text"), row))
                for row in (reversed(rows) if newest else rows)]

    def add_run(self, run):
        """Returns ID of the test."""
        with self.lock, self.connection as db:
            return db.execute(
                f"INSERT INTO runs ({', '.join(RUN[1:])}) VALUES ({', '.join('?' * (len(RUN) - 1))})",
                self.run_values(run)).lastrowid

    def update_run(self, run):
        with self.lock, self.connection as db:
            db.execute(f"UPDATE runs SET {', '.join(f'{k} = ?' for k in RUN[1:])} WHERE id = ?",
                       [*self.run_values(run), run["id"]])

    @staticmethod
    def run_values(run):
        return [json.dumps(run[k]) if k in RUN_JSON else run[k] for k in RUN[1:]]

    def runs(self, limit, number=None, results=False):
        """Returns the latest tests, the newest first. If ID is given, returns only that one with the
        results too."""
        columns = [k for k in RUN if number is not None or results or k != "results"]
        where, value = ("id = ?", number) if number is not None else ("?", 1)
        with self.lock:
            rows = self.connection.execute(
                f"SELECT {', '.join(columns)} FROM runs WHERE {where} ORDER BY id DESC LIMIT ?",
                (value, limit)).fetchall()
        return [{k: json.loads(v) if k in RUN_JSON else v for k, v in zip(columns, row)} for row in rows]

    def interrupt_runs(self):
        """Marks the tests that were running when the collector ended. Returns them."""
        with self.lock, self.connection as db:
            rows = db.execute("SELECT id, time, title, hosts FROM runs WHERE outcome = 'running'").fetchall()
            db.execute("UPDATE runs SET outcome = 'interrupted', reason = ? WHERE outcome = 'running'",
                       (INTERRUPTED,))
            # Nothing tells when the collector ended, so this is the last thing that it did.
            db.execute("UPDATE runs SET end = MAX(time, COALESCE((SELECT MAX(events.time) FROM events), time)) "
                       "WHERE outcome = 'interrupted' AND end IS NULL")
        return [{"id": number, "time": time, "title": title, "hosts": json.loads(hosts)}
                for number, time, title, hosts in rows]

    def removed(self, host, device, after):
        """Returns how many times the device has been disconnected."""
        with self.lock:
            return self.connection.execute(
                "SELECT COUNT(*) FROM events WHERE host = ? AND action = 'removed' AND time >= ? "
                f"AND substr(what, -length(?)) = ? AND {NOT_BUS}",
                (host, round(after, 1), *[f"({device})"] * 2)).fetchone()[0]

    def added_at(self, host, device, after):
        """Returns when the device was connected the last time after the given time, None if it was not."""
        with self.lock:
            return self.connection.execute(
                "SELECT MAX(time) FROM events WHERE host = ? AND action = 'added' AND time >= ? "
                f"AND substr(what, -length(?)) = ? AND {NOT_BUS}",
                (host, round(after, 1), *[f"({device})"] * 2)).fetchone()[0]

    def warnings(self, host, time):
        """Returns warnings and worse from the boot that was running at the given time.

        The kernel command line is there too.
        """
        with self.lock:
            rows = self.connection.execute(
                "SELECT id, (SELECT time - timestamp FROM log WHERE boot = boots.id ORDER BY seq LIMIT 1) "
                "FROM boots WHERE host = ?", (host,)).fetchall()
            started = [(when, boot) for boot, when in rows if when is not None and when <= time]
            if not started:
                return []
            found = self.connection.execute(
                "SELECT time, timestamp, text FROM log WHERE boot = ? AND time <= ? "
                "AND (level <= ? OR text LIKE 'Kernel command line: %') ORDER BY seq",
                (max(started)[1], time, kernellog.WARNING)).fetchall()
        return [dict(zip(("time", "timestamp", "text"), row)) for row in found]

    def warnings_after(self, number):
        """Returns warnings and worse of each host that were added after the given ID."""
        with self.lock:
            rows = self.connection.execute(
                "SELECT boots.host, log.time, log.timestamp, log.text FROM log "
                "JOIN boots ON boots.id = log.boot WHERE log.id > ? AND log.level <= ? "
                # Without the plus it uses index of these for the order and reads the whole log.
                "ORDER BY +log.boot, log.seq", (number, kernellog.WARNING)).fetchall()
        found = {}
        for host, *row in rows:
            found.setdefault(host, []).append(dict(zip(("time", "timestamp", "text"), row)))
        return found

    def last_message(self):
        """Returns ID of the last message of the kernel log."""
        with self.lock:
            return self.connection.execute("SELECT MAX(id) FROM log").fetchone()[0] or 0

    def find_log(self, hosts=(), text=None, level=None, before=None, newer=None, after=None,
                 count=MAX_FOUND):
        """Returns messages from the oldest to the newest, and ID of the last one there is.

        Before and newer are time and ID of a message, and the ones closest to it are returned.
        After is ID that was returned earlier, only the ones that have been added after it are
        returned. If there are none of these, the newest messages are returned.
        """
        where, values = ["1"], []

        def add(condition, *args):
            where.append(condition)
            values.extend(args)

        if hosts:
            add(f"boots.host IN ({', '.join('?' * len(hosts))})", *hosts)
        if text:
            add("log.text LIKE ? ESCAPE '\\'", like(text))
        if level is not None:
            add("log.level <= ?", level)
        if before is not None:
            add("(log.time, log.id) < (?, ?)", *before)
        if newer is not None:
            add("(log.time, log.id) > (?, ?)", *newer)
        if after is not None:
            add("log.id > ?", after)
        order = "ASC" if newer is not None else "DESC"
        # This can take a while so do not block the others.
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN")
            last = db.execute("SELECT MAX(id) FROM log").fetchone()[0] or 0
            rows = db.execute(
                "SELECT log.id, boots.host, log.time, log.timestamp, log.level, log.text "
                "FROM log JOIN boots ON boots.id = log.boot "
                f"WHERE {' AND '.join(where)} ORDER BY log.time {order}, log.id {order} LIMIT ?",
                (*values, min(count, MAX_FOUND))).fetchall()
        names = ("id", "host", "time", "timestamp", "level", "text")
        if newer is None:
            rows.reverse()
        return [dict(zip(names, row)) for row in rows], last
