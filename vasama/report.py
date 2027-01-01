# SPDX-License-Identifier: MIT
"""Creates a report of a problem. It is one page that can be opened without the collector."""

import contextlib
import json
import re
import time

from . import lab, page, registers, states, tests, traces
from .names import find as find_names

AFTER = 60  # Seconds after the moment, the kernel log can tell more then
BEFORE_TEST = 60
MAX_BEFORE = 7 * 24 * 3600
MAX_MESSAGES = 20000
BOOT_MESSAGES = 2000  # From the start of the boot if there are more, the command line is there
MAX_EVENTS = 1000
MAX_RUNS = 50


def read_state(database, host):
    """Returns the saved state of the host with tbtools, None if there is none."""
    if not host["state"]:
        return None
    try:
        import tbtools
    except ImportError:
        return None
    found = database.find_state(host["state"]["id"])
    try:
        with states.parsing():
            return found and tbtools.State.parse(found[2].decode())
    except (OSError, ValueError):
        return None  # The problems tell about this


def find_trace(database, name, check, state, since, until):
    """Returns the trace that was checked, or the last one that there is."""
    number = check.get("trace") or (database.trace_at(name, since, until) or (None,))[0]
    trace = number and database.find_trace(number)
    if trace and trace["entries"]:
        return {k: trace[k] for k in ("host", "time", "entries", "registers", "lost")}
    try:
        with states.parsing():
            return state and traces.from_state(name, state)
    except ValueError:
        return None


def find_runs(database, names, since, until, number):
    """Returns the test, or all of them that were run between the times if it is None."""
    if number is not None:
        return database.runs(1, number)
    found = [r["id"] for r in database.runs(MAX_RUNS)
             if r["time"] <= until and (r["end"] or until) >= since and not names.isdisjoint(r["hosts"])]
    return [r for i in found for r in database.runs(1, i)]


def read_log(database, names, since, when, until):
    """Returns the kernel logs from the boot, and the time where the last part starts if they are too long."""
    found, starts = [], []
    for name in names:
        # Rounding can move the first messages.
        begin = min(since, (database.boot_time(name, when) or since) - 1)
        messages = database.log_between(name, begin, until, MAX_MESSAGES)
        if len(messages) == MAX_MESSAGES:
            first = messages[0]["time"]
            boot = [m for m in database.log_between(name, begin, first, BOOT_MESSAGES, newest=False)
                    if m["time"] < first]
            messages = boot + messages
            starts.append(first)
        found += messages
    # The messages of one host stay in the same order.
    return sorted(found, key=lambda m: m["time"]), max(starts, default=None)


def collect(collector, names, when=None, before=600, number=None):
    """Returns everything that is in the report. Raises ValueError if it cannot be created.

    If number is given this is about that test, otherwise how the hosts were at the given time.
    """
    database = collector.database
    title = None
    if number is not None:
        run = next(iter(database.runs(1, number)), None)
        if run is None:
            raise ValueError("there is no such test")
        names, when, title = run["hosts"], run["end"] or time.time(), run["title"]
        before = when - run["time"] + BEFORE_TEST
    elif when is None:
        when = round(time.time() + 0.1, 1)  # The last topology can be rounded to be after this
    names = set(names)
    since, until = when - before, when + AFTER
    # The results of the checks are kept in the collector, so this must not change them.
    data = json.loads(json.dumps(collector.past_lab(when)))
    hosts = [h for h in data["hosts"] if h["name"] in names]
    if not hosts:
        raise ValueError("nothing was saved of the host before that")
    checks = [c for c in data["checks"] if c["host"] in names]
    found, traced = [], []
    for host in hosts:
        state = read_state(database, host)
        if state:
            with contextlib.suppress(ValueError), states.parsing():
                found += registers.from_state(host["name"], state)
        check = next(c for c in checks if c["host"] == host["name"])
        trace = find_trace(database, host["name"], check, state, since, until)
        if trace:
            traced.append(trace)
        # These are only in the collector.
        del host["state"]
        for node in host["nodes"]:
            node.pop("peer", None)
    messages, log_since = read_log(database, [h["name"] for h in hosts], since, when, until)
    return {
        **lab.combine(hosts), "checks": checks, "past": when, "names": find_names(hosts),
        "report": {"title": title or ", ".join(h["name"] for h in hosts), "since": since,
                   "test": number is not None,
                   "log_since": log_since},
        "log": messages, "registers": found, "traces": traced,
        "history": [e for e in database.events_between(since, until, MAX_EVENTS)
                    if not e["host"] or e["host"] in names],
        "runs": find_runs(database, names, since, until, number),
        "tests": [t.describe() for t in tests.TESTS.values()],
    }


def create(collector, names, when=None, before=600, number=None):
    """Returns name of the file and the page."""
    data = collect(collector, names, when, before, number)
    name = "-".join(h["name"] for h in data["hosts"])
    clock = time.strftime("%Y%m%d-%H%M%S", time.localtime(data["past"]))
    return f"vasama-{re.sub(r'[^a-zA-Z0-9_.-]', '_', name)[:80]}-{clock}.html", page.render(data, is_readable=True)
