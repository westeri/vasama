# SPDX-License-Identifier: MIT
"""Sends data between two hosts."""

import time

from .. import links, streams
from ..links import Refused
from ..runs import Choice, Failure, Fatal, Flag, Number, Run

LATENCY_TIME = 3
# The network driver can have some of these.
HOPIDS = (10, 12, 14, 16, 18)
# Asymmetric links have three times more in one direction.
MIN_SHARE = 1 / 4


class DataTest(Run):
    """Sends data through the link and checks it."""

    name, title, button = "data", "Test data of link", "Test data"
    counts_errors = True
    help = "send data between two hosts"
    text = ("Sends data through the link with USB4STREAM and checks all of it. The link stays up, but "
            "everything else that uses it is slower. The streams are kept open after this until the link is "
            "disconnected.")
    settings = (
        Number("seconds", "Time", 10, ("-t", "--time"), "how long to send, 10 by default", 1, 7 * 24 * 3600,
               [(10, "10 seconds"), (60, "1 minute"), (600, "10 minutes"), (3600, "1 hour"),
                (28800, "8 hours")], metavar="SECONDS"),
        Choice("both", "Direction", [(True, "Both at the same time"), (False, "One at a time")],
               ("--directions",), "send to both directions at the same time or one at a time, both by default",
               {"both": True, "one": False}),
        Flag("keep_going", "Keep going if there are errors", *Run.common[0].command),
    )

    @classmethod
    def check(cls, data, link):
        if not link["peers"]:
            raise Refused("data can be tested only between two hosts that both have the agent")
        testable = {h["name"] for h in data["hosts"] if h["testable"]}
        if not testable.issuperset(e["host"] for e in link["ends"]) or not all(p["uuid"] for p in link["peers"]):
            raise Refused("changes are not allowed on both hosts of this link, or the agent is too old")

    def __init__(self, collector, data, link, settings, who):
        super().__init__(collector, data, link, settings, who)
        seconds = self.settings["seconds"]
        self.piece = streams.MAX_SECONDS if seconds > 60 else 10
        self.hop = None
        self.results.update(
            latency=None, piece=self.piece, speed=links.link_speed(self.link["link"]),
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
        results = self.change_all(commands)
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
            # Both ends get stuck if one of them does.
            problems = ", ".join(dict.fromkeys(d["problem"] for d in found if d and d["problem"]))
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
                with self.attempt(f"after {past} seconds"):
                    if self.results["failures"]:
                        self.open()  # The link can have been down
                    self.send(senders, seconds)
                past += seconds
                self.save()

    def rates(self):
        """Returns how fast each end received, and name of it."""
        return [(sum(r["rates"]) / len(r["rates"]), r["name"]) for r in self.results["ends"] if r["rates"]]

    def find_warnings(self):
        rates = self.rates()
        if len(rates) < 2:
            return []
        (slow, name), (fast, other) = min(rates), max(rates)
        if slow >= fast * MIN_SHARE:
            return []
        return [f"{name} received only {slow / 1e9:.1f} Gb/s, and {other} {fast / 1e9:.1f} Gb/s"]

    def summarize(self):
        ends = self.results["ends"]
        rates = [rate for rate, _ in self.rates()]
        if not rates:
            return ""
        failed = sum(r[k] for r in ends for k in ("errors", "lost", "wrong"))
        latency = self.results["latency"]
        return ", ".join([
            f"{' and '.join(f'{r / 1e9:.1f}' for r in rates)} Gb/s",
            *([f"round trip {latency['typical']:.1f} µs"] if latency else []),
            f"{failed} errors" if failed else "no errors"])
