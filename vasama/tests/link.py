# SPDX-License-Identifier: MIT
"""Measures the margins of a link."""

from .. import changes, links, runs
from ..links import Refused
from ..runs import Choice, Failure, Fatal, Flag, Number, Run

NOT_POSSIBLE = ("not supported", "would cause errors")  # There is nothing wrong with these receivers
TRIES = 4  # The driver is still setting up the link after the training, and retimers take longer


def is_possible(margins):
    """Sometimes the result that comes from the hardware is not a real one."""
    return all(not m["limit"] or m["value"] <= m["limit"] * 1.001 for m in margins)


class LinkTest(Run):
    """Margins of all the receivers, and again after each training."""

    name, title, button = "link", "Test link", "Whole link"
    counts_errors = True
    help = "measure margins of all the receivers of a link"
    text = ("Measures how much margin each receiver of the link has, in the order they are on it. Time "
            "margining is not run if it would cause errors on the link.")
    settings = (
        Choice("margins", "Test", [
            (["voltage", "time"], "Voltage and time"), (["voltage"], "Voltage"), (["time"], "Time"),
        ], ("-m", "--margins"), "what to measure, both by default",
               {"both": ["voltage", "time"], "voltage": ["voltage"], "time": ["time"]}),
        # The current one is always measured first.
        Number("trainings", "Trainings", 0, ("-n", "--trainings"),
               "train the link this many times and measure again after each. This disconnects everything "
               "behind the port", 0, 1000,
               [(0, "Only the current one, the link stays up"),
                *((n, f"Train the link again {n} times") for n in (5, 10, 20, 50, 100))],
               warning="Everything behind this port is disconnected each time. PCIe tunnels may need to be "
                       "authorized again after this. If there is another host behind it, the link may stay "
                       "down until the port of that host is reset too."),
        Flag("keep_going", "Keep going if a training fails", *Run.common[0].command, when="trainings"),
    )

    @classmethod
    def check(cls, data, link):
        if not links.receivers(data, link):
            raise Refused("this link does not have margining, or changes are not allowed on the hosts")

    def __init__(self, collector, data, link, settings, who):
        super().__init__(collector, data, link, settings, who)
        self.trainer = links.training(data, link)
        if self.settings["trainings"] and not self.trainer:
            raise Refused("this link cannot be trained again")
        receivers = links.receivers(data, link)
        # There is no reason to ask the ones that are known to fail.
        failed = [{test: "not supported, or would cause errors on the link" for test in self.settings["margins"]
                   if r["supports"] is not None and test not in r["supports"]} for r in receivers]
        if all(len(f) == len(self.settings["margins"]) for f in failed):
            raise Refused(f"none of the receivers has {' or '.join(self.settings['margins'])} margining")
        # Failed tells why each of the margins cannot be measured.
        self.results.update(trainings=0, receivers=[{**r, "failed": f, "runs": []} for r, f in zip(receivers, failed)])

    def execute(self):
        count = self.settings["trainings"]
        # This tells if the test works at all before anything is disconnected.
        self.measure(0)
        receivers = self.results["receivers"]
        broken = [f"{r['name']}: {message}" for r in receivers for message in dict.fromkeys(r["failed"].values())
                  if changes.HAS_ERRORS in message]
        if broken:
            with self.attempt("the first measurement"):
                raise Failure(", ".join(broken))
        if not any(r["runs"] for r in receivers):
            raise Fatal("none of the receivers could be measured")
        for number in self.repeat(count):
            self.show(f"Training {number} of {count}, waiting for the link…", number / (count + 1))
            with self.attempt(f"training {number} of {count}"):
                host, command = self.trainer
                self.disconnects += 1
                result = self.change(host, command)
                if not result["done"]:
                    raise Failure(result["message"])
                self.measure(number)
                with self.lock:
                    self.results["trainings"] += 1

    def measure(self, number):
        count, tests = self.settings["trainings"], self.settings["margins"]
        found = self.results["receivers"]
        text = f"Training {number} of {count}, " if number else ""
        settle = number > 0
        for i, r in enumerate(found):
            for j, test in enumerate(tests):
                self.check_stop()
                if test in r["failed"]:
                    continue
                self.show(f"{text}{r['name']}, {test} ({i + 1} of {len(found)})…",
                          (number + (i + j / len(tests)) / len(found)) / (count + 1))
                for _ in range(TRIES if number else 1):
                    if settle:
                        self.wait(runs.SETTLE)
                    result = self.measure_one(r, test)
                    settle = not result["done"]
                    if result["done"]:
                        break
                settle = False
                if result["done"]:
                    with self.lock:
                        r["runs"].append({"time": result["time"], "training": number, "test": test,
                                          "margins": result["margins"]})
                elif number:
                    # It worked before the training.
                    raise Failure(f"{r['name']}: {result['message']}")
                else:
                    with self.lock:
                        r["failed"][test] = result["message"]

    def measure_one(self, r, test):
        command = {"operation": "margining", "test": test,
                   **{k: r[k] for k in ("device", "uuid", "adapter", "retimer")}}
        for _ in range(2):
            result = self.change(r["host"], command)
            if not result["done"] or is_possible(result["margins"]):
                return result
        return {**result, "done": False, "message": "the result is more than the receiver can measure"}

    def find_warnings(self):
        return [f"{test} margin of {r['name']} could not be measured: {message}" for r in self.results["receivers"]
                for test, message in r["failed"].items()
                if not any(known in message for known in (*NOT_POSSIBLE, changes.HAS_ERRORS))]

    def summarize(self):
        lowest = {}
        for r in self.results["receivers"]:
            for m in (m for run in r["runs"] for m in run["margins"]):
                if m["unit"] not in lowest or m["value"] < lowest[m["unit"]]["value"]:
                    lowest[m["unit"]] = m
        count = self.settings["trainings"]
        return ", ".join([
            *([f"{self.results['trainings']} of {count} trainings"] if count else []),
            *(["lowest " + " and ".join(f"{'> ' if m['exceeds'] else ''}{m['value']:.3g} {unit}"
                                        for unit, m in sorted(lowest.items(), reverse=True))] if lowest else [])])
