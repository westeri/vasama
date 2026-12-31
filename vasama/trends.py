# SPDX-License-Identifier: MIT
"""How the results of the tests have changed over time. Only the collector uses this."""

import statistics

from . import kernels

RECENT = 3  # These are compared to the ones before them


def measured(results):
    """Yields label, unit and value like the one of kernels, but each receiver is on its own."""
    receivers = results.get("receivers") or []
    yield from kernels.measured({**results, "receivers": []})
    for receiver in receivers:
        lowest = {}
        for run in receiver["runs"]:
            for m in run["margins"]:
                key = run.get("training", 0), m["unit"]
                lowest[key] = min(m["value"], lowest.get(key, m["value"]))
        for (_, unit), value in lowest.items():
            yield f"Lowest margin of {receiver['name']}", unit, value


def summary(values):
    return {"lowest": min(values), "usual": statistics.median(values), "highest": max(values)}


def is_worse(points, unit):
    """One result can be anything, so this looks at the last few of them."""
    values = [p["usual"] for p in points]
    recent, before = values[-RECENT:], values[:-RECENT]
    return bool(before) and kernels.is_worse({"unit": unit, "count": len(recent), **summary(recent)},
                                             {"unit": unit, "count": len(before), **summary(before)})


def find(runs):
    """Returns everything that has been measured in more than one test, the ones that got worse first.

    The runs have everything and the newest one is the first. The points are from the oldest to the newest.
    """
    series = {}
    for run in reversed(runs):
        if run["outcome"] == "running":
            continue
        found = {}
        for label, unit, value in measured(run["results"]):
            found.setdefault((label, unit), []).append(value)
        kernel = [{"release": release, "build": build} for release, build in kernels.kernels_of(run)]
        for (label, unit), values in found.items():
            one = series.setdefault((kernels.subject(run), label, unit), {"label": label, "unit": unit, "points": []})
            # The title and settings of the last one are used.
            one.update(test=run["test"], title=run["title"],
                       settings={k: v for k, v in run["settings"].items() if k in kernels.SETTINGS})
            one["points"].append({"run": run["id"], "time": run["time"], "kernels": kernel, "count": len(values),
                                  **summary(values)})
    found = [{**s, "worse": is_worse(s["points"], s["unit"])} for s in series.values() if len(s["points"]) > 1]
    return sorted(found, key=lambda s: (not s["worse"], s["title"], s["label"]))
