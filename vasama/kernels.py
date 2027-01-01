# SPDX-License-Identifier: MIT
"""Compares results of the tests between the kernels. Only the collector uses this."""

import statistics

MAX_KERNELS = 6
# The others only tell how long or how many times it was run.
SETTINGS = ("both", "state", "ports", "after")
# How much it needs to change, and how many times it has to be measured before that can be told.
SLOWER, LOWER = 1.3, .8
ENOUGH = 3
TIMES = ("s", "µs")


def measured(results):
    """Yields label, unit and value of everything that the test measured."""
    for v in results.get("values", []):
        yield v["label"], v["unit"], v["value"]
    ends = results.get("ends") or []
    for i, end in enumerate(ends):
        if end["rates"]:
            label = f"{ends[1 - i]['name']} → {end['name']}" if len(ends) > 1 else "Speed"
            yield label, "Gb/s", statistics.mean(end["rates"]) / 1e9
    if results.get("latency"):
        yield "Round trip", "µs", results["latency"]["typical"]
    # The lowest one of all the receivers each time the link was trained.
    lowest = {}
    for receiver in results.get("receivers") or []:
        for run in receiver["runs"]:
            for m in run["margins"]:
                key = run.get("training", 0), m["unit"]
                lowest[key] = min(m["value"], lowest.get(key, m["value"]))
    for (_, unit), value in lowest.items():
        yield "Lowest margin", unit, value


def kernels_of(run):
    """Returns release and build of the kernels, usually all the hosts have the same one."""
    results = run["results"]
    builds = results.get("builds", {})
    return tuple(sorted({(release or "", builds.get(name) or "")
                         for name, release in results.get("kernels", {}).items()}))


def subject(run):
    """Returns what was tested. There can be another device in the same port later."""
    link = run["link"] or {}
    devices = [*link.get("peers", []), *([link["device"]] if link.get("device") else [])]
    settings = {k: v for k, v in run["settings"].items() if k in SETTINGS}
    return (run["test"], run["title"], repr(sorted(settings.items())),
            tuple(sorted(str(d["uuid"]) for d in devices)))


def is_worse(now, before):
    """The values are never exactly the same, so it needs to be clearly outside of the earlier ones."""
    if min(now["count"], before["count"]) < ENOUGH:
        return False
    if now["unit"] in TIMES:
        return now["usual"] > SLOWER * before["usual"] and now["usual"] > before["highest"]
    # More of the others, such as time in the low power state, is better.
    return now["usual"] < LOWER * before["usual"] and now["usual"] < before["lowest"]


def summarize(runs):
    """Combines the same test that was run with the same kernel. The newest one is the first."""
    values = {}
    for run in runs:
        for label, unit, value in measured(run["results"]):
            values.setdefault((label, unit), []).append(value)
    return {
        "runs": [r["id"] for r in runs],
        **{k: sum(r["outcome"] == k for r in runs) for k in ("passed", "failed")},
        "measured": [{"label": label, "unit": unit, "count": len(found), "lowest": min(found),
                      "usual": statistics.median(found), "highest": max(found), "worse": False}
                     for (label, unit), found in values.items()],
    }


def compare(runs):
    """Returns the kernels and what the tests measured with each of them.

    The runs have everything and the newest one is the first. So are the kernels, and each test has
    None for the ones it was not run with.
    """
    kernels, tests = [], {}
    for run in runs:
        if run["outcome"] == "running":
            continue
        kernel = kernels_of(run)
        if kernel not in kernels:
            if len(kernels) == MAX_KERNELS:
                continue
            kernels.append(kernel)
        tests.setdefault(subject(run), {}).setdefault(kernel, []).append(run)
    found = []
    for by_kernel in tests.values():
        run = next(iter(by_kernel.values()))[0]
        cells = [summarize(by_kernel[k]) if k in by_kernel else None for k in kernels]
        earlier = {}
        for cell in reversed([c for c in cells if c]):
            for m in cell["measured"]:
                key = m["label"], m["unit"]
                m["worse"] = key in earlier and is_worse(m, earlier[key])
                earlier[key] = m
        found.append({"test": run["test"], "title": run["title"], "kernels": cells,
                      "settings": {k: v for k, v in run["settings"].items() if k in SETTINGS}})
    return {"kernels": [[{"release": release, "build": build} for release, build in k] for k in kernels],
            "tests": sorted(found, key=lambda t: t["title"])}
