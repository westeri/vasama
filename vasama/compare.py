# SPDX-License-Identifier: MIT
"""Compares saved states of a host. Only the collector uses this."""

import collections
import re

from . import registers, states

# These are different each time even if nothing has changed.
VARIES = re.compile("LocalTime|TimeOffset|FreqOffset|Time Stamp|Propagation Delay|Counter$|Pending Packets|RxTimeToWire|"
                    "Invalid HopID Errors")
SIDEBAND = re.compile(r"PORT_CS_([1-9]|1[0-7])")  # What was accessed through these the last time
ACTIVE = range(2, 7)  # States of a lane from CL0 to CL2, it goes from one to another all the time


def keyed(found):
    """Makes it possible to find the same register even if the offset is different."""
    seen, result = collections.Counter(), {}
    for r in found:
        key = (r["place"], r["name"]) if r["place"] else r["offset"]
        seen[key] += 1
        result[key, seen[key]] = r
    return result


def field_changes(before, after, everything):
    """Returns the fields that are different."""
    old = {f["name"]: f for f in before["fields"]} if before else {}
    new = {f["name"]: f for f in after["fields"]} if after else {}
    found = []
    for name in {**old, **new}:
        a, b = old.get(name), new.get(name)
        # Names in the DROM do not have a value.
        if a and b and a["value"] == b["value"] and (a["value"] is not None or a["text"] == b["text"]):
            continue
        if not everything and (VARIES.search(name) or name == "Adapter State" and a and b
                               and a["value"] in ACTIVE and b["value"] in ACTIVE):
            continue
        found.append({"name": name, **{
            key: f and {"value": f["value"], "text": f["text"]} for key, f in (("before", a), ("after", b))}})
    return found


def compare(before, after, everything=False):
    """Finds out what is different in contents of two saved states of a host.

    Without everything only the known registers are compared, and not what changes all the time.
    """
    try:
        import tbtools
    except ImportError:
        raise ValueError("the collector needs the Python module of tbtools for this") from None
    places, routers = [], []
    for contents in (before, after):
        try:
            with states.parsing():
                state = tbtools.State.parse(contents.decode())
                places.append({tuple(r[k] for k in ("device", "uuid", "adapter", "retimer", "space")):
                               keyed(r["registers"]) for r in registers.from_state("", state)})
                routers.append({(d.kernel_name, d.unique_id): d.device_name or ""
                                for d in state.find_devices() if d.is_router})
        except OSError as err:
            raise ValueError(f"could not read the state: {err}") from None
    result = {"registers": [], "hidden": 0}
    for key, (ours, others) in (("removed", routers), ("added", routers[::-1])):
        result[key] = [{"device": r[0], "name": name} for r, name in ours.items() if r not in others]
    for place in {**places[1], **places[0]}:
        device, uuid, adapter, retimer, space = place
        if any((device, uuid) not in r for r in routers) or space == "counters" and not everything:
            continue
        old, new = (p.get(place) for p in places)
        # These may not have been read, only the paths can really come and go.
        if space != "path" and (old is None or new is None):
            continue
        old, new = old or {}, new or {}
        for key in {**new, **old}:
            a, b = old.get(key), new.get(key)
            if a and b and a["values"] == b["values"]:
                continue
            r = b or a
            fields = field_changes(a, b, everything)
            # Vendor specific ones can have a name but nothing tells what is in them.
            if not everything and (not r["name"] or not fields or SIDEBAND.fullmatch(r["name"])):
                result["hidden"] += 1
                continue
            result["registers"].append({
                "device": device, "adapter": adapter, "retimer": retimer, "space": space,
                **{k: r[k] for k in ("offset", "name", "place")},
                "before": a and a["values"], "after": b and b["values"], "fields": fields})
    return result
