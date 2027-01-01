# SPDX-License-Identifier: MIT
"""Finds registers from the saved states. Only the collector uses this."""

from . import registers, states, topology

MIN_TEXT = 2
MAX_FOUND = 500
# A router can be there without its registers, for example if it was suspended at that time.
MAX_TRIES = 3


def matching(contents, text):
    """Yields register, field, value and text of what has all the words in the names."""
    words = text.lower().split()
    for r in contents:
        name = r["name"] or ""
        for f in r["fields"]:
            if all(w in f"{name} {f['name']}".lower() for w in words):
                yield name, f["name"], f["value"], f["text"]
        if not r["fields"] and name and all(w in name.lower() for w in words):
            yield name, None, r["values"][0] if len(r["values"]) == 1 else None, None


def find_router(name, router, saved, text):
    """Returns what is found from a router. The adapters that have the same value are together."""
    try:
        kinds = {a.number: topology.adapter_kind(a) for a in router.adapters}
    except OSError:
        kinds = {}
    found = {}
    for place in saved:
        for match in matching(place["registers"], text):
            adapters = found.setdefault((place["space"], *match), [])
            adapter = {"adapter": place["adapter"], "kind": kinds.get(place["adapter"]), "retimer": place["retimer"]}
            if adapter not in adapters:
                adapters.append(adapter)
    return [{"host": name, "device": router.kernel_name, "uuid": router.unique_id, "name": router.device_name,
             "space": space, "register": register, "field": field, "value": value, "text": value_text,
             "adapters": adapters}
            for (space, register, field, value, value_text), adapters in found.items()]


def router_key(host, name, route, identifier):
    """UUID of the host router can be different after each boot, and the others can be in any port."""
    return host, identifier if route else name


def find(database, text):
    """Finds registers and fields by name from the newest state of each router that has been seen."""
    if len(text.strip()) < MIN_TEXT:
        raise ValueError("the name is too short")
    try:
        import tbtools
    except ImportError:
        raise ValueError("the collector needs the Python module of tbtools for this") from None
    tries, found, routers = {}, [], 0
    for number, name, time, nodes in database.routers_of_states():
        if nodes is not None and all(tries.get(router_key(name, n["id"], n["route"], n["uuid"]), 0) >= MAX_TRIES
                                     for n in nodes):
            continue
        state = database.find_state(number)
        if state is None:
            continue
        places = {}
        try:
            with states.parsing():
                parsed = tbtools.State.parse(state[2].decode())
                devices = {router_key(name, d.kernel_name, d.route, d.unique_id): d
                           for d in parsed.find_devices() if d.is_router}
                devices = {k: d for k, d in devices.items() if tries.get(k, 0) < MAX_TRIES}
                for place in registers.from_state(name, parsed) if devices else []:
                    places.setdefault(place["device"], []).append(place)
        except (OSError, ValueError):
            continue  # It can be from another version of tbtools
        for key, router in devices.items():
            tries[key] = tries.get(key, 0) + 1
            if router.kernel_name in places:
                tries[key] = MAX_TRIES
                routers += 1
                found += [{**f, "time": time} for f in find_router(name, router, places[router.kernel_name], text)]
    found.sort(key=lambda f: (f["space"], f["register"], f["field"] or "", f["name"] or "", f["host"], f["device"]))
    return {"found": found[:MAX_FOUND], "count": len(found), "routers": routers}
