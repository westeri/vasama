# SPDX-License-Identifier: MIT
"""What the USB4 specification requires from the routers when a port is reset or they sleep.

These are checked from the trace of the control packets, because the driver changes most of the
registers right after that. Nothing is reported if the trace does not have what is needed.
"""

RULES = {"reset": [], "sleep": []}

READY_TIME = 0.05  # tSetSR
COMPATIBLE_TIME = 0.08  # The same if any of the ports is in TBT3-compatible mode
ACK_TIME = 0.01  # The router may have sent the event again before it got the acknowledgment

PLUG, READ, WRITE = "Hot Plug Event Packet", "Read Response", "Write Request"
NOTIFICATION = "Notification Packet"

# What the driver reads before it writes them. The rest of the defaults depend on the vendor.
DEFAULTS = {
    "ROUTER_CS_1": {"Depth": 0},
    "ROUTER_CS_2": {"TopologyID Low": 0},
    "ROUTER_CS_3": {"TopologyID High": 0, "TopologyID Valid": 0},
    "ROUTER_CS_5": {
        "Enter Sleep": 0, "Enable Wake on PCIe": 0, "Enable Wake on USB3": 0, "Enable Wake on DP": 0,
        "PCIe Tunneling On": 0, "USB3 Tunneling On": 0, "Internal Host Controller On": 0,
        "Configuration Valid": 0,
    },
    "LANE_ADP_CS_1": {"CL0s Enable": 0, "CL1 Enable": 0, "CL2 Enable": 0, "Lane Disable": 0, "Lane Bonding": 0},
    "TMU_ADP_CS_3": {"EnableUniDirectionalMode": 0, "Inter-Domain Time Initiator": 0},
    "PORT_CS_19": {
        "Downstream Port Reset": 0, "USB4 Port is Configured": 0, "USB4 Port is Inter-Domain": 0,
        "Enable Wake on Connect": 0, "Enable Wake on Disconnect": 0, "Enable Wake on USB4 Wake": 1,
        "Enable Wake on Inter-Domain": 0,
    },
    "ADP_PCIE_CS_0": {"Path Enable": 0},
    "ADP_USB3_GX_CS_0": {"Valid": 0, "Path Enable": 0},
    "ADP_DP_CS_0": {"AUX Enable": 0, "Video Enable": 0},
    "PATH_CS_0": {"Valid": 0},
}

WAKES = {"Wake on Connect Status": "Enable Wake on Connect",
         "Wake on Disconnect Status": "Enable Wake on Disconnect",
         "Wake on USB4 Wake Status": "Enable Wake on USB4 Wake",
         "Wake on Inter-Domain Status": "Enable Wake on Inter-Domain"}


def rule(kind, section, target):
    """Adds the function to the rules of the given kind.

    It gets the reset or the sleep, and yields name of each target that was checked and what is wrong
    with it, None if nothing is. First line of the docstring is what must be true.
    """
    def add(function):
        function.title = function.__doc__.split("\n")[0].rstrip(".")
        function.section, function.target = section, target
        RULES[kind].append(function)
        return function
    return add


def depth(route):
    return (route.bit_length() + 7) // 8


def is_behind(router, parent, adapters):
    """Is the router connected to one of the adapters of the parent, directly or through others."""
    shift = 8 * depth(parent[1])
    return (router[0] == parent[0] and router[1] & ((1 << shift) - 1) == parent[1]
            and router[1] >> shift & 0xff in adapters)


class Packet:
    def __init__(self, entry, registers):
        self.time, self.sent, self.type = entry["time"], entry["sent"], entry["type"]
        self.domain, self.route = entry["domain"], int(entry["route"], 16)
        self.adapter = entry["adapter"]
        # Response that came too late is not used by the driver.
        self.registers = [] if entry["dropped"] else [
            (offset, registers[i]["name"], registers[i]["fields"]) for offset, i in entry["registers"]]

    @property
    def router(self):
        return self.domain, self.route

    def fields(self):
        """Returns values of all the fields, in other packets than reads and writes there is no register."""
        return {f["name"]: f["value"] for _, _, fields in self.registers for f in fields}

    def register(self, name):
        for _, found, fields in self.registers:
            if found == name:
                return {f["name"]: f["value"] for f in fields}
        return {}

    def event_code(self):
        return next((f["text"] for _, _, fields in self.registers for f in fields if f["name"] == "Event Code"), None)

    def is_behind(self, router, adapters):
        return is_behind(self.router, router, adapters)


def first_reads(packets):
    """Returns the packet and the register when it was read before anything was written to it."""
    done = set()
    for p in packets:
        if p.type not in (READ, WRITE):
            continue
        for offset, name, fields in p.registers:
            # The path registers have the same offsets.
            key = p.router, p.adapter, (name or "").startswith("PATH_"), offset
            if key not in done and p.type == READ:
                yield p, offset, name, {f["name"]: f["value"] for f in fields}
            done.add(key)


def wrong_defaults(packets):
    """Returns what is not the default value in each router that was read before it was written."""
    found = {}
    for p, offset, name, fields in first_reads(packets):
        # The first path is for the control packets.
        if name not in DEFAULTS or name == "PATH_CS_0" and offset < 2:
            continue
        where = "" if p.adapter is None else f" of adapter {p.adapter}"
        found.setdefault(p.router, []).extend(
            f"{field} in {name}{where} is {fields[field]}" for field, value in DEFAULTS[name].items()
            if fields.get(field, value) != value)
    return found


def place(router, adapter=None):
    name = f"{router[0]}-{router[1]:x}"
    return name if adapter is None else f"{name} adapter {adapter}"


class Reset:
    """Port that was reset, versions are of the routers that have USB4."""

    def __init__(self, packets, start, versions, lanes):
        first = packets[start]
        self.router, self.adapter, self.versions = first.router, first.adapter, versions
        self.packets = packets[start:]
        self.adapters = [first.adapter + i for i in range(lanes)]

    def events(self, adapter, unplug):
        """Returns indices of the events of the lane adapter."""
        return [i for i, p in enumerate(self.packets) if p.type == PLUG and not p.sent and p.router == self.router
                and p.adapter == adapter and bool(p.fields().get("UPG")) == unplug]

    def after(self):
        """Returns packets after the link is back."""
        gone = self.events(self.adapter, True)
        back = [i for i in self.events(self.adapter, False) if gone and i > gone[0]]
        return self.packets[back[0]:] if back else []


class Sleep:
    """Sleep of one router. This does not know if it really happened, see find_sleeps()."""

    def __init__(self, packets, start, end, version, ready_time=READY_TIME):
        self.request, self.router, self.version = packets[start], packets[start].router, version
        self.ready_time = ready_time
        self.packets = [p for p in packets[start + 1:end] if p.router == self.router]
        # The other routers tell if the driver was still receiving.
        self.all = [p for p in packets[start + 1:end] if p.domain == self.request.domain]
        self.before = {}
        for p in packets[:start + 1]:
            if p.router == self.router and p.type in (READ, WRITE):
                for _, name, fields in p.registers:
                    self.before[p.adapter, name] = {f["name"]: f["value"] for f in fields}
        self.ready = next((i for i, p in enumerate(self.packets)
                           if p.type == READ and p.register("ROUTER_CS_6").get("Sleep Ready")), None)
        self.after = [] if self.ready is None else self.packets[self.ready + 1:]
        self.slept = self.find_slept()

    def find_slept(self):
        """The bits are cleared in the sleep state. Returns None if it is not known."""
        for _, _, name, fields in first_reads(self.after):
            for register, bit in (("ROUTER_CS_5", "Enter Sleep"), ("ROUTER_CS_6", "Sleep Ready")):
                if name == register and bit in fields:
                    return not fields[bit]
        return None


def find_sleeps(packets, versions, compatible=()):
    starts = [i for i, p in enumerate(packets) if p.type == WRITE and p.sent and p.router in versions
              and p.register("ROUTER_CS_5").get("Enter Sleep")]
    sleeps = []
    for n, start in enumerate(starts):
        router = packets[start].router
        end = next((i for i in starts[n + 1:] if packets[i].router == router), len(packets))
        sleeps.append(Sleep(packets, start, end, versions[router],
                            COMPATIBLE_TIME if router in compatible else READY_TIME))
    # A router sleeps only after the one above it does. The driver does not read the bits of the host
    # router, and it is the last one.
    previous = {}
    for s in sleeps:
        domain, route = s.router
        if route:
            previous[domain] = previous.get(domain) or s.slept
        else:
            if s.slept is None:
                s.slept = previous.get(domain)
            previous[domain] = None
    return sleeps


# Reset


@rule("reset", "4.4.5.2.1", "port")
def unplug_event(reset):
    """Unplug event is sent when the port is reset."""
    # There has been one for lane 1 already when the lanes were bonded.
    yield (place(reset.router, reset.adapter),
           None if reset.events(reset.adapter, True) else "there was no unplug event")


@rule("reset", "4.2.1.3.3", "lane")
def plug_event(reset):
    """Plug event is sent for each lane when the link is back."""
    gone = reset.events(reset.adapter, True)
    for adapter in reset.adapters if gone else []:
        back = any(i > gone[0] for i in reset.events(adapter, False))
        yield place(reset.router, adapter), None if back else "there was no plug event after the unplug event"


@rule("reset", "6.8", "adapter")
def alternating_events(reset):
    """There is always an unplug event between two plug events, and the other way around."""
    last, wrong = {}, {}
    for p in reset.packets:
        unplug = bool(p.fields().get("UPG"))
        if p.type == NOTIFICATION and p.sent and p.event_code() == "HP_ACK":
            event = last.get((p.router, p.adapter))
            if event and event["acked"] is None:
                event["acked"] = p.time
        elif p.type == PLUG and not p.sent:
            key = p.router, p.adapter
            old = last.get(key)
            wrong.setdefault(key, None)
            if old and old["unplug"] == unplug:
                # It is the same event until it is acknowledged.
                if old["acked"] is not None and p.time - old["acked"] > ACK_TIME:
                    wrong[key] = f"there were two {'un' if unplug else ''}plug events in a row"
                continue
            last[key] = {"unplug": unplug, "acked": None}
            if unplug:
                # The routers behind this start from the beginning.
                for other in [k for k in last if is_behind(k[0], p.router, (p.adapter - 1, p.adapter))]:
                    del last[other]
    for (router, adapter), problem in wrong.items():
        yield place(router, adapter), problem


@rule("reset", "6.3.1", "router")
def default_values(reset):
    """Routers have the default values after they were disconnected."""
    behind = [p for p in reset.after() if p.is_behind(reset.router, (reset.adapter,)) and p.router in reset.versions]
    for router, problems in wrong_defaults(behind).items():
        yield place(router), ", ".join(problems) or None


# Sleep


@rule("sleep", "4.5.1", "router")
def sleep_ready(sleep):
    """Sleep Ready is set within 50 ms after Enter Sleep, or 80 ms if there is a Thunderbolt 3 link."""
    written = next((p.time for p in sleep.packets if p.type == "Write Response"), None)
    if written is None:
        return
    # What is in the response was read after the request was sent.
    asked, late, ready, last = None, False, False, written
    for p in sleep.packets:
        if p.type == "Read Request":
            asked = p.time
        elif p.type == READ and "Sleep Ready" in p.register("ROUTER_CS_6"):
            last = p.time
            if p.register("ROUTER_CS_6")["Sleep Ready"]:
                ready = True
                break
            late = late or asked is not None and asked - written > sleep.ready_time
    else:
        if not late:
            return  # The driver did not wait for it
    took = f"set after {(last - written) * 1000:.1f} ms" if ready else f"not set in {(last - written) * 1000:.1f} ms"
    yield place(sleep.router), (f"Sleep Ready was {took}, the limit is {sleep.ready_time * 1000:.0f} ms"
                                if late else None)


@rule("sleep", "4.5.1", "router")
def sleep_notification(sleep):
    """Notification is sent when Sleep Ready is set."""
    # The first version of the specification can be different.
    if sleep.version < 2 or sleep.ready is None:
        return
    ready = sleep.packets[sleep.ready]
    found = any(p.type == NOTIFICATION and not p.sent and p.event_code() == "ROP_CMPLT"
                and p.fields().get("Event Info") == 3 for p in sleep.packets)
    # The driver stops receiving soon after the last router is ready.
    if found or any(not p.sent and READY_TIME < p.time - ready.time < 1 for p in sleep.all):
        yield place(sleep.router), None if found else "there was no notification"


@rule("sleep", "4.5.2", "router")
def values_after_sleep(sleep):
    """Registers have the default values after the sleep."""
    # The router keeps some of them but not in the registers.
    if sleep.slept:
        for router, problems in wrong_defaults(sleep.after).items():
            yield place(router), ", ".join(problems) or None


@rule("sleep", "8.2.2.4", "port")
def wake_status(sleep):
    """Port tells about a wake only if that wake was enabled."""
    if not sleep.slept:
        return
    for p, _, name, fields in first_reads(sleep.after):
        before = sleep.before.get((p.adapter, "PORT_CS_19"))
        if name == "PORT_CS_18" and before:
            yield place(sleep.router, p.adapter), ", ".join(
                f"{status} is set but {enable} was not" for status, enable in WAKES.items()
                if fields.get(status) and not before.get(enable)) or None


def run(kind, targets):
    """Returns what was checked and what is wrong."""
    results = []
    for function in RULES[kind]:
        found = [r for t in targets for r in function(t)]
        results.append({"rule": function.title, "section": function.section, "target": function.target,
                        "checked": len(found), "failed": sum(p is not None for _, p in found),
                        "problems": list(dict.fromkeys(f"{name}: {p}" for name, p in found if p is not None))})
    return results


def usb4_routers(nodes):
    """Returns versions of the routers that have USB4."""
    return {(n["domain"], n["route"]): int(str(n["usb4_version"]).split(".")[0]) for n in nodes
            if n["kind"] == "router" and n["usb4_version"]}


def compatible_routers(nodes):
    """Returns the routers that have a link in TBT3-compatible mode, or it is not known."""
    routes = {(n["domain"], n.get("id")): n["route"] for n in nodes}
    found = set()
    for n in nodes:
        if n.get("parent") and (not n["link"] or n["link"]["mode"] != "usb4"):
            found |= {(n["domain"], n["route"]), (n["domain"], routes.get((n["domain"], n["parent"])))}
    return found


def read(trace):
    return [Packet(e, trace["registers"]) for e in trace["entries"]]


def check_reset(trace, nodes, router, adapter, lanes):
    """Checks the port that was reset, lanes tells how many of them the link had."""
    packets, versions = read(trace), usb4_routers(nodes)
    # The tests reset only one port but somebody may have done something else at the same time.
    start = next((i for i, p in enumerate(packets) if p.type == WRITE and p.sent and p.router == router
                  and p.adapter == adapter and p.register("PORT_CS_19").get("Downstream Port Reset")), None)
    return run("reset", [] if start is None else [Reset(packets, start, versions, lanes)])


def check_sleep(trace, nodes):
    """Checks all the USB4 routers that were put to sleep, also by the runtime suspend."""
    return run("sleep", find_sleeps(read(trace), usb4_routers(nodes), compatible_routers(nodes)))


def add(total, results):
    """Adds results to what was found earlier with the same rules."""
    if not total:
        return results
    return [{**t, "checked": t["checked"] + r["checked"], "failed": t["failed"] + r["failed"],
             "problems": list(dict.fromkeys(t["problems"] + r["problems"]))} for t, r in zip(total, results)]
