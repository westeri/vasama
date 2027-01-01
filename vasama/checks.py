# SPDX-License-Identifier: MIT
"""Finds common problems in the saved states.

Each check is a function in CHECKS that gets the Input and returns the findings. There must not be
any if everything works. If it cannot be run it raises Skipped with the reason. Only the registers
and the control packets are used because messages of the driver can change any time. What the kernel
itself reports when something is badly wrong is always the same, kernel_findings() looks for that.
"""

import json
import re

from . import drom, history, spec, states

SEVERITIES = ("error", "warning", "note")
EVERYTHING = "Everything"  # Nothing could be checked

# Cable USB4 Support in PORT_CS_18. This was version of the cable in the older specs so it can be
# bigger too.
CABLE_SUPPORTS_USB4 = 0x10

# Bits of the supported and target speeds, and Gb/s of a single lane.
SPEEDS = {0x2: 40, 0x4: 20, 0x8: 10}
GENERATIONS = {2: 10, 3: 20, 4: 40}
SINGLE_LANE = 0x1
DUAL_LANE = 0x2

# If the link needs to be connected again after sleep the router takes longer than this to answer.
ANSWER_TIME = 2.5
# Lane initialization normally takes a lot less than this.
TRAINING_TIME = 0.5
STATE_TRAINING = 1

OLDER_TRACE = "Older part of the trace"
# First kernel that has the DROM in debugfs.
DROM_KERNEL = (6, 14)

# Inter-Domain Discovery Protocol, the others have their own rules.
DISCOVERY = (0x0ed738b6, 0xbb40ff42, 0xe290c297, 0x07ffb2c0)
# The other host may not be ready yet so it is normal that some of the requests are not answered.
MAX_UNANSWERED = 2
# The answer can still come after the trace if the request was sent this close to the end.
REQUEST_TIME = 2

# First lines of what the kernel reports. There can be something before these, like the name of the
# part that found it.
CRASHES = re.compile(
    r"\bBUG: |kernel BUG at |Kernel panic|\bOops: |Internal error: |general protection fault"
    r"|Unable to handle kernel |INFO: task .* blocked for more than |hard LOCKUP on cpu|rcu: INFO: .*detected .*stall")
# The stack can be broken when it is printed, that is not another problem.
WARNINGS = re.compile(r"^(WARNING: (?!kernel stack )|UBSAN: )")
# These tell where it was running, and that is different each time.
RUNNING = re.compile(r",? CPU#\d+: .*$|\bCPU: \d+ PID: \d+ (at )?")
# Many lines are printed about the same crash.
SAME_CRASH = 1

COMMAND_LINE = "Kernel command line: "
OFF = ("0", "n", "N", "f", "F", "off", "Off", "OFF")
# Options that change how the links and tunnels work, so results of the tests can be different because
# of these. None means any value.
OPTIONS = {
    "pcie_aspm": (("off",), "PCIe links do not use low power states"),
    "pcie_aspm.policy": (("performance",), "PCIe links do not use low power states"),
    "pcie_port_pm": (("off",), "PCIe ports are not suspended, so the routers may not be either"),
    "pcie_ports": (("compat",), "devices behind the PCIe tunnels can be plugged only before the boot"),
    "usbcore.autosuspend": (("-1",), "USB devices are not suspended, so the routers may not be either"),
    "intel_idle.max_cstate": (None, "the CPU does not use all of its low power states"),
    "processor.max_cstate": (None, "the CPU does not use all of its low power states"),
    "cpuidle.off": (("1",), "the CPU does not use low power states"),
    "idle": (("poll", "halt", "nomwait"), "the CPU does not use all of its low power states"),
    "intel_iommu": (("off",), "devices behind the PCIe tunnels can access all of the memory"),
    "amd_iommu": (("off",), "devices behind the PCIe tunnels can access all of the memory"),
    "iommu": (("off",), "devices behind the PCIe tunnels can access all of the memory"),
    "thunderbolt.clx": (OFF, "USB4 links do not use low power states"),
    "thunderbolt.host_reset": (OFF, "tunnels that the firmware created are not removed when the driver starts"),
    "thunderbolt.xdomain": (OFF, "links to other hosts are not used"),
    "thunderbolt.bw_alloc_mode": (OFF, "DisplayPort bandwidth allocation is not used"),
    "thunderbolt.alpm": (OFF, "low power states of DisplayPort are not used"),
    "thunderbolt.asym_threshold": (None, "links become asymmetric at a different bandwidth"),
    "thunderbolt.dma_credits": (None, "links between the hosts can be slower or faster"),
}


class Skipped(Exception):
    """The check could not be run."""


class Input:
    def __init__(self, state, settled=True):
        self.state, self.settled = state, settled
        self.routers = {(d.domain, d.route): d for d in state.find_devices() if d.is_router}
        self.entries = state.trace()
        self.rules = None  # What was checked by check_spec()

    def trace(self):
        if self.entries is None:
            raise Skipped("no trace")
        if not self.entries:
            raise Skipped("the trace is empty")
        return self.entries


def finding(severity, message, domain, route, adapter=None, retimer=None, timestamp=None,
            reference=None):
    return {
        "severity": severity, "message": message, "domain": domain, "route": route,
        "adapter": adapter, "retimer": retimer, "timestamp": timestamp, "reference": reference,
        "drom": None,  # Offset of the entry if it is about the DROM
        "link_to": None,  # Route of the router at the other end if it is about the link
    }


def register(adapter, name):
    """Returns fields of the register, None if it is not there."""
    try:
        return adapter.register(name).fields()
    except LookupError:
        return None


class Link:
    """Link between two routers."""

    def __init__(self, parent, device, down, up):
        self.parent, self.device, self.down, self.up = parent, device, down, up
        self.port = register(down, "PORT_CS_18")
        self.is_tbt3 = bool(self.port and self.port["TBT3-Compatible Mode"])

    def lane1(self):
        """Returns lane 1 adapter of both ends."""
        found = []
        for router, adapter in (self.parent, self.down), (self.device, self.up):
            try:
                other = router.adapter(adapter.number + 1)
            except LookupError:
                continue
            if other.is_lane1:
                found.append(other)
        return found

    def active(self):
        """Returns adapter that has the current speed and width, None if the link is not up.

        These are the same in all the adapters of the link but valid only when the adapter is
        active. It is not when the lane is just leaving a low power state.
        """
        return next((a for a in (self.down, self.up, *self.lane1()) if a.link_generation), None)

    def is_known(self):
        try:
            return self.active() is not None
        except OSError:
            return False

    def finding(self, severity, message, reference=None):
        return {**finding(severity, message, self.parent.domain, self.parent.route, self.down.number,
                          reference=reference), "link_to": self.device.route}


def links(routers):
    for (domain, _), device in routers.items():
        parent = routers.get((domain, device.parent_route))
        if parent is None:
            continue
        try:
            down = next((a for a in parent.adapters if a.downstream_route == device.route), None)
            up = next((a for a in device.adapters if a.is_upstream and a.is_lane0), None)
        except OSError:
            # The registers are not in the state.
            continue
        if down and up:
            yield Link(parent, device, down, up)


def check_mode(data):
    """The mode is selected before the link comes up.

    If the cable does not support USB4 the link is in TBT3-Compatible mode even if there is a USB4
    router in both ends. What the router knows about the cable comes from USB PD so it is not
    always about the cable.
    """
    for link in links(data.routers):
        # This is how it works with the older routers.
        if not link.is_tbt3 or not link.parent.usb4_version or not link.device.usb4_version:
            continue
        supported = link.port["Cable USB4 Support"] >= CABLE_SUPPORTS_USB4
        yield link.finding(
            "warning",
            f"Link to USB4 router {link.device.route:x} is in TBT3-Compatible mode, according to"
            f" the router the cable {'supports' if supported else 'does not support'} USB4",
            "USB4 spec, section 13.2.1.4")


def highest(speeds):
    return max((speed for bit, speed in SPEEDS.items() if speeds & bit), default=0)


def cable_speed(link):
    """Returns the highest speed the cable supports, None if the router above does not know it."""
    # The fields are always zero in the older routers.
    if not link.port or not link.parent.usb4_version or int(link.parent.usb4_version.split(".")[0]) < 2:
        return None
    if link.port["Cable Gen 4 Support"]:
        return 40
    return 20 if link.port["Cable Gen 3 Support"] else 10


def check_speed(data):
    for link in links(data.routers):
        active = link.active()
        ends = [(register(a, "LANE_ADP_CS_0"), register(a, "LANE_ADP_CS_1"))
                for a in (link.down, link.up)]
        if active is None or not all(supported and lane for supported, lane in ends):
            continue
        current = GENERATIONS[active.link_generation]
        supported = min(highest(s["Supported Link Speeds"]) for s, _ in ends)
        if link.is_tbt3:
            # There is no Gen 4 in this mode, and the mode is reported already.
            supported = min(supported, 20)
        if current >= supported:
            continue

        severity, reason = "warning", ""
        cable = cable_speed(link)
        if current >= min(highest(lane["Target Link Speed"]) for _, lane in ends):
            severity, reason = "note", ", the target link speed is limited"
        elif cable is not None and current >= cable:
            severity, reason = "note", ", according to the router the cable does not support more"
        yield link.finding(
            severity,
            f"Link to router {link.device.route:x} runs at {current} Gb/s but both ends support"
            f" {supported} Gb/s{reason}")


def check_width(data):
    for link in links(data.routers):
        active = link.active()
        supported = [register(a, "LANE_ADP_CS_0") for a in (link.down, link.up)]
        if (active is None
                or register(active, "LANE_ADP_CS_1")["Negotiated Link Width"] != SINGLE_LANE
                or not all(s and s["Supported Link Widths"] & DUAL_LANE for s in supported)):
            continue

        lane1 = link.lane1()
        if any((register(a, "LANE_ADP_CS_1") or {}).get("Lane Disable") for a in lane1):
            severity, reason = "note", "lane 1 is disabled"
        elif not link.port or not link.port["Bonding Enabled"]:
            # There are single lane devices that have support for two lanes in LANE_ADP_CS_0. This
            # tells what the ends agreed when the link came up.
            continue
        elif any(a.state == "CLd" for a in lane1):
            severity, reason = "warning", "lane 1 is not up"
        else:
            severity, reason = "warning", "the lanes are not bonded"
        yield link.finding(
            severity,
            f"Link to router {link.device.route:x} uses one lane but both ends support two, {reason}")


def check_operations(data):
    """A port or router operation must complete, even if it is not supported."""
    data.trace()
    # Earlier versions of tbtools do not have this.
    if not hasattr(data.state, "port_operations"):
        raise Skipped("tbtools is too old")
    # The driver typically tries these again every time so do not repeat the same thing.
    found = {}
    for o in data.state.port_operations():
        if o.status == "timed out":
            name = f"{o.name} of the link partner" if o.target == "link partner" else o.name
            reference = ("USB4 spec, section 8.3.2" if o.retimer is None
                         else "USB4 Re-Timer spec, chapter 5")
            found.setdefault((o.domain, o.route, o.adapter, o.retimer, name, reference), []).append(o)
    for o in data.state.router_operations():
        if o.status == "timed out":
            key = o.domain, o.route, None, None, o.name, "USB4 spec, section 8.3.1"
            found.setdefault(key, []).append(o)

    for (domain, route, adapter, retimer, name, reference), operations in found.items():
        first = operations[0]
        message = f"{name} did not complete in {(first.ended - first.started) * 1000:.3f} ms"
        if len(operations) > 1:
            message += f", happened {len(operations)} times"
        yield finding("error", message, domain, route, adapter, retimer, first.started, reference)


class Sleeping:
    """Router that must be there after the sleep."""

    def __init__(self, parent, adapter, child, wakes_on_disconnect):
        self.parent, self.adapter, self.child = parent, adapter, child
        self.wakes_on_disconnect = wakes_on_disconnect
        # When the parent answered the first time after the sleep, and the child after that.
        self.awake = self.answered = None
        # First and last time when the lane was seen training before the child answered.
        self.training = None
        self.is_disconnected = None
        # When the parent entered sleep again.
        self.ended = None

    def finding(self, end):
        if self.awake is None:
            return None
        until = next(t for t in (self.answered, self.ended, end) if t is not None)
        if until - self.awake < ANSWER_TIME:
            return None

        if self.training and self.training[1] - self.training[0] >= TRAINING_TIME:
            severity, reason = "warning", "the link did not finish training"
        elif self.is_disconnected:
            severity, reason = "note", "it was disconnected during the sleep"
        elif self.wakes_on_disconnect and self.is_disconnected is False:
            severity, reason = "warning", "there was no disconnect"
        else:
            severity, reason = "note", "this is normal if it was unplugged"
        when = ("did not come back" if self.answered is None else
                f"came back {(self.answered - self.awake) * 1000:.3f} ms after the wake up")
        domain, route = self.parent
        return finding(severity, f"Router {self.child[1]:x} was lost in sleep and {when}, {reason}",
                       domain, route, self.adapter, timestamp=self.awake,
                       reference="USB4 spec, section 4.5")


def child_route(route, adapter):
    # One byte for each hop.
    return route | adapter << (route.bit_length() + 7) // 8 * 8


class Sleeps:
    def __init__(self):
        self.seen = set()
        self.ports = {}
        # The ones that can still get more details are not in the ended ones.
        self.sleeping, self.ended = [], []

    def enter_sleep(self, router, timestamp):
        for s in self.sleeping:
            if s.parent == router:
                s.ended = timestamp
                self.ended.append(s)
        self.sleeping = [s for s in self.sleeping if s.parent != router]

        for (parent, adapter), port in self.ports.items():
            # The upstream port does not have any because there is never such a route.
            child = router[0], child_route(router[1], adapter)
            if parent == router and port["USB4 Port is Configured"] and child in self.seen:
                self.sleeping.append(
                    Sleeping(router, adapter, child, bool(port["Enable Wake on Disconnect"])))

    def answer(self, router, timestamp):
        self.seen.add(router)
        for s in self.sleeping:
            if s.parent == router and s.awake is None:
                s.awake = timestamp
            if s.child == router and s.awake is not None and s.answered is None:
                s.answered = timestamp

    def read(self, router, adapter, name, fields, timestamp):
        for s in self.sleeping:
            if (s.parent, s.adapter) != (router, adapter) or s.awake is None:
                continue
            if name == "PORT_CS_18":
                # This stays until the next sleep.
                s.is_disconnected = bool(fields["Wake on Disconnect Status"])
            elif (name == "LANE_ADP_CS_1" and s.answered is None
                    and fields["Adapter State"] == STATE_TRAINING):
                s.training = (s.training[0] if s.training else timestamp), timestamp


def registers(entry, router):
    try:
        return entry.registers(router)
    except (OSError, ValueError):
        # The adapter is not in the state.
        return entry.registers()


def check_sleep(data):
    """A router behind a configured USB4 port must survive the sleep.

    It must also answer soon after the router above it has woken up.
    """
    entries = data.trace()
    if not any(register(a, "PORT_CS_19") for r in data.routers.values() for a in r.adapters):
        raise Skipped("no USB4 ports in the state")

    sleeps = Sleeps()
    for entry in entries:
        if entry.dropped or entry.pdf not in ("Read Response", "Write Request"):
            continue
        is_read = entry.pdf == "Read Response"
        router = entry.domain, entry.route
        found = [(r.name, r) for r in registers(entry, data.routers.get(router)) if r.name]

        # The driver polls ROUTER_CS_6 until the router is ready to sleep.
        if is_read and all(name != "ROUTER_CS_6" for name, _ in found):
            sleeps.answer(router, entry.timestamp)
        for name, r in found:
            if name == "ROUTER_CS_5" and not is_read and r["Enter Sleep"]:
                sleeps.enter_sleep(router, entry.timestamp)
            elif name in ("PORT_CS_18", "PORT_CS_19", "LANE_ADP_CS_1"):
                fields = r.fields()
                if name == "PORT_CS_19":
                    sleeps.ports[router, entry.adapter] = fields
                if is_read:
                    sleeps.read(router, entry.adapter, name, fields, entry.timestamp)

    end = entries[-1].timestamp
    return [f for f in (s.finding(end) for s in sleeps.ended + sleeps.sleeping) if f]


def kernel_version(state):
    found = re.match(r"(\d+)\.(\d+)", state.kernel or "")
    return tuple(map(int, found.groups())) if found else (0, 0)


def is_answering(router):
    """If the registers could not be read either, there is something else wrong."""
    try:
        return bool(router.registers)
    except OSError:
        return False


def check_drom(data):
    for (domain, route), router in data.routers.items():
        try:
            found = drom.problems(router)
        except OSError:
            # It is optional for host routers. The older drivers do not show it.
            if (router.usb4_version and not router.is_host_router and is_answering(router)
                    and kernel_version(data.state) >= DROM_KERNEL):
                yield finding("warning", "The driver could not read the DROM but it is mandatory for USB4 devices",
                              domain, route)
            continue
        for severity, message, adapter, offset in found:
            yield {**finding(severity, f"DROM is not right: {message}", domain, route, adapter), "drom": offset}


def read_droms(data):
    """Returns what the DROM of each router tells about the adapters, the page shows these."""
    found = {}
    for (domain, route), router in data.routers.items():
        try:
            found[f"{domain}-{route:x}"] = drom.describe(router)
        except OSError:
            pass
    return found


class Request:
    """Inter-domain request that this host has sent."""

    def __init__(self, sequence, sent):
        self.sequence, self.sent = sequence, sent
        self.done = False
        self.dropped = None  # Sequence number of the answer that the driver did not accept


def discovery_requests(entries):
    """Returns the requests by the domain, route and name, and routes with wrong sequence numbers."""
    requests, wrong = {}, {}
    for entry in entries:
        if entry.pdf not in ("Inter-Domain Request", "Inter-Domain Response"):
            continue
        fields = entry.fields
        if tuple(f.value for f in fields[3:7]) != DISCOVERY or len(fields) < 8:
            continue
        message = fields[7].value_name("Packet Type") or ""
        sequence = fields[2].fields().get("SN")
        # Properties Changed Notification is a request too.
        name, _, kind = message.rpartition(" ")
        key = entry.domain, entry.route, name
        if entry.function == "tb_tx" and entry.pdf == "Inter-Domain Request":
            requests.setdefault(key, []).append(Request(sequence, entry.timestamp))
        elif entry.function == "tb_rx" and entry.pdf == "Inter-Domain Response":
            if name == "Error":
                # Can be for any of them.
                pending = [r[-1] for k, r in requests.items() if k[:2] == key[:2] and not r[-1].done]
                request = max(pending, key=lambda r: r.sent, default=None)
            else:
                request = requests.get(key, [None])[-1]
            if request is None or request.done:
                continue
            if sequence != request.sequence:
                wrong.setdefault(key[:2], []).append(entry.timestamp)
            if entry.dropped:
                request.dropped = sequence
            else:
                request.done = True
    return requests, wrong


def check_inter_domain(data):
    """The other host must answer, and the driver must accept the answers."""
    entries = data.trace()
    requests, wrong = discovery_requests(entries)
    end = entries[-1].timestamp

    def port(route):
        """Returns route of the router that the other host is connected to, and the port."""
        shift = max(0, (route.bit_length() - 1) // 8 * 8)
        return route & ~(0xff << shift), route >> shift

    for (domain, route, name), sent in requests.items():
        failed = []
        for request in [r for r in sent if r.done or r.dropped is not None or end - r.sent > REQUEST_TIME]:
            # The last ones tell if it works now.
            failed = [] if request.done else [*failed, request]
        if len(failed) <= MAX_UNANSWERED:
            continue
        dropped = [r for r in failed if r.dropped is not None]
        what = f"{name} was sent {len(failed)} times to the other host"
        if not dropped:
            message = f"{what} but there was no answer"
        else:
            message = f"{what} but the driver dropped {'all' if len(dropped) == len(failed) else len(dropped)} of the answers"
            if all(r.dropped != r.sequence for r in dropped):
                message += ", they have a wrong sequence number"
        yield finding("error", message, domain, *port(route), timestamp=failed[0].sent)
    for (domain, route), times in wrong.items():
        # The answer can also be late.
        if len(times) > MAX_UNANSWERED:
            yield finding("note", "The other host does not copy sequence numbers of the requests to the answers",
                          domain, *port(route), timestamp=times[0],
                          reference="USB4 Inter-Domain Service spec, table 2-1")


def check_spec(data):
    """The rules are in their own files, see spec/__init__.py."""
    failures, data.rules = spec.check(data.routers.values(), data.settled)
    for severity, message, device, adapter, reference in failures:
        yield finding(severity, message, device.domain, device.route, adapter, reference=reference)


CHECKS = {
    "USB4 links that are not in USB4 mode": check_mode,
    "Links that are slower than they could be": check_speed,
    "Links that use only one lane": check_width,
    "Operations that do not complete": check_operations,
    "Routers that are lost in sleep": check_sleep,
    "Requests that the other host does not answer": check_inter_domain,
    "Contents of the DROM": check_drom,
    "Registers that are against the USB4 specification": check_spec,
}


# These are about what happened during the trace, the rest about how the host is now.
OF_TRACE = {title for title, check in CHECKS.items() if check in (check_operations, check_sleep, check_inter_domain)}
OF_TRACE.add(OLDER_TRACE)


def problem_changes(known, result, nodes):
    """Returns events of the problems that were found or are gone, and the new ones that are errors.

    Known has the ones that were there before, see Database.open_problems(). They are not gone if it
    was not possible to check that, or if the device is not there any more.
    """
    titles = {n["id"]: f"Problem in {history.title(n)}" for n in nodes}
    found = {}
    for f in result["findings"]:
        node = f["node"] if f["link_to"] is None else f"{f['domain']}-{f['link_to']:x}"
        if f["timestamp"] is not None or node not in titles:
            continue
        place = f" adapter {f['adapter']}" if f["link_to"] is None and f["adapter"] is not None else ""
        found[titles[node] + place, f["message"]] = f["severity"]
    new = [key for key in found if key not in known]
    gone = []
    if all(s["check"] in OF_TRACE for s in result["skipped"]):
        checked = [titles[n] for n in result["readable"] if n in titles]
        gone = [key for key in known if key not in found
                and any(key[0] == title or key[0].startswith(f"{title} adapter ") for title in checked)]
    return ([("gone", *key) for key in gone] + [("found", *key) for key in new],
            [key for key in new if found[key] == "error"])


def is_crash(text):
    """Does the kernel report with this that something is badly wrong."""
    return bool(WARNINGS.search(text) or CRASHES.search(text))


def kernel_findings(name, messages):
    """Returns crashes and warnings in the kernel log, the last one first.

    The same ones are there only once with the time of the last one.
    """
    found = {}
    crashed = None
    for m in messages:
        text = m["text"].strip()
        is_error = CRASHES.search(text) is not None
        if not is_error and not WARNINGS.search(text):
            continue
        if is_error:
            is_same = crashed is not None and 0 <= m["timestamp"] - crashed < SAME_CRASH
            crashed = m["timestamp"]
            if is_same:
                continue
        # Addresses are different each time too.
        text = RUNNING.sub("", text)
        key = re.sub(r"\b(0x)?[0-9a-f]{8,}\b", "", text)
        # The same hang is reported many times and it only gets longer.
        key = re.sub(r"\b(stuck for|for more than) \d+", r"\1", key)
        if key not in found:
            found[key] = {**finding("error" if is_error else "warning", text, None, None),
                          "host": name, "node": None, "count": 0,
                          "first": {"time": m["time"], "timestamp": m["timestamp"]}}
        # Added again so that these are in the order of the last ones.
        same = found.pop(key)
        found[key] = {**same, "message": text, "time": m["time"], "timestamp": m["timestamp"], "count": same["count"] + 1}
    return list(reversed(found.values()))


def option_findings(name, messages):
    """Returns options in the kernel command line that can change results of the tests."""
    line = next((m for m in messages if m["text"].startswith(COMMAND_LINE)), None)
    if not line:
        return []
    used = {}
    for word in line["text"].removeprefix(COMMAND_LINE).split():
        if word == "--":  # The rest are for init
            break
        option, _, value = word.partition("=")
        # The last one is used if there are many.
        used[option.replace("-", "_")] = word, value.strip('"')
    return [{**finding("note", f"{word} is in the kernel command line, {OPTIONS[option][1]}", None, None,
                       timestamp=line["timestamp"]), "host": name, "node": None, "time": line["time"]}
            for option, (word, value) in used.items()
            if option in OPTIONS and (OPTIONS[option][0] is None or value in OPTIONS[option][0])]


def add_kernel(result, messages):
    """Returns the result with what is found from the kernel log."""
    # These are first because nothing else can be trusted after a crash.
    return {**result, "findings": kernel_findings(result["host"], messages) + option_findings(result["host"], messages)
            + result["findings"]}


def lost_entries(state):
    """Returns how many entries did not fit to the trace buffer."""
    counts = re.search(r"entries-in-buffer/entries-written: (\d+)/(\d+)", state.to_json())
    return int(counts[2]) - int(counts[1]) if counts else 0


def nothing(name, reason):
    """Returns the same as from_state() when there is nothing to check."""
    return {"host": name, "findings": [], "rules": None, "drom": {}, "readable": [],
            "skipped": [{"check": EVERYTHING, "reason": reason}]}


def has_trace(contents):
    return bool(json.loads(contents).get("trace"))


def from_contents(name, contents, trace=None, settled=True):
    """Same as from_state() but from contents of a saved state.

    The trace is used instead of the one in the state. It has the raw contents, and time of the last
    packet because it can use another clock. If it is empty there is no trace.
    """
    try:
        import tbtools
    except ImportError:
        return nothing(name, "the collector needs the Python module of tbtools for this")
    if trace is not None:
        raw, last = trace
        contents = json.dumps({**json.loads(contents), "trace": raw.decode().splitlines() if raw else None})
    else:
        contents, last = contents.decode(), None
    with states.parsing():
        return from_state(name, tbtools.State.parse(contents), last, settled)


def from_state(name, state, last=None, settled=True):
    """Returns what was found, and what could not be checked.

    Settled tells that nothing changed right after the state was read.
    """
    data = Input(state, settled)
    findings, skipped = [], []
    lost = lost_entries(state) if data.entries else 0
    if lost:
        skipped.append({"check": OLDER_TRACE, "reason": f"{lost} entries were overwritten"})
    for title, check in CHECKS.items():
        try:
            findings += check(data)
        except (OSError, Skipped) as err:
            skipped.append({"check": title, "reason": str(err)})

    start = state.boot_time or 0
    if last is not None and data.entries:
        start = last - data.entries[-1].timestamp
    for f in findings:
        f["host"] = name
        f["node"] = f"{f['domain']}-{f['route']:x}"
        f["time"] = None if f["timestamp"] is None else round(start + f["timestamp"], 6)
    findings.sort(key=lambda f: (f["timestamp"] or 0, SEVERITIES.index(f["severity"])))
    # Speed and width of these could not be checked.
    unknown = {(k.device.domain, k.device.route) for k in links(data.routers) if not k.is_known()}
    return {"host": name, "findings": findings, "skipped": skipped, "rules": data.rules, "drom": read_droms(data),
            "readable": [f"{domain}-{route:x}" for (domain, route), router in data.routers.items()
                         if is_answering(router) and (domain, route) not in unknown]}
