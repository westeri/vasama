# SPDX-License-Identifier: MIT
"""What the rules are given, and how they are run."""

import re

RULES = []


class Missing(Exception):
    """The register is not there."""


class Rule:
    def __init__(self, function, target, section, severity, tbt3, when, lasting):
        self.function, self.target, self.section = function, target, section
        self.severity, self.tbt3, self.when = severity, tbt3, when
        self.lasting = lasting
        self.name = function.__name__
        self.title = (function.__doc__ or "").split("\n")[0].rstrip(".")
        self.reference = f"USB4 spec, section {section}"

    def run(self, router):
        """Returns how many targets were checked and how many of them failed, and the messages.

        Each message has numbers of the adapters it is about.
        """
        checked = failed = 0
        found = {}
        if router.version is None and not self.tbt3:
            return checked, failed, found
        for target in self.target.all(router):
            try:
                if self.when and not self.when(target):
                    continue
                messages = list(self.function(target))
            except Missing:
                # Not all the routers have all the registers.
                continue
            checked += 1
            failed += bool(messages)
            for message in messages:
                numbers = found.setdefault(message, [])
                if target.number is not None and target.number not in numbers:
                    numbers.append(target.number)
        return checked, failed, found


def rule(target, section, severity="warning", tbt3=False, when=None, lasting=False):
    """Adds the function to the rules.

    It is called with each target (Router, Adapter, Port, Link or Path) of each router, and yields a
    message for everything that is wrong. There must not be any if the router works as it should. If
    it reads a register that is not there it is not run for that target.

    The section is from the USB4 specification. Set tbt3 if this is the same in the TBT3 routers. If
    it is only for some of the targets, when tells if it is for the given one. First line of the
    docstring is what must be true, that is shown in the page.

    The routers are not read at the same time, so if something changes then they may not match for a
    moment. If the rule compares them, set lasting to report only what stays that way.
    """
    def add(function):
        RULES.append(Rule(function, target, section, severity, tbt3, when, lasting))
        return function
    return add


class Registers:
    """Fields of a register are read with target["ADP_CS_4"]["Lock"]."""

    def __init__(self, source):
        self.source = source

    def __getitem__(self, name):
        try:
            return self.source.register(name).fields()
        except (LookupError, OSError):
            raise Missing(name) from None

    def capabilities(self):
        """Returns IDs of the capabilities in the order they are."""
        return list(dict.fromkeys(r.cap_id for r in self.source.registers if r.cap_id))


class Router(Registers):
    name = "router"
    number = None

    def __init__(self, device):
        super().__init__(device)
        self.id = device.kernel_name
        self.domain, self.route = device.domain, device.route
        self.others = {}  # All the enumerated routers by domain and route
        self.is_host = device.route == 0
        # Major version, None if this is a TBT3 router.
        self.version = int(device.usb4_version.split(".")[0]) if device.usb4_version else None
        self.adapters = []
        try:
            self.is_readable = bool(device.registers)
            adapters = sorted(device.adapters, key=lambda a: a.number)
        except OSError:
            # The registers are not in the state.
            self.is_readable = False
            return
        for adapter in adapters:
            if adapter.kind != "Inactive":
                self.adapters.append(Adapter(self, adapter))
        # Lane 1 adapter is always right after the lane 0 adapter.
        previous = None
        for adapter in self.adapters:
            if not adapter.is_lane:
                continue
            if previous and previous.lane == 0 and previous.number + 1 == adapter.number:
                adapter.lane = 1
                previous.lane1 = adapter
            else:
                adapter.lane = 0
            previous = adapter

    @property
    def is_enumerated(self):
        try:
            return bool(self["ROUTER_CS_3"]["TopologyID Valid"])
        except Missing:
            return True

    @property
    def downstream_ports(self):
        return sum(a.lane == 0 for a in self.adapters) - (not self.is_host)

    @property
    def is_hub(self):
        return not self.is_host and self.downstream_ports > 0

    @property
    def depth(self):
        return (self.route.bit_length() + 7) // 8

    def adapter(self, number):
        return next((a for a in self.adapters if a.number == number), None)

    def other_end(self, number):
        """Returns adapter of the router that is connected to the given lane adapter.

        None if nothing is, or if it is another host.
        """
        if not self.is_host and number == self["ROUTER_CS_1"]["Upstream Adapter"]:
            shift = 8 * (self.depth - 1)
            other = self.others.get((self.domain, self.route & (1 << shift) - 1))
            return other and other.adapter(self.route >> shift & 0x3f)
        other = self.others.get((self.domain, self.route | number << 8 * self.depth))
        return other and other.adapter(other["ROUTER_CS_1"]["Upstream Adapter"])

    def find(self, kind):
        """Returns the adapters that have the kind in the beginning of the name."""
        return [a for a in self.adapters if a.kind.startswith(kind)]

    @staticmethod
    def all(router):
        yield router


def adapter_kind(name):
    """Returns the kind with the names that the rules use, they depend on the version of tbtools."""
    return re.sub("^USB 3 (Gen T )?", lambda m: f"USB3 {m[1] or 'Gen X '}", name)


class Adapter(Registers):
    """Adapter that is in use. In lane adapters the lane is 0 or 1, in others it is None."""

    name = "adapter"

    def __init__(self, router, adapter):
        super().__init__(adapter)
        self.router = router
        self.number = adapter.number
        self.kind = adapter_kind(adapter.kind)
        self.is_lane = adapter.is_lane0 or adapter.is_lane1
        self.is_host_interface = adapter.kind == "Host Interface"
        self.is_protocol = not self.is_lane and not self.is_host_interface
        self.lane = self.lane1 = None

    def paths(self):
        """Returns all the paths that start from here, also the ones that are not enabled."""
        found = {}
        try:
            registers = self.source.path_registers
        except OSError:
            return []
        for register in registers:
            if register.name:
                found.setdefault(register.offset // 2, {}).update(register.fields())
        # Both of the registers are needed.
        return [Path(self, hop, fields) for hop, fields in sorted(found.items())
                if "Valid" in fields and "Weight" in fields]

    @staticmethod
    def all(router):
        yield from router.adapters


class Port:
    """USB4 port, registers are the ones of the lane 0 adapter."""

    name = "port"

    def __init__(self, lane0):
        self.lane0, self.lane1 = lane0, lane0.lane1
        self.router, self.number = lane0.router, lane0.number
        # This is None if the link is not up.
        self.generation = lane0.source.link_generation

    def __getitem__(self, name):
        return self.lane0[name]

    @classmethod
    def all(cls, router):
        for adapter in router.adapters:
            if adapter.lane == 0:
                yield cls(adapter)


class Link(Port):
    """USB4 port that has the link up."""

    name = "link"

    @property
    def is_lane1_active(self):
        return bool(self.lane1 and self.lane1.source.link_generation)

    @classmethod
    def all(cls, router):
        yield from (port for port in super().all(router) if port.generation)


class Path:
    """Enabled path through the router. Fields of both registers are read with path["Valid"]."""

    name = "path"

    def __init__(self, adapter, hop, fields):
        self.adapter, self.router = adapter, adapter.router
        self.number, self.hop, self.fields = adapter.number, hop, fields

    def __getitem__(self, name):
        return self.fields[name]

    @property
    def is_dedicated(self):
        return bool(self["Ingress Flow Control Flag"] and not self.is_shared)

    @property
    def is_shared(self):
        return bool(self["Ingress Shared Buffering Enable Flag"])

    @staticmethod
    def all(router):
        for adapter in router.adapters:
            # The first one is for the control packets.
            yield from (p for p in adapter.paths() if p.hop and p["Valid"])
