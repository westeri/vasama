# SPDX-License-Identifier: MIT
"""What the rules are given, and how they are run."""

RULES = []


class Missing(Exception):
    """The register is not there."""


class Rule:
    def __init__(self, function, target, section, severity, tbt3):
        self.function, self.target = function, target
        self.reference = f"USB4 spec, section {section}"
        self.severity, self.tbt3 = severity, tbt3
        self.name = function.__name__

    def run(self, router):
        """Returns the messages, and numbers of the adapters each one is about."""
        found = {}
        if router.version is None and not self.tbt3:
            return found
        for target in self.target.all(router):
            try:
                for message in self.function(target):
                    numbers = found.setdefault(message, [])
                    if target.number is not None and target.number not in numbers:
                        numbers.append(target.number)
            except Missing:
                # Not all the routers have all the registers.
                continue
        return found


def rule(target, section, severity="warning", tbt3=False):
    """Adds the function to the rules.

    It is called with each target (Router, Adapter, Port, Link or Path) of each router, and yields a
    message for everything that is wrong. There must not be any if the router works as it should. If
    it reads a register that is not there it is not run for that target.

    The section is from the USB4 specification. Set tbt3 if this is the same in the TBT3 routers.
    """
    def add(function):
        RULES.append(Rule(function, target, section, severity, tbt3))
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
    number = None

    def __init__(self, device):
        super().__init__(device)
        self.route = device.route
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

    def find(self, kind):
        """Returns the adapters that have the kind in the beginning of the name."""
        return [a for a in self.adapters if a.kind.startswith(kind)]

    @staticmethod
    def all(router):
        yield router


class Adapter(Registers):
    """Adapter that is in use. In lane adapters the lane is 0 or 1, in others it is None."""

    def __init__(self, router, adapter):
        super().__init__(adapter)
        self.router = router
        self.number = adapter.number
        self.kind = adapter.kind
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

    @property
    def is_lane1_active(self):
        return bool(self.lane1 and self.lane1.source.link_generation)

    @classmethod
    def all(cls, router):
        yield from (port for port in super().all(router) if port.generation)


class Path:
    """Enabled path through the router. Fields of both registers are read with path["Valid"]."""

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
