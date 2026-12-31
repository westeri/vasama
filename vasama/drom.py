# SPDX-License-Identifier: MIT
"""Checks contents of the router DROM against the USB4 DROM specification.

Older routers were made before the specification so only what the driver uses is checked for them.
MST Upstream of the DPTX ranking is not checked because it can be a number of the connector too. Types
that are not known are fine because there can be new ones.

To add a new entry add it to ENTRIES with the name it has in tbtools. This is enough for the length and
the reserved bits. To check the values add a method with the same name to the Checker.
"""

# What the entry is called, its length and the reserved bits after the first two bytes. The length is
# None if it is not always the same.
ENTRIES = {
    "UnusedAdapter": ("unused adapter", 2, ""),
    "DisplayPortAdapter": ("DP adapter", 5, "ffff80"),
    "LaneAdapter": ("lane adapter", 8, "6fc0ffffffff"),
    "PcieUpAdapter": ("PCIe upstream adapter", 11, "00ffffffffffffffff"),
    "PcieDownAdapter": ("PCIe downstream adapter", 3, "00"),
    "AsciiVendorName": ("ASCII vendor name", None, ""),
    "AsciiModelName": ("ASCII model name", None, ""),
    "Tmu": ("TMU minimum requested mode", 3, "f0"),
    "ProductDescriptor": ("product descriptor", 15, ""),
    "SerialNumber": ("serial number", None, ""),
    "Usb3PortMapping": ("USB port mapping", None, "f00040"),
    "Utf16VendorName": ("UTF16 vendor name", None, ""),
    "Utf16ModelName": ("UTF16 model name", None, ""),
    "SingleDataPath": ("preferred single data path", 3, "fc"),
    "DptxRanking": ("DPTX ranking", None, "c000c0"),
    "EmbeddedLink": ("embedded link", 3, "c0"),
}
MANDATORY = ("AsciiVendorName", "AsciiModelName", "Tmu", "ProductDescriptor")
ONLY_ONE = (*MANDATORY, "SerialNumber", "Usb3PortMapping", "SingleDataPath")
GENERIC_RESERVED = 1 << 6
TBT3_VERSIONS = (1, 2)
# These are only in the TBT3-compatible DROM, and there each of these adapters has one.
TBT3_ONLY = {"LaneAdapter": "Lane", "PcieUpAdapter": "PCIe Up", "PcieDownAdapter": "PCIe Down"}


def is_bcd(value):
    return all(digit in "0123456789" for digit in f"{value:x}")


def word(data, offset):
    return int.from_bytes(data[offset:offset + 2], "little")


class Checker:
    """Problems are severity, message, number of the adapter and offset of the entry."""

    def __init__(self, router, drom):
        self.router, self.drom = router, drom
        self.entries = drom.entries()
        self.adapters = {a.number: a for a in router.adapters}
        self.unused = {e.fields()["adapter_num"] for e in self.entries if e.kind == "UnusedAdapter"}
        self.found = []
        self.offset = 0  # Of the entry that is checked, the header is the first one

    def problem(self, message, adapter=None, severity="warning"):
        self.found.append((severity, message, adapter if adapter in self.adapters else None, self.offset))

    def is_kind(self, number, *kinds):
        # Without the adapters there is nothing to compare to.
        return not self.adapters or number in self.adapters and self.adapters[number].kind in kinds

    def check(self):
        if not self.drom.is_crc32_valid:
            # Any of the rest can be wrong because of this.
            self.problem("CRC32 of the contents does not match")
            return self.found
        if self.drom.is_tb3_compatible and not self.drom.is_crc8_valid:
            self.problem("CRC8 of the UUID does not match")
        is_usb4 = self.router.usb4_version is not None
        if is_usb4:
            self.header()
        elif self.router.generation == 3 and self.drom.version not in TBT3_VERSIONS:
            self.problem(f"version is {self.drom.version} but it is 1 or 2 in TBT3 products")
        for entry in self.entries:
            self.offset = entry.offset
            if entry.kind == "Unknown":
                self.problem(f"entry at {entry.offset:#x} is not valid")
            elif entry.is_adapter:
                self.adapter(entry)
            if is_usb4 and entry.kind in ENTRIES:
                self.entry(entry)
        self.offset = 0
        if is_usb4:
            self.all_entries()
        return self.found

    def adapter(self, entry):
        """The driver uses adapters and lanes from the DROM.

        Type of the adapter is not in the entry, tbtools gets it from the registers. This means there
        is no need to compare those.
        """
        fields = entry.fields()
        if entry.kind == "UnusedAdapter":
            return
        number = fields["adapter_num"]
        if self.adapters and (number not in self.adapters or self.is_kind(number, "Inactive")):
            self.problem(f"it has adapter {number} but the router does not", number)
        for valid, name, text in (
            ("dual_lane_adapter", "dual_lane_adapter_num", "the other lane"),
            ("preference_valid", "preferred_lane_adapter_num", "the preferred lane"),
        ):
            other = fields.get(name)
            if fields.get(valid) and not self.is_kind(other, "Lane"):
                self.problem(f"{text} of adapter {number} is {other} but that is not a lane adapter", number)

    def header(self):
        header = self.drom.header
        if self.drom.version not in (*TBT3_VERSIONS, 3):
            self.problem(f"version is {self.drom.version} but it is 3, or 1 or 2 if the product is TBT3-compatible")
        if header[15] & 0xf0 or not self.drom.is_tb3_compatible and any(header[:9]):
            self.problem("reserved bits of the header are not zero", severity="note")
        if not self.drom.is_tb3_compatible:
            # There is no other way to know that the product supports this.
            up = next((a for a in self.adapters.values() if a.is_lane0 and a.is_upstream), None)
            try:
                is_tbt3 = up and up.register("PORT_CS_18")["TBT3-Compatible Mode"]
            except LookupError:
                return
            if is_tbt3:
                self.problem(f"version is {self.drom.version} but it is 1 or 2 in TBT3-compatible products and the link is TBT3")
        else:
            try:
                high, low = (self.router.register(f"ROUTER_CS_{i}").value for i in (7, 8))
            except LookupError:
                return
            if self.drom.uuid != high << 32 | low:
                self.problem(f"UUID is {self.drom.uuid:#018x} but the router has {high << 32 | low:#018x}")

    def entry(self, entry):
        """Checks one entry that is in the specification."""
        name, length, reserved = ENTRIES[entry.kind]
        data = entry.bytes
        name = f"{name} entry at {entry.offset:#x}"
        if entry.kind == "DptxRanking":
            length = 5 + (data[3] & 0xf)
        elif entry.kind == "Usb3PortMapping":
            length = len(data) - (len(data) - 2) % 3
            reserved *= length // 3
        if length and len(data) != length:
            self.problem(f"{name} has {len(data)} bytes but it should have {length}")
        if any(a & b for a, b in zip(data[2:], bytes.fromhex(reserved))) \
                or not entry.is_adapter and data[1] & GENERIC_RESERVED:
            self.problem(f"reserved bits of the {name} are not zero", severity="note")
        check = getattr(self, entry.kind, None)
        if check:
            check(name, data, entry.fields())

    def not_unused(self, name, number):
        if number in self.unused:
            self.problem(f"{name} is for adapter {number} but that is marked as unused", number)

    def LaneAdapter(self, name, data, fields):
        number, other = fields["adapter_num"], fields["dual_lane_adapter_num"]
        adapter = self.adapters.get(number)
        if not adapter:
            return
        lane = 0 if adapter.is_lane0 else 1
        if fields["lane_1_adapter"] != bool(lane):
            self.problem(f"adapter {number} is lane {1 - lane} but in the router it is lane {lane}", number)
        if not fields["dual_lane_adapter"]:
            self.problem(f"adapter {number} is not dual-lane capable", number)
        # Both lanes are always next to each other.
        elif self.is_kind(other, "Lane") and other != number + (-1 if lane else 1):
            self.problem(f"the other lane of adapter {number} is {other} but that is not in the same USB4 port", number)

    def name(self, name, data, fields):
        if not fields["value"] or not fields["value"].isascii():
            self.problem(f"{name} is {'not ASCII' if fields['value'] else 'empty'}")

    AsciiVendorName = AsciiModelName = name

    def Tmu(self, name, data, fields):
        mode, rate = data[2] & 0x3, data[2] >> 2 & 0x3
        if mode == 3:
            self.problem(f"TMU mode of the {name} is reserved")
        elif mode and rate not in (1, 2):
            self.problem(f"TMU refresh rate of the {name} is reserved")

    def ProductDescriptor(self, name, data, fields):
        for offset, text in (2, "bcdUSBSpec"), (8, "bcdProductFWRevision"):
            if not is_bcd(word(data, offset)):
                self.problem(f"{text} of the {name} is {word(data, offset):04x} but that is not binary-coded decimal")

    def SingleDataPath(self, name, data, fields):
        if data[2] & 0x3 > 1:
            self.problem(f"value of the {name} is reserved")

    def Usb3PortMapping(self, name, data, fields):
        ports, adapters, controllers = set(), set(), set()
        for i in range(2, len(data) - 2, 3):
            port, number = data[i] & 0xf, data[i + 2] & 0x3f
            controller = data[i + 1] >> 5 & 0x3
            controllers.add(controller)
            if (controller, port) in ports:
                self.problem(f"{name} has USB3 port {port} many times")
            ports.add((controller, port))
            if not data[i + 2] & 0x80:  # Not connected to an adapter
                continue
            adapter = self.adapters.get(number)
            if self.adapters and not (adapter and adapter.kind.startswith("USB") and adapter.kind.endswith("Down")):
                self.problem(f"USB3 port {port} is connected to adapter {number} but that is not a USB3 downstream adapter",
                             number)
            elif number in adapters:
                self.problem(f"{name} has adapter {number} many times", number)
            adapters.add(number)
            self.not_unused(name, number)
        if not self.router.is_host_router:
            if controllers - {0}:
                self.problem(f"xHCI index of the {name} is not zero but this is not a host router")
        elif controllers != set(range(len(controllers))):
            self.problem(f"xHCI indexes of the {name} do not start from zero or some are missing")

    def DptxRanking(self, name, data, fields):
        number = fields["adapter_num"]
        if not self.is_kind(number, "DisplayPort IN"):
            self.problem(f"it has DPTX ranking for adapter {number} but that is not a DisplayPort IN adapter", number)
        self.not_unused(name, number)
        if not data[3] & 0xf:
            self.problem(f"{name} does not have any ranking records", number)
        types = [record & 0x1f for record in data[5:5 + (data[3] & 0xf)]]
        if any(t > 1 for t in types):
            self.problem(f"{name} has a reserved rank type", number)
        if len(set(types)) != len(types):
            self.problem(f"{name} has the same rank type many times", number)

    def EmbeddedLink(self, name, data, fields):
        number = fields["value"]
        adapter = self.adapters.get(number)
        if self.adapters and not (adapter and adapter.is_lane0):
            self.problem(f"it has embedded link for adapter {number} but that is not a lane 0 adapter", number)
        elif adapter and adapter.is_upstream:
            self.problem(f"it has embedded link for adapter {number} but that is upstream", number)
        self.not_unused(name, number)

    def all_entries(self):
        """Checks that nothing is missing or there more than once."""
        seen = set()
        for entry in self.entries:
            fields, number = entry.fields(), None
            if entry.is_adapter:
                number = fields["adapter_num"]
                key, text = ("adapter", number), f"adapter {number}"
            elif entry.kind in ("DptxRanking", "EmbeddedLink"):
                number = fields["adapter_num" if entry.kind == "DptxRanking" else "value"]
                key, text = (entry.kind, number), f"{ENTRIES[entry.kind][0]} for adapter {number}"
            elif entry.kind in ("Utf16VendorName", "Utf16ModelName"):
                language = word(entry.bytes, 2)
                key, text = (entry.kind, language), f"{ENTRIES[entry.kind][0]} for language {language:#06x}"
            elif entry.kind in ONLY_ONE:
                key, text = (entry.kind, None), f"{ENTRIES[entry.kind][0]} entry"
            else:
                continue
            if key in seen:
                self.offset = entry.offset
                self.problem(f"it has {text} many times", number)
            seen.add(key)

        self.offset = 0
        if any(e.kind == "Unknown" for e in self.entries):
            return  # That can be the missing one
        for kind in MANDATORY:
            if (kind, None) not in seen:
                self.problem(f"{ENTRIES[kind][0]} entry is missing")
        self.tbt3_entries()
        # It is optional for peripheral devices and for host routers that are part of the platform.
        is_hub = not self.router.is_host_router and any(
            a.is_lane0 and not a.is_upstream and a.number not in self.unused for a in self.adapters.values())
        if is_hub and ("Usb3PortMapping", None) not in seen:
            self.problem("USB port mapping entry is missing but this is a hub")

    def tbt3_entries(self):
        if not self.drom.is_tb3_compatible:
            for entry in self.entries:
                if entry.kind in TBT3_ONLY:
                    self.offset = entry.offset
                    self.problem(f"{ENTRIES[entry.kind][0]} entry is only for TBT3-compatible products",
                                 entry.fields()["adapter_num"], severity="note")
            self.offset = 0
            return
        found = {e.fields()["adapter_num"] for e in self.entries if e.is_adapter}
        for kind, adapter_kind in TBT3_ONLY.items():
            missing = [n for n, a in sorted(self.adapters.items()) if a.kind == adapter_kind and n not in found]
            if missing:
                self.problem(f"{ENTRIES[kind][0]} entry is missing for {', '.join(map(str, missing))}")


def problems(router):
    """Raises OSError if the router does not have DROM."""
    return Checker(router, router.read_drom()).check()


RANKS = {0: "power", 1: "performance"}
SINGLE_PATHS = {0: "PCIe", 1: "USB3 Gen T"}


def describe(router):
    """Returns what the DROM tells about the adapters. This is what it has, even if it is not right.

    Raises OSError if the router does not have DROM.
    """
    contents = router.read_drom()
    adapters, path = {}, None

    def add(number, **values):
        adapters.setdefault(str(number), {}).update(values)

    for entry in contents.entries() if contents.is_crc32_valid else ():
        data, fields = entry.bytes, entry.fields()
        if entry.kind == "UnusedAdapter":
            add(fields["adapter_num"], unused=True)
        elif entry.kind == "DisplayPortAdapter" and fields["preference_valid"]:
            add(fields["adapter_num"], preferred_lane=fields["preferred_lane_adapter_num"])
        elif entry.kind == "EmbeddedLink":
            add(fields["value"], embedded=True)
        elif entry.kind == "SingleDataPath":
            path = SINGLE_PATHS.get(data[2] & 0x3)
        elif entry.kind == "DptxRanking":
            records = data[5:5 + (data[3] & 0xf)]
            add(fields["adapter_num"], rank={
                **{RANKS[r & 0x1f]: r >> 5 for r in records if r & 0x1f in RANKS},
                "order": data[3] >> 5 or None, "mst": data[4] & 0x3f if data[3] & 0x10 else None})
        elif entry.kind == "Usb3PortMapping":
            for i in range(2, len(data) - 2, 3):
                if data[i + 2] & 0x80:
                    add(data[i + 2] & 0x3f, usb={
                        "port": data[i] & 0xf, "controller": data[i + 1] >> 5 & 0x3,
                        "connector": data[i + 1] & 0x1f if data[i + 1] & 0x80 else None})
    return {"uuid": router.unique_id, "adapters": adapters, "single_path": path}
