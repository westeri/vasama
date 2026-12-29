# SPDX-License-Identifier: MIT
"""Rules of the adapter configuration space."""

from .base import Adapter, rule

CAPABILITIES = {0x1: "Lane Adapter", 0x3: "TMU", 0x4: "protocol adapter", 0x6: "USB4 Port"}
LANE = {0x1, 0x3}
LANE_0 = LANE | {0x6}
PROTOCOL = {0x4}

# Protocol, version and sub-type.
TYPES = {
    (0x00, 0, 1), (0x00, 0, 2), (0x10, 1, 1), (0x10, 1, 2), (0x0e, 1, 1), (0x0e, 1, 2),
    (0x20, 1, 1), (0x20, 1, 2),
}
# There are none of these in version 1.
TYPES_2 = TYPES | {(0x0e, 1, 3), (0x21, 1, 1), (0x21, 1, 2)}
VENDOR_SPECIFIC = 0xff


@rule(Adapter, "8.2.2")
def adapter_capabilities(adapter):
    """Adapter has the capabilities of its type."""
    required = (LANE_0 if adapter.lane == 0 else LANE if adapter.lane == 1
                else PROTOCOL if adapter.is_protocol else set())
    # Do not complain if the state does not have all the registers.
    if adapter["ADP_CS_1"]:
        for capability in sorted(required - set(adapter.capabilities())):
            yield f"{adapter.kind} adapter does not have the {CAPABILITIES[capability]} capability"


@rule(Adapter, "8.2.2.1")
def adapter_type(adapter):
    """Type of the adapter is valid, and in this version of USB4."""
    fields = adapter["ADP_CS_2"]
    kind = (fields["Adapter Type Protocol"], fields["Adapter Type Version"],
            fields["Adapter Type Sub-type"])
    if kind[0] == VENDOR_SPECIFIC and adapter.router.version > 1:
        return
    if kind not in (TYPES if adapter.router.version == 1 else TYPES_2):
        yield (f"Protocol {kind[0]:#x}, version {kind[1]:#x} and sub-type {kind[2]:#x} in ADP_CS_2 are"
               f" not of any adapter in USB4 version {adapter.router.version}")


@rule(Adapter, "8.2.2.1", tbt3=True)
def adapter_number(adapter):
    """Adapter Number matches the adapter."""
    number = adapter["ADP_CS_3"]["Adapter Number"]
    if number != adapter.number:
        yield f"Adapter Number in ADP_CS_3 is {number} but this is adapter {adapter.number}"


# Anything goes in the lane 1 adapters.
@rule(Adapter, "8.2.2.1", when=lambda a: a.lane != 1)
def counters(adapter):
    """What is told about the counters does not conflict."""
    fields = adapter["ADP_CS_1"]
    if fields["Counters Configuration Space Flag"] and not fields["Max Counter Sets"]:
        yield "Counters are supported according to ADP_CS_1 but Max Counter Sets is 0"
    if (fields["Lock Bytes Counter with TimeOffsetFromHR Low Supported"]
            and not fields["Bytes Counter Supported"]):
        yield "Locking of the bytes counter is supported according to ADP_CS_1 but the counter is not"


@rule(Adapter, "8.2.2.1", when=lambda a: not a.is_lane)
def protocol_adapter_errors(adapter):
    """Lock and the link errors are only in the lane adapters."""
    for register, name in (("ADP_CS_3", "HEC Error"), ("ADP_CS_3", "Flow Control Error"),
                           ("ADP_CS_4", "Lock"), ("ADP_CS_6", "HEC Errors"),
                           ("ADP_CS_8", "ECC Errors")):
        if adapter[register][name]:
            yield f"{name} is not 0 in {register} but this is not a lane adapter"
