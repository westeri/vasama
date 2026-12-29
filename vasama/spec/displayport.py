# SPDX-License-Identifier: MIT
"""Rules of the DP adapters. These are about what the adapter itself supports."""

from .base import Adapter, rule

PROTOCOL_VERSIONS = {1: 4, 2: 5}
HIGHEST = {"Maximal DPCD Rev": 3, "8b10b Maximal Link Rate": 3, "Maximal Lane Count": 2}


def has_capabilities(adapter):
    # The capabilities are for the connection so DP OUT may have none before that.
    return (adapter.kind == "DisplayPort IN"
            or adapter.kind == "DisplayPort OUT" and adapter["ADP_CS_4"]["Plugged"])


@rule(Adapter, "8.2.2.6", when=has_capabilities)
def dp_capabilities(adapter):
    """Capabilities of the DP adapter are valid, and the required ones are there."""
    fields, usb4 = adapter["DP_LOCAL_CAP"], adapter.router.version
    version, expected = fields["Protocol Adapter Version"], PROTOCOL_VERSIONS.get(usb4)
    if expected and version != expected:
        yield (f"Protocol Adapter Version in DP_LOCAL_CAP is {version} but it should be {expected}"
               f" in USB4 version {usb4}")
    for name, highest in HIGHEST.items():
        if fields[name] > highest:
            yield f"{name} in DP_LOCAL_CAP is {fields[name]}, the highest valid value is {highest}"
    if usb4 < 2:
        return
    if fields["LTTPR Not Supported"]:
        yield "LTTPR Not Supported is set in DP_LOCAL_CAP but the support is required"
    required = ("DP IN BW Allocation Mode Support" if adapter.kind == "DisplayPort IN"
                else "Secondary Split Capability")
    if not fields[required]:
        yield f"{required} is not set in DP_LOCAL_CAP but it is required"
