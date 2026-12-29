# SPDX-License-Identifier: MIT
"""Rules of the DP adapters. These are about what the adapter itself supports."""

from .base import Adapter, rule

PROTOCOL_VERSIONS = {1: 4, 2: 5}
HIGHEST = {"Maximal DPCD Rev": 3, "8b10b Maximal Link Rate": 3, "Maximal Lane Count": 2}


@rule(Adapter, "8.2.2.6")
def dp_capabilities(adapter):
    if adapter.kind not in ("DisplayPort IN", "DisplayPort OUT"):
        return
    # The capabilities are for the connection so there may be none before that.
    if adapter.kind == "DisplayPort OUT" and not adapter["ADP_CS_4"]["Plugged"]:
        return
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
