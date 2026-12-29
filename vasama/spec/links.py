# SPDX-License-Identifier: MIT
"""Rules of the USB4 ports and their links."""

from .base import Link, Port, rule

GEN_2, GEN_3, GEN_4 = 0x8, 0x4, 0x2
BOTH_WIDTHS = 0x3


def differs(port, register, *names):
    ours, others = port[register], port.lane1[register]
    for name in names:
        if ours[name] != others[name]:
            yield (f"{name} in {register} is {ours[name]:#x} in lane 0 but {others[name]:#x} in"
                   " lane 1")


@rule(Port, "8.2.2.3", when=lambda p: p.lane1)
def lanes_support_same(port):
    """Both lanes support the same speeds and widths."""
    yield from differs(port, "LANE_ADP_CS_0", "Supported Link Speeds", "Supported Link Widths")


# Lane 1 is allowed to ignore the target speed, and the width is not used with Gen 4. These can be
# different for a moment when lane 1 is disabled to change the width.
@rule(Link, "8.2.2.4", when=lambda l: l.generation < 4 and l.is_lane1_active)
def lanes_have_same_target(link):
    """Both lanes have the same target width."""
    yield from differs(link, "LANE_ADP_CS_1", "Target Link Width")


# The values are valid only when the lane is active.
@rule(Link, "8.2.2.3", when=lambda l: l.is_lane1_active)
def lanes_run_the_same(link):
    """Both lanes have the same current speed and width."""
    yield from differs(link, "LANE_ADP_CS_1", "Current Link Speed", "Negotiated Link Width")


@rule(Port, "8.2.2.3")
def supported_links(port):
    """Required speeds and widths are supported, and asymmetric link only with Gen 4."""
    fields = port["LANE_ADP_CS_0"]
    speeds = fields["Supported Link Speeds"]
    if fields["Supported Link Widths"] != BOTH_WIDTHS:
        yield "Both link widths are not supported according to LANE_ADP_CS_0"
    if not speeds & GEN_2:
        yield "Gen 2 is not supported according to LANE_ADP_CS_0"
    if not speeds & GEN_3 and port.router.is_hub:
        yield "Gen 3 is not supported according to LANE_ADP_CS_0 but this is a hub"
    if fields["Gen 4 Asymmetric Support"] and not speeds & GEN_4:
        yield "Asymmetric link is supported according to LANE_ADP_CS_0 but Gen 4 is not"


@rule(Link, "8.2.2.3")
def low_power_states(link):
    """Enabled CL states are supported."""
    for name in "CL0s", "CL1", "CL2":
        # This is not used with Gen 4.
        if name == "CL0s" and link.generation == 4:
            continue
        if link["LANE_ADP_CS_1"][f"{name} Enable"] and not link["LANE_ADP_CS_0"][f"{name} Support"]:
            yield f"{name} is enabled in LANE_ADP_CS_1 but it is not supported"


@rule(Link, "8.2.2.4")
def port_status(link):
    """Status of the port is right for a link that is up."""
    fields = link["PORT_CS_18"]
    if not fields["Router Detected"]:
        yield "The link is up but Router Detected is not set in PORT_CS_18"
    if link.generation == 4:
        if not fields["Bonding Enabled"]:
            yield "The link is Gen 4 but Bonding Enabled is not set in PORT_CS_18"
        if fields["TBT3-Compatible Mode"]:
            yield "The link is Gen 4 but TBT3-Compatible Mode is set in PORT_CS_18"


@rule(Link, "8.2.2.4")
def rs_fec(link):
    """RS-FEC is enabled only for the speed of the link."""
    for generation in 2, 3:
        name = f"RS-FEC Enabled (Gen {generation})"
        if link["PORT_CS_18"][name] and link.generation != generation:
            yield f"{name} is set in PORT_CS_18 but the link is Gen {link.generation}"
