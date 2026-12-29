# SPDX-License-Identifier: MIT
"""Rules of the router configuration space."""

from .base import Router, rule

CAP_TMU = 0x3
VERSIONS = (0x20, 0x40)
HOST_WAKES = ("Enable Wake on PCIe", "Enable Wake on USB3", "Enable Wake on DP",
              "Enumerated State PCIe Wake")


@rule(Router, "8.2.1")
def router_capabilities(router):
    """TMU is the first capability of the router."""
    # Do not complain if the state does not have all the registers.
    if router["ROUTER_CS_4"] and router.capabilities()[:1] != [CAP_TMU]:
        yield "TMU is not the first capability of the router"


@rule(Router, "8.2.1.1", tbt3=True)
def max_adapter(router):
    """Max Adapter is number of the last adapter."""
    value = router["ROUTER_CS_1"]["Max Adapter"]
    highest = max((a.number for a in router.source.adapters), default=value)
    if value != highest:
        yield f"Max Adapter in ROUTER_CS_1 is {value} but the last adapter is {highest}"


@rule(Router, "8.2.1.1", tbt3=True)
def topology_id(router):
    """Depth and TopologyID match the place of the router."""
    depth = router["ROUTER_CS_1"]["Depth"]
    if depth != router.depth:
        yield f"Depth in ROUTER_CS_1 is {depth} but it should be {router.depth}"
    route = router["ROUTER_CS_3"]["TopologyID High"] << 32 | router["ROUTER_CS_2"]["TopologyID Low"]
    if route != router.route:
        yield f"TopologyID in ROUTER_CS_2 and ROUTER_CS_3 is {route:x} but it should be {router.route:x}"


@rule(Router, "8.2.1.1")
def usb4_version(router):
    """USB4 Version is valid."""
    version = router["ROUTER_CS_4"]["USB4 Version"]
    if version not in VERSIONS:
        yield f"USB4 Version in ROUTER_CS_4 is {version:#x}, only 0x20 and 0x40 are valid"


@rule(Router, "8.2.1.1")
def router_ready(router):
    """Router Ready is set."""
    if not router["ROUTER_CS_6"]["Router Ready"]:
        yield "Router Ready is not set in ROUTER_CS_6"


@rule(Router, "8.2.1.1")
def configuration_ready(router):
    """Configuration Ready is set after Configuration Valid, and never in a host router."""
    ready = router["ROUTER_CS_6"]["Configuration Ready"]
    if router.is_host:
        if ready:
            yield "Configuration Ready is set in ROUTER_CS_6 but this is a host router"
    elif router["ROUTER_CS_5"]["Configuration Valid"] and not ready:
        yield "Configuration Valid is set in ROUTER_CS_5 but Configuration Ready is not in ROUTER_CS_6"


@rule(Router, "8.2.1.1", when=lambda r: r.is_host)
def host_wakes(router):
    """Host router does not have the PCIe, USB3 and DP wakes."""
    for name in HOST_WAKES:
        if router["ROUTER_CS_5"][name]:
            yield f"{name} is set in ROUTER_CS_5 but this is a host router"


@rule(Router, "7", when=lambda r: r.downstream_ports > 0 or r.find("DisplayPort"))
def time_sync(router):
    """Time synchronization is supported if there are downstream facing ports or DP adapters."""
    name = "Time Synchronization Protocol Not Supported"
    if router["TMU_RTR_CS_0"][name]:
        yield f"{name} is set in TMU_RTR_CS_0 but it is required in this router"


@rule(Router, "5.2.1", when=lambda r: not r.is_host)
def upstream_adapters(router):
    """Upstream adapter of each type is before the downstream ones."""
    upstream = router["ROUTER_CS_1"]["Upstream Adapter"]
    lanes = [a.number for a in router.adapters if a.is_lane]
    if lanes and upstream != lanes[0]:
        yield f"Upstream Adapter in ROUTER_CS_1 is {upstream} but the first lane adapter is {lanes[0]}"
    for kind in "PCIe", "USB3 Gen X":
        found = router.find(kind)
        if router.find(f"{kind} Up") and found[0].kind != f"{kind} Up":
            yield f"The first {kind} adapter is {found[0].number} but it is not the upstream one"


def needs(router, kind, count):
    # Do not complain if the state does not have all the registers.
    if router["ROUTER_CS_4"] and len(router.find(kind)) < count:
        yield (f"Number of the {kind} adapters is {len(router.find(kind))} but there should be at"
               f" least {count}")


@rule(Router, "9", when=lambda r: r.downstream_ports > 0)
def usb3_adapters(router):
    """Each downstream facing port has a USB3 adapter, and a hub has the upstream one."""
    yield from needs(router, "USB3 Gen X Down", router.downstream_ports)
    if router.is_hub:
        yield from needs(router, "USB3 Gen X Up", 1)


@rule(Router, "10", when=lambda r: r.is_host or r.is_hub)
def dp_adapters(router):
    """Host has a DP IN adapter and hub has a DP OUT adapter."""
    yield from needs(router, "DisplayPort IN" if router.is_host else "DisplayPort OUT", 1)


@rule(Router, "11", when=lambda r: r.is_hub)
def pcie_adapters(router):
    """Hub has an upstream PCIe adapter, and a downstream one for each downstream facing port."""
    # This is optional in the hosts.
    yield from needs(router, "PCIe Up", 1)
    yield from needs(router, "PCIe Down", router.downstream_ports)
