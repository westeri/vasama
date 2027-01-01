# SPDX-License-Identifier: MIT
"""Converts devices and tunnels to plain data that can be sent as JSON.

Everything that is included is listed here explicitly. Do not add all the
attributes of a device, one of them is the challenge key.
"""

import pathlib
import re

from . import changes

GZIP_MAGIC = b"\x1f\x8b"


def read_state(path):
    """Reads saved state. It can be compressed too."""
    contents = pathlib.Path(path).read_bytes()
    if contents.startswith(GZIP_MAGIC):
        # Small systems such as the ones booted from an image may not have this.
        import gzip

        contents = gzip.decompress(contents)
    import tbtools

    return tbtools.State.parse(contents.decode())


def link(device):
    if device.rx_speed is None:
        return None
    return {
        "mode": device.link_mode,
        "rx_speed": device.rx_speed,
        "rx_lanes": device.rx_lanes,
        "tx_speed": device.tx_speed,
        "tx_lanes": device.tx_lanes,
    }


CL_STATES = ("CL0s", "CL1", "CL2")


def lanes(router, adapter):
    """Returns how the lanes are set up, and what is needed for changing the speed and the lanes."""
    unknown = {"speeds": [], "target_speed": None, "lanes": None, "cl_states": None}
    try:
        other = router.adapter(adapter.number + 1)
        if not other.is_lane1:
            return unknown
        support = adapter.register("LANE_ADP_CS_0").fields()
        first, second = (a.register("LANE_ADP_CS_1").fields() for a in (adapter, other))
    except LookupError:
        return unknown
    return {
        "speeds": changes.supported_speeds(support["Supported Link Speeds"]),
        "target_speed": changes.target_speed(first["Target Link Speed"]),
        "lanes": 0 if first["Lane Disable"] else 1 if second["Lane Disable"] else 2,
        "cl_states": {"supported": [s for s in CL_STATES if support.get(f"{s} Support")],
                      "enabled": [s for s in CL_STATES if first.get(f"{s} Enable")]},
    }


def credits(adapter):
    """Returns how the credits are used, None if it is not known."""
    # Earlier versions of tbtools do not have this.
    found = adapter.read_credits() if hasattr(adapter, "read_credits") else None
    if found is None:
        return None
    return {
        "pools": [{"name": p.name, "used": p.used, "total": p.total} for p in found.pools],
        "shared": found.shared.credits if found.shared else 0,
        "paths": len(adapter.paths),
    }


def ports(router):
    """Returns the ports of the router, these are the lane 0 adapters."""
    return [
        {
            "adapter": adapter.number,
            "state": adapter.state,
            "upstream": adapter.is_upstream,
            "route": adapter.downstream_route,
            **lanes(router, adapter),
            "credits": credits(adapter),
            # Earlier versions of tbtools do not have this.
            "margining": getattr(adapter, "has_margining", None),
            "margins": margins(adapter),
        }
        for adapter in router.adapters
        if adapter.is_lane0
    ]


TMU_RATES = {16: "HiFi", 1000: "LowRes"}  # TSPacketInterval in microseconds


def tmu_mode(router, parent):
    """Returns how the time of the router is synchronized, None if it is not known.

    The time comes from the host router so that does not have a mode.
    """
    def read(source, name, field):
        try:
            return source.register(name).fields()[field]
        except LookupError:
            return None

    upstream = next((a for a in router.adapters if a.is_lane0 and a.is_upstream), None)
    if parent is None or upstream is None:
        return None
    # Only the version 2 routers have this register.
    if read(upstream, "TMU_ADP_CS_8", "Enable Enhanced Uni-Directional Mode"):
        return "Enhanced uni-directional, MedRes"
    if read(upstream, "TMU_ADP_CS_3", "EnableUniDirectionalMode"):
        # The packets are sent by the router above this.
        rate = read(parent, "TMU_RTR_CS_3", "TSPacketInterval")
        return "Off" if rate == 0 else ", ".join(filter(None, ("Uni-directional", TMU_RATES.get(rate))))
    rate = read(router, "TMU_RTR_CS_3", "TSPacketInterval")
    if rate is None:
        return None
    return "Bi-directional, HiFi" if rate else "Off"


def adapter_kind(adapter):
    if adapter.is_lane0:
        kind = "Lane 0"
    elif adapter.is_lane1:
        kind = "Lane 1"
    elif adapter.is_protocol:
        kind = adapter.kind
    else:
        return None  # Not implemented
    return f"{kind} (upstream)" if adapter.is_upstream else kind


def adapter_state(adapter):
    """Returns the same state as tbadapters."""
    if adapter.state == "Enabled":
        for kind, register, field in (
            ("PCIe", "ADP_PCIE_CS_0", "LTSSM"), ("USB", "ADP_USB3_GX_CS_4", "PLS")
        ):
            if adapter.kind.startswith(kind):
                try:
                    state = adapter.register(register).value_name(field)
                except KeyError:
                    state = None
                if state:
                    return state.removesuffix(" state")
    return adapter.state


def is_plugged(adapter):
    """Returns True if there is a monitor, None if it cannot be known.

    The field is reserved in the other adapters, also in DP IN.
    """
    if not adapter.kind.startswith("DisplayPort OUT"):
        return None
    try:
        return bool(adapter.register("ADP_CS_4").fields()["Plugged"])
    except KeyError:
        return None


ERRORS = {"hec": "ADP_CS_6", "hopid": "ADP_CS_7", "ecc": "ADP_CS_8"}


def errors(adapter):
    """Returns how many packets the adapter has dropped because of errors. Reading does not clear these.

    The values of the lane 1 adapters must be ignored, and the protocol adapters only have one of these.
    """
    if adapter.is_lane1:
        return None
    try:
        return {name: adapter.register(register).value if adapter.is_lane0 or name == "hopid" else None
                for name, register in ERRORS.items()}
    except LookupError:
        return None


def adapters(router):
    found = []
    for adapter in router.adapters:
        kind = adapter_kind(adapter)
        found.append({
            "adapter": adapter.number, "kind": kind, "state": adapter_state(adapter) if kind else None,
            "plugged": is_plugged(adapter) if kind else None,
            "errors": errors(adapter) if kind else None,
        })
    return found


def firmware_domains(devices):
    """Returns the domains and if they are managed by the firmware, None if it is not known.

    The driver can always de-authorize, and the firmware cannot. If PCIe is not allowed at all it
    looks the same with both.
    """
    return {
        d.domain: None if d.security_level in (None, "nopcie") or d.deauthorization is None
        else not d.deauthorization
        for d in devices if d.kind == "domain"
    }


def add_firmware(nodes, devices):
    domains = firmware_domains(devices)
    for n in nodes:
        n["firmware_cm"] = domains.get(n["domain"])


def node(device):
    data = {
        "id": device.kernel_name,
        "kind": device.kind,
        "domain": device.domain,
        "route": device.route,
        "uuid": device.unique_id,
        "vendor_id": device.vendor,
        "device_id": device.device,
        "vendor": device.vendor_name,
        "name": device.device_name,
        "generation": device.generation,
        "usb4_version": device.usb4_version,
        "nvm_version": device.nvm_version,
        "authorized": device.authorized,
        "link": link(device),
        "ports": [],
        "adapters": [],
        "parent": None,
        "parent_adapter": parent_adapter(device),
        "retimers": [],
        "firmware_cm": None,
        "tmu": None,
    }
    if device.parent_route is not None:
        data["parent"] = f"{device.domain}-{device.parent_route:x}"
    return data


def add_retimers(nodes, devices):
    by_route = {(n["domain"], n["route"]): n for n in nodes}
    for device in devices:
        if device.kind == "retimer":
            parent = by_route.get((device.domain, device.route))
            if parent:
                parent["retimers"].append(retimer(device))


def parent_adapter(device):
    """Returns the adapter of the parent that leads to the device.

    Each byte of the route is an adapter, the last one is in the topmost byte.
    """
    adapter = None
    route = device.route
    while route:
        adapter = route & 0x3F
        route >>= 8
    return adapter


def retimer(device):
    import tbtools

    return {
        "id": device.kernel_name,
        "adapter": device.adapter_number,
        "index": device.index,
        "vendor_id": device.vendor,
        "device_id": device.device,
        "vendor": tbtools.vendor_name(device.vendor),
        "nvm_version": device.nvm_version,
        "margins": None,
    }


def margins(adapter, retimer=None):
    """Returns what the receiver can measure without errors on the link, None if it is not known."""
    try:
        caps = adapter.margining_caps(retimer)
    except (AttributeError, OSError):  # Earlier tbtools, or a state that was saved with it
        return None
    if not caps:
        return []
    return ["voltage", "time"] if caps["time"] and not caps["time"]["destructive"] else ["voltage"]


def packets(adapter, number):
    """Returns how many packets have come in, and how many of them did not fit to the buffers."""
    try:
        low, high, dropped = [r.value for r in adapter.counter_registers][3 * number:][:3]
    except (OSError, ValueError):
        return {}
    return {"received": high << 32 | low, "dropped": dropped}


def buffers(hop):
    """Returns how the packets of the path are handled when they come to the router."""
    unknown = {"credits": None, "flow_control": None, "priority": None, "weight": None, "received": None,
               "dropped": None}
    fields = {}
    try:
        for register in hop.in_adapter.path_registers:
            if register.name and register.offset // 2 == hop.in_hop:
                fields.update(register.fields())
    except OSError:
        return unknown
    if "Path Credits Allocated" not in fields or "Weight" not in fields:
        return unknown
    found = {**unknown, "priority": fields["Priority"], "weight": fields["Weight"]}
    if fields.get("Counter Enable"):
        found.update(packets(hop.in_adapter, fields["Counter ID"]))
    if hop.in_adapter.is_lane0 or hop.in_adapter.is_lane1:
        found["credits"] = fields["Path Credits Allocated"]
        found["flow_control"] = ("shared" if fields["Ingress Shared Buffering Enable Flag"]
                                 else "dedicated" if fields["Ingress Flow Control Flag"] else "none")
    return found


def tunnel(tun, nodes):
    # All the paths go through the same routers.
    hops = tun.paths[0].hops if tun.paths else []
    route = [hop.device.kernel_name for hop in hops]

    # DMA tunnels end to the port where the other host is connected to.
    ends = ((tun.src_device, tun.src_adapter), (tun.dst_device, tun.dst_adapter))
    for i, (device, adapter) in enumerate(ends):
        for peer in nodes:
            if (
                peer["kind"] == "xdomain"
                and peer["parent"] == device.kernel_name
                and peer["parent_adapter"] == adapter.number
            ):
                route.insert(len(route) if i else 0, peer["id"])

    return {
        "kind": tun.kind,
        "src": f"{tun.src_device.kernel_name}:{tun.src_adapter.number}",
        "dst": f"{tun.dst_device.kernel_name}:{tun.dst_adapter.number}",
        "route": route,
        "details": tun.details(),
        "paths": [
            {
                "name": path.name,
                "hops": [
                    {
                        "router": hop.device.kernel_name,
                        "in_adapter": hop.in_adapter.number,
                        "in_hop": hop.in_hop,
                        "out_adapter": hop.out_adapter.number,
                        "out_hop": hop.out_hop,
                        **buffers(hop),
                    }
                    for hop in path.hops
                ],
            }
            for path in tun.paths
        ],
    }


def host(name, state):
    """Returns topology of a single host."""
    errors = list(state.errors)
    devices = state.find_devices()
    nodes, found = [], {}
    routers = {(d.domain, d.route): d for d in devices if d.is_router}
    for device in devices:
        if not device.is_router and not device.is_xdomain:
            continue
        nodes.append(node(device))
        if device.is_router:
            try:
                nodes[-1]["ports"] = ports(device)
                nodes[-1]["adapters"] = adapters(device)
                nodes[-1]["tmu"] = tmu_mode(device, routers.get((device.domain, device.parent_route)))
                found[nodes[-1]["id"]] = {a.number: a for a in device.adapters}
            except OSError as err:
                # The rest does not need the registers.
                errors.append(f"{device.kernel_name}: {err}")
    add_retimers(nodes, devices)
    for n in nodes:
        for r in n["retimers"]:
            r["margins"] = margins(found.get(n["id"], {}).get(r["adapter"]), r["index"])
    add_firmware(nodes, devices)
    try:
        tunnels = [tunnel(t, nodes) for t in state.find_tunnels()]
    except OSError as err:
        errors.append(f"tunnels: {err}")
        tunnels = []

    return {
        "name": name,
        "complete": True,
        "kernel": state.kernel,
        "build": None,  # The state does not have it
        "time": state.time,
        "errors": errors,
        "nodes": nodes,
        "tunnels": tunnels,
        "buses": None,  # Not in the state
        "hibernation": None,
        "displays": None,
    }


# Names in the events, the others are what tbtools uses.
TUNNELS = {"PCI": "PCIe", "DP": "DisplayPort"}


def tunnel_kind(nodes, kind, src, adapter):
    if kind == "USB3":
        # The name depends on the version of tbtools, it is the same as in the adapter.
        for a in next((n["adapters"] for n in nodes if n["id"] == src), []):
            if a["adapter"] == adapter and a["kind"]:
                return re.sub(" (Down|Up)$", "", a["kind"])
        return "USB 3"
    return TUNNELS.get(kind, kind)


def find_route(nodes, src, dst):
    """Returns the routers between the two, including them. None if they are not connected."""
    parents = {n["id"]: n["parent"] for n in nodes}

    def to_host(name):
        names = []
        while name in parents:
            names.append(name)
            name = parents[name]
        return names

    up, down = to_host(src), to_host(dst)
    common = next((name for name in up if name in down), None)
    if common is None:
        return None
    return up[:up.index(common) + 1] + down[:down.index(common)][::-1]


def update_tunnels(host, events):
    """Applies events about the tunnels to the topology.

    This does not need to read the registers. What is not in the events is found out when
    everything is read the next time.
    """
    tunnels = list(host["tunnels"])
    states = {}
    for event in events:
        match = re.fullmatch(r"([0-9a-f]+):(\d+) <-> ([0-9a-f]+):(\d+) \((\w+)\)",
                             event.tunnel_details or "")
        if not match or event.tunnel_event not in ("activated", "deactivated"):
            continue
        src, src_adapter, dst, dst_adapter, kind = match.groups()
        src, dst = f"{event.device.domain}-{src}", f"{event.device.domain}-{dst}"
        ends = f"{src}:{src_adapter}", f"{dst}:{dst_adapter}"
        active = event.tunnel_event == "activated"
        known = [t for t in tunnels if {t["src"], t["dst"]} == set(ends)]
        if kind != "DMA":
            states.update({(src, int(src_adapter)): active, (dst, int(dst_adapter)): active})
        if not active:
            # There can be many between two hosts with the same ends.
            if known:
                tunnels.remove(known[-1])
            continue
        route = find_route(host["nodes"], src, dst)
        if known or route is None:
            continue
        if kind == "DMA":
            route += [n["id"] for n in host["nodes"] if n["kind"] == "xdomain" and n["parent"] == dst
                      and n["parent_adapter"] == int(dst_adapter)]
        tunnels.append({
            "kind": tunnel_kind(host["nodes"], kind, src, int(src_adapter)), "src": ends[0], "dst": ends[1], "route": route,
            "details": None, "paths": [],
        })

    def adapter(node, a):
        active = states.get((node["id"], a["adapter"]))
        if active is None or (active and a["state"] != "Disabled"):
            return a
        # The tunnel is created only if there is a monitor. It can be removed for other reasons.
        plugged = True if active and a["plugged"] is False else a["plugged"]
        return {**a, "state": "Enabled" if active else "Disabled", "plugged": plugged}

    nodes = [{**n, "adapters": [adapter(n, a) for a in n["adapters"]]} for n in host["nodes"]]
    return {**host, "nodes": nodes, "tunnels": tunnels}


def quick_host(devices, previous):
    """Returns topology of a single host without reading the registers.

    This is fast and does not wake up the hardware. Ports and tunnels are the ones from the
    previous topology that can still be there.
    """
    nodes = [node(d) for d in devices if d.is_router or d.is_xdomain]
    add_retimers(nodes, devices)
    add_firmware(nodes, devices)

    known = {(n["id"], n["uuid"]): n for n in previous["nodes"]}
    for n in nodes:
        old = known.get((n["id"], n["uuid"]))
        if old:
            n["ports"] = old["ports"]
            n["adapters"] = old["adapters"]
            n["tmu"] = old["tmu"]
            # Each connect makes a new retimer, the full read after that corrects this if it is different.
            margins_of = {r["id"]: r["margins"] for r in old["retimers"]}
            for r in n["retimers"]:
                r["margins"] = margins_of.get(r["id"])
    # Same name is not enough, it can be another device now.
    same = {n["id"] for n in nodes if (n["id"], n["uuid"]) in known}

    return {
        **previous,
        "complete": False,
        "errors": [],
        "nodes": nodes,
        "tunnels": [t for t in previous["tunnels"] if same.issuperset(t["route"])],
    }
