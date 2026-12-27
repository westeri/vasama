"""Converts devices and tunnels to plain data that can be sent as JSON.

Everything that is included is listed here explicitly. Do not add all the
attributes of a device, one of them is the challenge key.
"""

import pathlib

import tbtools

GZIP_MAGIC = b"\x1f\x8b"


def read_state(path):
    """Reads saved state. It can be compressed too."""
    contents = pathlib.Path(path).read_bytes()
    if contents.startswith(GZIP_MAGIC):
        # Small systems such as the ones booted from an image may not have this.
        import gzip

        contents = gzip.decompress(contents)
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


def ports(router):
    """Returns the ports of the router, these are the lane 0 adapters."""
    return [
        {
            "adapter": adapter.number,
            "state": adapter.state,
            "upstream": adapter.is_upstream,
            "route": adapter.downstream_route,
        }
        for adapter in router.adapters
        if adapter.is_lane0
    ]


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


def adapters(router):
    found = []
    for adapter in router.adapters:
        kind = adapter_kind(adapter)
        found.append({
            "adapter": adapter.number, "kind": kind, "state": adapter_state(adapter) if kind else None,
        })
    return found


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
    return {
        "id": device.kernel_name,
        "adapter": device.adapter_number,
        "index": device.index,
        "vendor_id": device.vendor,
        "device_id": device.device,
        "vendor": tbtools.vendor_name(device.vendor),
        "nvm_version": device.nvm_version,
    }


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
    nodes = []
    for device in devices:
        if not device.is_router and not device.is_xdomain:
            continue
        nodes.append(node(device))
        if device.is_router:
            try:
                nodes[-1]["ports"] = ports(device)
                nodes[-1]["adapters"] = adapters(device)
            except OSError as err:
                # The rest does not need the registers.
                errors.append(f"{device.kernel_name}: {err}")
    add_retimers(nodes, devices)
    try:
        tunnels = [tunnel(t, nodes) for t in state.find_tunnels()]
    except OSError as err:
        errors.append(f"tunnels: {err}")
        tunnels = []

    return {
        "name": name,
        "complete": True,
        "kernel": state.kernel,
        "time": state.time,
        "errors": errors,
        "nodes": nodes,
        "tunnels": tunnels,
    }


def quick_host(devices, previous):
    """Returns topology of a single host without reading the registers.

    This is fast and does not wake up the hardware. Ports and tunnels are the ones from the
    previous topology that can still be there.
    """
    nodes = [node(d) for d in devices if d.is_router or d.is_xdomain]
    add_retimers(nodes, devices)

    known = {(n["id"], n["uuid"]): n for n in previous["nodes"]}
    for n in nodes:
        old = known.get((n["id"], n["uuid"]))
        if old:
            n["ports"] = old["ports"]
            n["adapters"] = old["adapters"]
    # Same name is not enough, it can be another device now.
    same = {n["id"] for n in nodes if (n["id"], n["uuid"]) in known}

    return {
        **previous,
        "complete": False,
        "errors": [],
        "nodes": nodes,
        "tunnels": [t for t in previous["tunnels"] if same.issuperset(t["route"])],
    }
