# SPDX-License-Identifier: MIT
"""Asks the driver to count packets of the tunnels.

The driver asks this from a BPF program each time it creates a path, so the program must be there
as long as the packets of new tunnels should be counted.
"""

import pathlib

BUS = pathlib.Path("/sys/bus/thunderbolt")
BTF = pathlib.Path("/sys/kernel/btf")
CALLBACK = b"\0counter_preference\0"
MIN_DOMAINS = 4


def is_command(command):
    return isinstance(command, dict) and command.get("operation") == "count-packets"


def is_supported():
    """Can both tbtools and the driver do this. Does not need root."""
    import tbtools

    if not hasattr(tbtools, "tune"):
        return False
    # The driver is not always loaded yet, then this is not known before it is tried.
    if not BUS.exists():
        return True
    for name in ("thunderbolt", "vmlinux"):
        try:
            if CALLBACK in (BTF / name).read_bytes():
                return True
        except OSError:
            pass
    return False


def start():
    """Returns what must be kept as long as the packets are counted. Needs root."""
    import tbtools

    if not hasattr(tbtools, "tune"):
        raise ValueError("tbtools on this host is not able to do this")
    # Some host controllers are there only when something is connected.
    count = max([MIN_DOMAINS] + [d.domain + 1 for d in tbtools.find_devices()])
    active = []
    try:
        for domain in range(count):
            active.append(tbtools.tune.counters(domain=domain))
    except BaseException:
        stop(active)
        raise
    return active


def stop(active):
    for tuning in active:
        tuning.close()
    active.clear()


def is_clear(command):
    return isinstance(command, dict) and command.get("operation") == "clear-counters"


def clear():
    """Clears the packet counters of all the tunnels. Needs root."""
    import tbtools

    adapters = {}
    for tunnel in tbtools.find_tunnels():
        for hop in (hop for path in tunnel.paths for hop in path.hops):
            if any(r.offset // 2 == hop.in_hop and r.name and r.fields().get("Counter Enable")
                   for r in hop.in_adapter.path_registers):
                adapters[hop.device.kernel_name, hop.in_adapter.number] = hop.in_adapter
    if not adapters:
        raise ValueError("packets of the tunnels are not counted")
    # This clears all of them in the adapter.
    for adapter in adapters.values():
        adapter.clear_counters()
