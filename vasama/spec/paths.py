# SPDX-License-Identifier: MIT
"""Rules of the path configuration space. These are mostly about the connection manager."""

from .base import Adapter, Missing, Path, Port, Router, rule

MIN_CONTROL_CREDITS = 2


@rule(Path, "8.2.3", severity="error", tbt3=True)
def path_output(path):
    """Paths go to an adapter that is there, and to HopID it supports."""
    number, hop = path["Output Adapter"], path["Output HopID"]
    output = path.router.adapter(number)
    if not output:
        # The older host routers do not have registers of the host interface adapter.
        if number == path.router["ROUTER_CS_1"]["Upstream Adapter"]:
            return
        yield f"Path with HopID {path.hop} goes to adapter {number} that is not there"
    elif output.lane != 1:
        # The maximum is not valid in the lane 1 adapters.
        highest = output["ADP_CS_5"]["Max Output HopID"]
        if hop > highest:
            yield (f"Path with HopID {path.hop} goes to HopID {hop} of adapter {number} but the last"
                   f" one is {highest}")


@rule(Path, "5.2.4.3", severity="error", tbt3=True, lasting=True)
def path_continues(path):
    """Paths that go to another router are enabled there too, otherwise it drops the packets."""
    number, hop = path["Output Adapter"], path["Output HopID"]
    output = path.router.adapter(number)
    # With two lanes the paths use lane 0.
    other = output.router.other_end(number) if output and output.lane == 0 else None
    if not other:
        return
    paths = other.paths()
    if not paths:
        raise Missing("paths")  # Could not be read
    if not any(p.hop == hop and p["Valid"] for p in paths):
        yield (f"Path with HopID {path.hop} goes to HopID {hop} of adapter {other.number} in"
               f" {other.router.id} but that is not enabled")


@rule(Router, "8.2.3", severity="error", tbt3=True)
def shared_output(router):
    """Two paths do not have the same output, the packets could not be told apart."""
    outputs = {}
    for path in Path.all(router):
        outputs.setdefault((path["Output Adapter"], path["Output HopID"]), []).append(path)
    for (number, hop), paths in outputs.items():
        if len(paths) > 1:
            inputs = " and ".join(f"HopID {p.hop} of adapter {p.number}" for p in paths)
            yield f"Paths from {inputs} go to the same HopID {hop} of adapter {number}"


@rule(Path, "8.2.3.3", severity="error", tbt3=True)
def path_scheduling(path):
    """Paths have weight, and priority is 1-7."""
    if not path["Weight"]:
        yield f"Weight of the path with HopID {path.hop} is 0"
    if not 1 <= path["Priority"] <= 7:
        yield f"Priority of the path with HopID {path.hop} is {path['Priority']}, it must be 1-7"


# The number of counters is not valid in the lane 1 adapters.
@rule(Path, "8.2.3", severity="error", tbt3=True,
      when=lambda p: p["Counter Enable"] and p.adapter.lane != 1)
def path_counter(path):
    """Paths use a counter that is there."""
    sets = path.adapter["ADP_CS_1"]["Max Counter Sets"]
    if path["Counter ID"] >= sets:
        yield (f"Path with HopID {path.hop} uses counter {path['Counter ID']} but there are only"
               f" {sets}")


# These are used only in the lane adapters.
@rule(Path, "5.3.2.1", severity="error", tbt3=True,
      when=lambda p: p.adapter.is_lane and p.is_dedicated)
def path_credits(path):
    """Paths with dedicated flow control have credits."""
    if not path["Path Credits Allocated"]:
        yield f"Path with HopID {path.hop} has flow control but no credits"


@rule(Path, "8.2.2.1", severity="error", when=lambda p: p.adapter.lane == 0 and p.is_shared)
def path_shared_buffers(path):
    """Paths use shared buffers only if the port supports them."""
    if not path.adapter["ADP_CS_3"]["Shared Buffering Capable"]:
        yield f"Path with HopID {path.hop} uses shared buffers but the port does not support them"


@rule(Port, "5.3.2.1", severity="error", tbt3=True)
def port_buffers(port):
    """Paths do not use more buffers than the port has."""
    fields = port["ADP_CS_4"]
    total, used = fields["Total Buffers"], fields["Non-Flow Controlled Buffers"]
    # The buffers are for both lanes.
    paths = [p for a in (port.lane0, port.lane1) if a for p in a.paths()
             if p["Valid"] and p.hop or p.hop == 0 and a is port.lane0]
    # The first path always has its own buffers.
    used += sum(p["Path Credits Allocated"] for p in paths if not p.hop or p.is_dedicated)
    if any(p.hop and p.is_shared for p in paths):
        used += port["ADP_CS_5"]["Link Credits Allocated"]
    if used > total:
        yield f"The paths have {used} buffers but Total Buffers in ADP_CS_4 is {total}"


@rule(Adapter, "5.3.2.1", severity="error", when=lambda a: a.lane == 0 or a.is_host_interface)
def control_credits(adapter):
    """Path 0 has at least 2 credits."""
    for path in adapter.paths():
        if path.hop == 0 and path["Path Credits Allocated"] < MIN_CONTROL_CREDITS:
            yield (f"Path 0 has {path['Path Credits Allocated']} credits, it must have at least"
                   f" {MIN_CONTROL_CREDITS}")
