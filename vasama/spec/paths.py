# SPDX-License-Identifier: MIT
"""Rules of the path configuration space. These are mostly about the connection manager."""

from .base import Adapter, Path, Port, Router, rule

MIN_CONTROL_CREDITS = 2


@rule(Path, "8.2.3", severity="error", tbt3=True)
def path_output(path):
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


@rule(Router, "8.2.3", severity="error", tbt3=True)
def shared_output(router):
    """Packets of two paths cannot be told apart if both have the same output."""
    outputs = {}
    for path in Path.all(router):
        outputs.setdefault((path["Output Adapter"], path["Output HopID"]), []).append(path)
    for (number, hop), paths in outputs.items():
        if len(paths) > 1:
            inputs = " and ".join(f"HopID {p.hop} of adapter {p.number}" for p in paths)
            yield f"Paths from {inputs} go to the same HopID {hop} of adapter {number}"


@rule(Path, "8.2.3.3", severity="error", tbt3=True)
def path_scheduling(path):
    if not path["Weight"]:
        yield f"Weight of the path with HopID {path.hop} is 0"
    if not 1 <= path["Priority"] <= 7:
        yield f"Priority of the path with HopID {path.hop} is {path['Priority']}, it must be 1-7"


@rule(Path, "8.2.3", severity="error", tbt3=True)
def path_counter(path):
    # The number of counters is not valid in the lane 1 adapters.
    if path["Counter Enable"] and path.adapter.lane != 1:
        sets = path.adapter["ADP_CS_1"]["Max Counter Sets"]
        if path["Counter ID"] >= sets:
            yield (f"Path with HopID {path.hop} uses counter {path['Counter ID']} but there are only"
                   f" {sets}")


@rule(Path, "5.3.2.1", severity="error", tbt3=True)
def path_credits(path):
    # These are used only in the lane adapters.
    if path.adapter.is_lane and path.is_dedicated and not path["Path Credits Allocated"]:
        yield f"Path with HopID {path.hop} has flow control but no credits"


@rule(Path, "8.2.2.1", severity="error")
def path_shared_buffers(path):
    if (path.adapter.lane == 0 and path.is_shared
            and not path.adapter["ADP_CS_3"]["Shared Buffering Capable"]):
        yield f"Path with HopID {path.hop} uses shared buffers but the port does not support them"


@rule(Port, "5.3.2.1", severity="error", tbt3=True)
def port_buffers(port):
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


@rule(Adapter, "5.3.2.1", severity="error")
def control_credits(adapter):
    if adapter.lane == 0 or adapter.is_host_interface:
        for path in adapter.paths():
            if path.hop == 0 and path["Path Credits Allocated"] < MIN_CONTROL_CREDITS:
                yield (f"Path 0 has {path['Path Credits Allocated']} credits, it must have at least"
                       f" {MIN_CONTROL_CREDITS}")
