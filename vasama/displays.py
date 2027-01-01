# SPDX-License-Identifier: MIT
"""Monitors of the host and the modes they have.

These come from the graphics driver, and reading them does not wake it up. A monitor can have another
connector after it was disconnected. Serial numbers are not included.
"""

import pathlib
import re

DRM = pathlib.Path("/sys/class/drm")
DEBUGFS = pathlib.Path("/sys/kernel/debug/dri")

CARD = re.compile(r"card(\d+)")
NAME = b"\0\0\0\xfc\0"  # Descriptor of the EDID that has the name


def monitor_name(edid):
    """Returns name of the monitor, or the IDs if it does not have any. None if there is no EDID."""
    if len(edid) < 128:
        return None
    for i in range(54, 126, 18):
        if edid[i:i + 5] == NAME:
            name = edid[i + 5:i + 18].split(b"\n")[0].decode("ascii", "replace").strip()
            if name.isprintable() and name:
                return name
    vendor = int.from_bytes(edid[8:10], "big")
    letters = "".join(chr(ord("@") + (vendor >> shift & 31)) for shift in (10, 5, 0))
    return f"{letters} {int.from_bytes(edid[10:12], 'little'):04x}"


def find_modes(state):
    """Returns mode of each connector that is on, from the state in debugfs.

    The ones that are blank because nobody has used the host still have the mode.
    """
    modes, found = {}, {}
    name, values = None, {}

    def add():
        if name and name[0] == "crtc" and values.get("enable") == "1":
            mode = re.match(r'"(.*)": (\d+)', values.get("mode", ""))
            if mode:
                modes[name[1]] = f"{mode[1]}@{mode[2]}"
        elif name and name[0] == "connector":
            found[name[1]] = values.get("crtc")

    for line in state.splitlines():
        start = re.match(r"(\w+)\[\d+\]: (.*)", line)
        if start:
            add()
            name, values = start.groups(), {}
        elif value := re.match(r"\t(\w+)(?:=|: )(.*)", line):
            values[value[1]] = value[2]
    add()
    return {connector: modes[crtc] for connector, crtc in found.items() if crtc in modes}


def read():
    """Returns the monitors that are connected, None if it is not possible to know their modes."""
    found = []
    try:
        for card in sorted(DRM.iterdir()):
            match = CARD.fullmatch(card.name)
            if not match:
                continue
            connectors = [c for c in sorted(DRM.glob(f"{card.name}-*")) if (c / "status").read_text().strip() == "connected"]
            if not connectors:
                continue
            modes = find_modes((DEBUGFS / match[1] / "state").read_text(errors="replace"))
            for c in connectors:
                name = c.name.removeprefix(f"{card.name}-")
                found.append({"card": card.name, "connector": name, "monitor": monitor_name((c / "edid").read_bytes()),
                              "mode": modes.get(name)})
    except OSError:
        return None
    return found
