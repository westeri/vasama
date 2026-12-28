# SPDX-License-Identifier: MIT
"""Switches of the lab. To support a new one, put it to its own file here and to TYPES."""

import json

from .. import lab
from .base import Error, Switch
from .ft2232h import Ft2232h

TYPES = {t.type: t for t in (Ft2232h,)}
COMMON = {"type": str, "name": str}  # These are the same for all of them

__all__ = ["Error", "Switch", "TYPES", "create", "load"]


def create(settings):
    """Returns the switch. Raises ValueError if the settings are not valid."""
    kind = TYPES.get(str(settings.get("type"))) if isinstance(settings, dict) else None
    if not kind:
        raise ValueError(f"type of the switch must be one of {', '.join(TYPES)}")
    if not lab.matches(settings, {**COMMON, **kind.settings}) or not settings["name"]:
        raise ValueError("unexpected data")
    return kind(settings)


def load(path):
    """Returns the switches from the settings, there are none if there is no such file."""
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(found, list):
        raise ValueError("unexpected data")
    switches = {}
    for switch in map(create, found):
        if switch.name in switches:
            raise ValueError(f"there are two switches called {switch.name}")
        switches[switch.name] = switch
    return switches
