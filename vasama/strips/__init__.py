# SPDX-License-Identifier: MIT
"""Power strips of the lab. To support a new one, put it to its own file here and to TYPES."""

import json

from .. import lab
from .base import Error, Strip
from .sispm import SisPm

TYPES = {t.type: t for t in (SisPm,)}
COMMON = {"type": str, "name": str, "outlets": None}  # These are the same for all of them

__all__ = ["Error", "Strip", "TYPES", "create", "load"]


def create(settings):
    """Returns the power strip. Raises ValueError if the settings are not valid."""
    kind = TYPES.get(str(settings.get("type"))) if isinstance(settings, dict) else None
    if not kind:
        raise ValueError(f"type of the power strip must be one of {', '.join(TYPES)}")
    if not lab.matches(settings, {**COMMON, **kind.settings}) or not settings["name"]:
        raise ValueError("unexpected data")
    return kind(settings)


def load(path):
    """Returns the power strips from the settings, there are none if there is no such file."""
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(found, list):
        raise ValueError("unexpected data")
    strips, used = {}, set()
    for strip in map(create, found):
        if strip.name in strips:
            raise ValueError(f"there are two power strips called {strip.name}")
        # Otherwise it is not known which one of them turns the host off.
        for name in strip.outlets.values():
            if name in used:
                raise ValueError(f"{name} is in two outlets")
            used.add(name)
        strips[strip.name] = strip
    return strips
