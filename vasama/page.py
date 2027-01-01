# SPDX-License-Identifier: MIT
"""Creates the page that shows the topology."""

import json
import pathlib

from .version import version

TEMPLATE = pathlib.Path(__file__).with_name("page.html")
WIDTH = 200


def readable(data, indent=""):
    """Returns the JSON so that it is easy to read.

    Everything that is short is on one line, and what has nothing inside it such as the log messages.
    """
    line = json.dumps(data)
    values = data.values() if isinstance(data, dict) else data if isinstance(data, list) else ()
    if len(indent) + len(line) <= WIDTH or not any(isinstance(v, (dict, list)) for v in values):
        return line
    inner = indent + "  "
    if isinstance(data, dict):
        items, (begin, end) = (f"{json.dumps(k)}: {readable(v, inner)}" for k, v in data.items()), "{}"
    else:
        items, (begin, end) = (readable(v, inner) for v in data), "[]"
    return begin + ",".join(f"\n{inner}{i}" for i in items) + f"\n{indent}{end}"


def render(lab, is_readable=False):
    """The one that is given to others is readable without the browser too."""
    data = readable(lab) if is_readable else json.dumps(lab, separators=(",", ":"))
    # Names of the devices can have anything so make sure they cannot end the script.
    data = data.replace("<", "\\u003c")
    return TEMPLATE.read_text(encoding="utf-8").replace("@VERSION@", version()).replace("@LAB@", data)
