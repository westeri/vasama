# SPDX-License-Identifier: MIT
"""Creates the page that shows the topology."""

import json
import pathlib

TEMPLATE = pathlib.Path(__file__).with_name("page.html")


def render(lab):
    # Names of the devices can have anything so make sure they cannot end the script.
    data = json.dumps(lab, separators=(",", ":")).replace("<", "\\u003c")
    return TEMPLATE.read_text(encoding="utf-8").replace("@LAB@", data)
