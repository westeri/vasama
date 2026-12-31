#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Shows problems of a saved state. Exit status is 1 if there are any. Does not need the collector:

  tbdump --export state.json
  python3 -m vasama view --json state.json | examples/check-state.py
"""

import json
import sys

problems = [p for host in json.load(sys.stdin)["checks"] for p in host["findings"] if p["severity"] != "note"]
for p in problems:
    # Some of them are not about any router.
    print(" ".join(filter(None, (p["host"], p["node"]))) + f": {p['message']}")
sys.exit(1 if problems else 0)
