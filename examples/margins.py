#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Writes margins of a link test as CSV:

  python3 -m vasama test link host1 0-0:1 --json | examples/margins.py > margins.csv
  python3 -m vasama test results 12 --json | examples/margins.py > margins.csv
"""

import csv
import json
import sys

output = csv.writer(sys.stdout, lineterminator="\n")
output.writerow(("receiver", "training", "lane", "margin", "eye", "value", "unit"))
for receiver in json.load(sys.stdin)["results"]["receivers"]:
    for run in receiver["runs"]:
        for m in run["margins"]:
            output.writerow((receiver["name"], run["training"], m["lane"], m["margin"], m["eye"], m["value"], m["unit"]))
