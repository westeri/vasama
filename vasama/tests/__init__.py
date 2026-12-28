# SPDX-License-Identifier: MIT
"""Tests of the links. To add one, put it to its own file here and to TESTS."""

from .. import lab, links
from ..links import Refused
from .data import DataTest
from .link import LinkTest
from .reset import ResetTest

TESTS = {t.name: t for t in (LinkTest, DataTest, ResetTest)}
SPEC = {"test": str, "host": str, "device": str, "adapter": lab.OPTIONAL_INT, "settings": None}


def check(spec):
    """Returns all the settings of a test. Raises ValueError if it is not valid."""
    if not lab.matches(spec, SPEC):
        raise ValueError("unexpected data")
    if spec["test"] not in TESTS:
        raise ValueError("no such test")
    known = {s.name: s for s in TESTS[spec["test"]].all_settings()}
    given = spec["settings"]
    if not isinstance(given, dict) or given.keys() - known.keys():
        raise ValueError("no such setting")
    for name, value in given.items():
        if not known[name].is_valid(value):
            raise ValueError(f"invalid {name.replace('_', ' ')}")
    return {**{name: s.default for name, s in known.items()}, **given}


def create(collector, data, spec, who):
    """Returns the test. Raises Refused if it is not possible to run it."""
    settings = check(spec)
    test = TESTS[spec["test"]]
    link = links.find_link(data, spec["host"], spec["device"], spec["adapter"])
    test.check(data, link)
    return test(collector, data, link, settings, who)


def available(data):
    """Returns names of the tests that can be run on each port."""
    found = {}
    for link in links.links(data):
        names = []
        for name, test in TESTS.items():
            try:
                test.check(data, link)
            except Refused:
                continue
            names.append(name)
        for e in link["ends"]:
            found[f"{e['host']} {e['node']} {e['adapter']}"] = names
    return found
