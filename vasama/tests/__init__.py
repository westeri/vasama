# SPDX-License-Identifier: MIT
"""Tests of the links, hosts and switches. To add one, put it to its own file here and to TESTS."""

from .. import lab, links
from ..links import Refused
from .data import DataTest
from .disk import DiskTest
from .display import DisplayTest
from .hibernate import HibernateTest
from .link import LinkTest
from .plug import PlugTest
from .powercut import PowerCutTest
from .reboot import RebootTest
from .reset import ResetTest
from .suspend import SuspendTest
from .swap import SwapTest

TESTS = {t.name: t for t in (
    LinkTest, DataTest, DiskTest, ResetTest, SuspendTest, HibernateTest, RebootTest, PowerCutTest,
    DisplayTest, PlugTest, SwapTest)}
LINK_SPEC = {"test": str, "host": str, "device": str, "adapter": lab.OPTIONAL_INT, "settings": None}
HOST_SPEC = {"test": str, "hosts": [str], "settings": None}
SWITCH_SPEC = {"test": str, "switch": str, "settings": None}
SPEC = (LINK_SPEC, HOST_SPEC, SWITCH_SPEC)
TARGETS = {"link": "a link", "hosts": "hosts", "switch": "a switch"}


def check(spec):
    """Returns all the settings of a test. Raises ValueError if it is not valid."""
    if not lab.matches(spec, SPEC):
        raise ValueError("unexpected data")
    if spec["test"] not in TESTS:
        raise ValueError("no such test")
    target = TESTS[spec["test"]].target
    if target != next((t for t in ("hosts", "switch") if t in spec), "link"):
        raise ValueError(f"this is a test of {TARGETS[target]}")
    if target == "hosts" and (not spec["hosts"] or len(set(spec["hosts"])) < len(spec["hosts"])):
        raise ValueError("each host must be there once")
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
    if test.target == "switch":
        switch = next((s for s in data["switches"] if s["name"] == spec["switch"]), None)
        if not switch:
            raise Refused(f"there is no switch called {spec['switch']}")
        test.check(data, switch)
        return test(collector, data, switch, settings, who)
    if test.target == "hosts":
        hosts = {h["name"]: h for h in data["hosts"]}
        for name in spec["hosts"]:
            if name not in hosts:
                raise Refused(f"there is no host called {name}")
            test.check(data, hosts[name])
        return test(collector, data, spec["hosts"], settings, who)
    link = links.find_link(data, spec["host"], spec["device"], spec["adapter"])
    test.check(data, link)
    return test(collector, data, link, settings, who)


def available(data):
    """Returns names of the tests that can be run on each port, host and switch."""
    def possible(found, target):
        names = []
        for name, test in TESTS.items():
            if test.target != target:
                continue
            try:
                test.check(data, found)
            except Refused:
                continue
            names.append(name)
        return names

    found = {h["name"]: possible(h, "hosts") for h in data["hosts"]}
    found.update({f"switch {s['name']}": possible(s, "switch") for s in data.get("switches", [])})
    for link in links.links(data):
        names = possible(link, "link")
        for e in link["ends"]:
            found[f"{e['host']} {e['node']} {e['adapter']}"] = names
    return found
