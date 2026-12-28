# SPDX-License-Identifier: MIT
"""Tests of the links and hosts. To add one, put it to its own file here and to TESTS."""

from .. import lab, links
from ..links import Refused
from .data import DataTest
from .link import LinkTest
from .reset import ResetTest
from .suspend import SuspendTest

TESTS = {t.name: t for t in (LinkTest, DataTest, ResetTest, SuspendTest)}
LINK_SPEC = {"test": str, "host": str, "device": str, "adapter": lab.OPTIONAL_INT, "settings": None}
HOST_SPEC = {"test": str, "hosts": [str], "settings": None}
SPEC = (LINK_SPEC, HOST_SPEC)


def check(spec):
    """Returns all the settings of a test. Raises ValueError if it is not valid."""
    if not lab.matches(spec, SPEC):
        raise ValueError("unexpected data")
    if spec["test"] not in TESTS:
        raise ValueError("no such test")
    of_hosts = TESTS[spec["test"]].of_hosts
    if of_hosts != ("hosts" in spec):
        raise ValueError(f"this is a test of {'hosts' if of_hosts else 'a link'}")
    if of_hosts and (not spec["hosts"] or len(set(spec["hosts"])) < len(spec["hosts"])):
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
    if test.of_hosts:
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
    """Returns names of the tests that can be run on each port and host."""
    def possible(target, of_hosts):
        names = []
        for name, test in TESTS.items():
            if test.of_hosts != of_hosts:
                continue
            try:
                test.check(data, target)
            except Refused:
                continue
            names.append(name)
        return names

    found = {h["name"]: possible(h, True) for h in data["hosts"]}
    for link in links.links(data):
        names = possible(link, False)
        for e in link["ends"]:
            found[f"{e['host']} {e['node']} {e['adapter']}"] = names
    return found
