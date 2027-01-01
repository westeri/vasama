# SPDX-License-Identifier: MIT
"""Command line of vasama."""

import argparse
import importlib.util
import json
import os
import pathlib
import sys

from . import lab, page, version


def parse_state(arg):
    name, separator, path = arg.partition("=")
    if separator:
        return name, path
    return pathlib.Path(arg).name.split(".")[0], arg


def data_directory():
    base = os.environ.get("XDG_DATA_HOME") or pathlib.Path.home() / ".local/share"
    return pathlib.Path(base) / "vasama"


def view(args):
    from . import checks, kernellog, registers, topology, traces

    states = {}
    for arg in args.state:
        name, path = parse_state(arg)
        if name in states:
            sys.exit(f"Error: more than one host called {name}, use NAME=FILE")
        try:
            states[name] = topology.read_state(path)
        except (OSError, EOFError, UnicodeDecodeError) as err:
            sys.exit(f"Error: failed to read {path}: {err}")

    combined = lab.combine([topology.host(name, state) for name, state in states.items()])
    combined["log"] = sorted(
        ({"host": name, **{k: m[k] for k in ("time", "timestamp", "level", "text")}}
         for name, state in states.items() for m in kernellog.from_state(state)),
        key=lambda m: m["time"])
    combined["checks"] = [checks.add_kernel(checks.from_state(name, state), kernellog.from_state(state))
                          for name, state in states.items()]
    if not args.json:
        combined["registers"] = [r for name, state in states.items()
                                 for r in registers.from_state(name, state)]
        found = (traces.from_state(name, state) for name, state in states.items())
        combined["traces"] = [t for t in found if t]
    output = json.dumps(combined, indent=2) + "\n" if args.json else page.render(combined)
    if args.output == "-":
        sys.stdout.write(output)
    else:
        pathlib.Path(args.output).write_text(output, encoding="utf-8")


def agent(args):
    # The rest work without tbtools.
    from . import agent as module

    module.run(args)


def collector(name):
    """Returns command of the collector."""
    def run(args):
        # The hosts may not have what this needs, such as sqlite3.
        from . import collector as module

        getattr(module, name)(args)
    return run


def add_collector(commands):
    parser = commands.add_parser("collector", help="collect topologies of the hosts and show them")
    parser.add_argument("-d", "--directory", default=data_directory(),
                        help="where the certificate and the approved agents are kept")
    commands = parser.add_subparsers(required=True)

    command = commands.add_parser("init", help="create certificate and password")
    command.add_argument("name", nargs="*", metavar="ADDRESS",
                         help="name or IP address of this system that the agents and browsers use, "
                              "found out by default")
    command.set_defaults(run=collector("create"))

    command = commands.add_parser("run", help="run the collector")
    command.add_argument("-a", "--address", default="", help="address to listen, all by default")
    command.add_argument("-p", "--port", type=int, default=8443)
    command.add_argument("-n", "--notify", metavar="PROGRAM",
                         help="run this when a test has ended or a kernel crashed, with passed, failed or crash and "
                              "a title as arguments, and the details in the standard input")
    command.set_defaults(run=collector("run"))

    command = commands.add_parser("reset", help="remove everything that has been collected")
    command.add_argument("-y", "--yes", action="store_true", help="do not ask")
    command.set_defaults(run=collector("reset"))

    command = commands.add_parser("agents", help="list approved and waiting agents")
    command.set_defaults(run=collector("agents"))

    command = commands.add_parser("approve", help="approve an agent")
    command.add_argument("id", help="ID that the agent shows")
    command.add_argument("name", help="what to call the host")
    command.set_defaults(run=collector("approve"))

    command = commands.add_parser("remove", help="remove an approved agent")
    command.add_argument("id")
    command.set_defaults(run=collector("remove"))

    command = commands.add_parser("users", help="list the users")
    command.set_defaults(run=collector("list_users"))

    command = commands.add_parser("add-user", help="add a user, or change the password of one")
    command.add_argument("name")
    command.add_argument("--allow-changes", action="store_true",
                         help="allow running tests and changing things on the hosts, not only looking")
    command.set_defaults(run=collector("add_user"))

    command = commands.add_parser("remove-user", help="remove a user")
    command.add_argument("name")
    command.set_defaults(run=collector("remove_user"))

    command = commands.add_parser("trust", help="add the certificate to your browsers")
    command.set_defaults(run=collector("trust"))

    command = commands.add_parser("untrust", help="remove the certificate from your browsers")
    command.set_defaults(run=collector("untrust"))

    command = commands.add_parser("install", help="install the agent to an image")
    command.add_argument("output", metavar="DIRECTORY", help="root directory of the image")
    command.add_argument("--url", help="address of the collector, https://HOST[:PORT], "
                                       "the first one in the certificate by default")
    command.add_argument("--allow-changes", action="store_true",
                         help="allow changes on the hosts that use the image")
    command.add_argument("--allow-register-writes", action="store_true",
                         help="allow writing registers on the hosts that use the image")
    command.set_defaults(run=collector("install"))


def client(name):
    """Returns command that uses the running collector."""
    def run(args):
        from . import client as module

        getattr(module, name)(args)
    return run


def add_common(command, json=True):
    if json:
        command.add_argument("--json", action="store_true", help="write everything as JSON")
    command.add_argument("-d", "--directory", default=data_directory(),
                         help="directory of the collector")
    command.add_argument("--url", help="address of the collector, https://HOST[:PORT]")


def add_switch(commands):
    parser = commands.add_parser(
        "switch", help="connect a port of a switch, the collector must be running on this system")
    parser.add_argument("name", nargs="?", help="name of the switch, shows all of them if not given")
    parser.add_argument("port", nargs="?", help="port to connect, or off")
    add_common(parser)
    parser.set_defaults(run=client("switch"), parser=parser)


def add_outlet(commands):
    parser = commands.add_parser(
        "outlet", help="turn an outlet of a power strip on or off, the collector must be running on this system")
    parser.add_argument("name", nargs="?", help="host or device in the outlet, shows all of them if not given")
    parser.add_argument("action", nargs="?", choices=("on", "off", "cycle"), help="cycle is off and then on")
    add_common(parser)
    parser.set_defaults(run=client("outlet"), parser=parser)


def add_problems(commands):
    parser = commands.add_parser(
        "problems", help="show problems of the hosts, the collector must be running on this system",
        description="Exit status is 0 if there are none, 1 if there are and 2 if it is not known. Notes are not counted.")
    parser.add_argument("hosts", nargs="*", metavar="host", help="name of the host, all of them by default")
    add_common(parser)
    parser.set_defaults(run=client("show_problems"))


def add_state(commands):
    parser = commands.add_parser(
        "state", help="save full state of a host, the collector must be running on this system")
    parser.add_argument("host", help="name of the host")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write it to this file or directory too, for tbdump --input. - is standard output")
    parser.add_argument("-a", "--all", action="store_true", help="include sideband registers, trace and kernel log")
    add_common(parser, json=False)
    parser.set_defaults(run=client("save_state"))


def add_report(commands):
    parser = commands.add_parser(
        "report", help="create a report, the collector must be running on this system",
        description="The report is about the latest test if there are no hosts.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("hosts", nargs="*", metavar="host", default=[], help="report how these are now")
    group.add_argument("-t", "--test", type=int, metavar="ID", help="report this test, see test results")
    parser.add_argument("-b", "--before", type=int, default=600, metavar="SECONDS",
                        help="how much of the history and kernel log of the hosts to include, 600 by default")
    parser.add_argument("-o", "--output", default=".", metavar="FILE",
                        help="file or directory where the page is written, this one by default. - is standard output")
    add_common(parser, json=False)
    parser.set_defaults(run=client("create_report"))


def add_test(commands):
    from . import tests

    parser = commands.add_parser(
        "test", help="test links and show the results, the collector must be running on this system",
        description="Exit status is 0 if the test passed, 1 if it failed and 2 if it could not be run "
                    "or was stopped.")
    commands = parser.add_subparsers(dest="test", required=True)
    for name, found in tests.TESTS.items():
        command = commands.add_parser(name, help=found.help)
        if found.target == "switch":
            command.add_argument("switch", help="name of the switch")
        elif found.target == "hosts":
            command.add_argument("hosts", nargs="+", metavar="host", help="name of the host, all of them are "
                                                                          "tested at the same time")
        else:
            command.add_argument("host", help="name of the host")
            command.add_argument("place", metavar="PORT",
                                 help="lane adapter of a router such as 0-0:1, or a device such as 0-1 for the "
                                      "link to it")
        for setting in found.all_settings():
            setting.add_option(command)
        command.add_argument("-q", "--quiet", action="store_true", help="do not show the progress")
        add_common(command)
        command.set_defaults(run=client("run"))

    command = commands.add_parser("list", help="list the hosts and links, and the tests that can be run on them")
    add_common(command)
    command.set_defaults(run=client("show"))
    command = commands.add_parser("results", help="list the tests that have been run, or show one of them")
    command.add_argument("id", nargs="?", type=int, help="number of the test in the list")
    add_common(command)
    command.set_defaults(run=client("show"))


def main():
    parser = argparse.ArgumentParser(prog="vasama", description=__doc__)
    parser.add_argument("--version", action="version", version=f"vasama {version.version()}")
    commands = parser.add_subparsers(required=True)

    command = commands.add_parser("view", help="show topology of saved states")
    command.add_argument("state", nargs="+", metavar="[NAME=]FILE",
                         help="output of tbdump --export, can be compressed with gzip")
    command.add_argument("-o", "--output", default="-", metavar="FILE",
                         help="where to write the page, standard output by default")
    command.add_argument("--json", action="store_true",
                         help="write the topology as JSON instead of a page")
    command.set_defaults(run=view)

    command = commands.add_parser("agent", help="send topology of this host to the collector")
    command.add_argument("-c", "--collector", required=True, metavar="URL",
                         help="address of the collector, https://HOST[:PORT]")
    command.add_argument("--ca", required=True, metavar="FILE",
                         help="certificate of the collector")
    group = command.add_mutually_exclusive_group()
    group.add_argument("--key", default="/var/lib/vasama/agent.key", metavar="FILE",
                       help="key that identifies this host, created if there is none")
    group.add_argument("--secret", metavar="FILE",
                       help="create the key from this and UUID of the system instead")
    command.add_argument("--user", default="nobody", help="user that the network process runs as")
    command.add_argument("--allow-changes", action="store_true",
                         help="allow changes from the page, such as port reset, margining, tracing and suspend")
    command.add_argument("--allow-register-writes", action="store_true",
                         help="allow writing any register from the page, this can hang the host")
    command.add_argument("--short-log", action="store_true",
                         help="send only messages about USB4 and PCI, and warnings, from the kernel log")
    # This is the default now, but it can be in the configuration of the hosts.
    command.add_argument("--full-log", action="store_true", help=argparse.SUPPRESS)
    command.add_argument("--input", metavar="FILE",
                         help="send saved state instead, output of tbdump --export")
    command.set_defaults(run=agent)

    add_collector(commands)
    # The hosts have only what the agent needs.
    if importlib.util.find_spec(".tests", __package__):
        add_test(commands)
        add_switch(commands)
        add_outlet(commands)
        add_problems(commands)
        add_state(commands)
        add_report(commands)

    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
