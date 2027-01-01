# SPDX-License-Identifier: MIT
"""Saves everything tbtools can read from a host, the same as tbdump --export.

The collector and the agent both use this.
"""

import contextlib
import json

from . import lab, traces

COMMAND = {"operation": str, "sideband": bool, "trace": bool, "log": bool}
PLAIN = {"operation": "state", "sideband": False, "trace": False, "log": False}
RESULT = {"id": str, "done": bool, "message": str, "state": lab.OPTIONAL_STR}


def is_read(command):
    return isinstance(command, dict) and command.get("operation") == "state"


def check(command):
    """Raises ValueError if this is not what can be asked."""
    if not is_read(command) or not lab.matches(command, COMMAND):
        raise ValueError("unexpected data")


def check_state(contents):
    """Raises ValueError if this does not look like a saved state."""
    state = json.loads(contents)
    if (not isinstance(state, dict) or not lab.matches(state.get("format"), int)
            or not lab.matches(state.get("devices"), [None])):
        raise ValueError("not a saved state")


@contextlib.contextmanager
def parsing():
    """Raises ValueError if tbtools does not expect what is in the state.

    It can panic then, and that is not an Exception. The type of it is not available anywhere.
    """
    try:
        yield
    except BaseException as err:
        if type(err).__name__ != "PanicException":
            raise
        raise ValueError(f"tbtools could not read the state: {err}"[:200]) from None


def to_line(state):
    """Returns the state in one line."""
    # Strings in JSON cannot have these.
    return state.to_json().replace("\n", "")


def read(command):
    """Reads the state of this host. Needs root."""
    import tbtools

    check(command)
    if traces.is_enabled():
        raise ValueError("not possible when tracing")
    return to_line(tbtools.State.capture(
        sideband=command["sideband"], trace=command["trace"], dmesg=command["log"]))
