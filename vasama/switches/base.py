# SPDX-License-Identifier: MIT
"""What is common to all switches that connect one USB Type-C plug to one of many receptacles."""

import contextlib
import time

OFF_TIME = 1  # The other end has to see the disconnect


class Error(Exception):
    """The switch does not work."""


class Switch:
    """One type of switch. All of these raise Error if the switch does not work."""

    type = ""
    settings = {}  # What is needed in addition to the type and name, see lab.matches()
    ports = ()  # Names of the ports

    def __init__(self, settings):
        """Raises ValueError if the settings are not valid."""
        self.name = settings["name"]

    def identity(self):
        """Returns what is different each time the switch gets power, empty if it is not there now.

        What is connected is not known after this changes. None if there is no way to tell.
        """
        return None

    def open(self):
        """Called before select(), and close() after it. What is connected must stay after that."""

    def select(self, port):
        """Connects the port, or nothing if it is None."""
        raise NotImplementedError

    def close(self):
        """Not called if open() failed."""

    def connect(self, port):
        """Connects the port, or nothing if it is None."""
        if port is not None and port not in self.ports:
            raise ValueError(f"there is no port {port} in {self.name}")
        self.open()
        with contextlib.closing(self):
            # Two ports must never be connected at the same time.
            self.select(None)
            if port is not None:
                time.sleep(OFF_TIME)
                self.select(port)
