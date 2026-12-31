# SPDX-License-Identifier: MIT
"""What is common to all power strips. Each outlet can be turned on and off."""

import contextlib
import threading


class Error(Exception):
    """The power strip does not work."""


class Strip:
    """One type of power strip. All of these raise Error if it does not work."""

    type = ""
    settings = {}  # What is needed in addition to the type, name and outlets, see lab.matches()
    numbers = ()  # All the outlets it has

    def __init__(self, settings):
        """Raises ValueError if the settings are not valid."""
        self.name, self.outlets = settings["name"], settings["outlets"]  # Number: what is connected there
        if (not isinstance(self.outlets, dict) or not self.outlets or not self.outlets.keys() <= set(self.numbers)
                or not all(isinstance(name, str) and name for name in self.outlets.values())):
            raise ValueError(f"outlets of {self.name} must be some of {', '.join(self.numbers)} with names")
        self.lock = threading.Lock()

    def open(self):
        """Called before the ones below, and close() after them."""

    def is_on(self, outlet):
        raise NotImplementedError

    def turn(self, outlet, on):
        raise NotImplementedError

    def close(self):
        """Not called if open() failed."""

    @contextlib.contextmanager
    def opened(self):
        with self.lock:
            self.open()
            with contextlib.closing(self):
                yield

    def read(self):
        """Returns which of the outlets are on."""
        with self.opened():
            return {outlet: self.is_on(outlet) for outlet in self.outlets}

    def set(self, outlet, on):
        """Turns the outlet on or off, and checks that it really changed."""
        with self.opened():
            self.turn(outlet, on)
            if self.is_on(outlet) != on:
                raise Error(f"outlet {outlet} of {self.name} did not turn {'on' if on else 'off'}")
