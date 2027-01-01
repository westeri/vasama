# SPDX-License-Identifier: MIT
"""Runs a program when a test ends, a kernel crashes or an error is found, so that nobody needs to look at the page."""

import queue
import shutil
import subprocess
import sys
import threading

MAX_WAITING = 100
TIMEOUT = 60
MAX_AGE = 24 * 3600  # Old crashes can be found when a host is connected for the first time


class Notifier:
    """The program gets what happened and a title as arguments, and the rest from the standard input.

    It is run one at a time in the background so it can be slow.
    """

    def __init__(self, program=None):
        self.program = shutil.which(program) if program else None
        if program and not self.program:
            raise ValueError(f"cannot run {program}")
        self.waiting = queue.Queue(MAX_WAITING)
        if self.program:
            threading.Thread(target=self.serve, daemon=True).start()

    def send(self, kind, title, text):
        """Kind is passed, failed, crash or problem."""
        if not self.program:
            return
        try:
            self.waiting.put_nowait((kind, title, text))
        except queue.Full:
            print(f"Too many notifications, dropped: {title}", file=sys.stderr)

    def serve(self):
        while True:
            self.run(*self.waiting.get())
            self.waiting.task_done()

    def run(self, kind, title, text):
        # There is no shell and these come from the hosts, so remove what the program could take as something else.
        title = " ".join("".join(c if c.isprintable() else " " for c in title).split())
        try:
            result = subprocess.run([self.program, kind, title], input=f"{text}\n".encode(errors="replace"),
                                    timeout=TIMEOUT)
            problem = f"exit status {result.returncode}" if result.returncode else ""
        except (OSError, ValueError, subprocess.TimeoutExpired) as err:
            problem = str(err)
        if problem:
            print(f"Could not notify about {title}: {problem}", file=sys.stderr)
