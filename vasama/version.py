# SPDX-License-Identifier: MIT
"""Tells which version this is, from the tag or commit in git."""

import functools
import pathlib
import subprocess

# Git fills this in the archives, and the install for the hosts.
ARCHIVE = "$Format:%(describe:tags,match=v*) %h$"


@functools.lru_cache(maxsize=None)
def version():
    """Returns the tag, or the commit if there is no tag.

    This is read only once so that it does not change if the files do.
    """
    if not ARCHIVE.startswith("$"):
        return ARCHIVE.split()[0]
    root = pathlib.Path(__file__).resolve().parent.parent
    if (root / ".git").exists():  # Otherwise git could find some other repository
        try:
            return subprocess.run(
                ["git", "--no-optional-locks", "-C", root, "describe", "--tags", "--match", "v*", "--always", "--dirty"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10, check=True).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    return "unknown"
