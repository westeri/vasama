# SPDX-License-Identifier: MIT
"""People who can use the page. Only the collector uses this.

The passwords are random and long, so there is no need to make checking of them slow.
"""

import hashlib
import hmac
import re
import secrets

NAME = re.compile(r"[\w.@-]{1,32}", re.ASCII)


def digest(password):
    return hashlib.sha256(password).hexdigest()


def create(known, name, changes):
    """Adds the user, or changes the password if there is one already. Returns the password."""
    if not NAME.fullmatch(name):
        raise ValueError("the name can have only letters, numbers and . _ - @")
    password = secrets.token_urlsafe(16)
    known[name] = {"password": digest(password.encode()), "changes": changes}
    return password


def is_right(known, name, password):
    # An unknown one takes the same time.
    return hmac.compare_digest(digest(password), known.get(name, {}).get("password", "")) and name in known


def can_change(known, name):
    return known.get(name, {}).get("changes") is True
