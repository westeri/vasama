# SPDX-License-Identifier: MIT
"""Certificates of the collector and adding them to the browsers.

Only uses commands that are in older OpenSSL and in LibreSSL of macOS as well.
"""

import datetime
import hashlib
import pathlib
import re
import secrets
import ssl
import subprocess
import sys
import tempfile

NAME = "vasama collector"
DAYS = 3650

CONFIG = """\
[ca]
default_ca = files
[files]
database = index
serial = serial
new_certs_dir = .
default_md = sha256
policy = policy
[policy]
commonName = supplied
[req]
distinguished_name = name
[name]
[authority]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
subjectAltName = {names}
[server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = {names}
"""


def create(directory, names):
    """Returns certificate of the authority, and key and certificate of the server.

    Browsers do not accept the same certificate both as an authority and for the server. The key
    that signs these is not kept, so the certificate that is imported to the browsers and given to
    the agents cannot be used to create certificates for other sites.
    """
    alternatives = []
    for name in names:
        if not re.fullmatch(r"[\w.:-]+", name, flags=re.ASCII):
            raise ValueError(f"invalid name: {name}")
        is_address = ":" in name or re.fullmatch(r"[\d.]+", name)
        alternatives.append(f"{'IP' if is_address else 'DNS'}:{name}")
    # Clocks of the hosts can be behind.
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    end = start + datetime.timedelta(days=DAYS)

    with tempfile.TemporaryDirectory(dir=directory) as work:
        path = pathlib.Path(work)
        (path / "config").write_text(CONFIG.format(names=", ".join(alternatives)), encoding="ascii")
        (path / "index").touch()
        (path / "serial").write_text(f"{secrets.randbits(120):032X}\n", encoding="ascii")

        def openssl(*args):
            subprocess.run(["openssl", *args], check=True, cwd=work, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, umask=0o077)

        for name, subject, signer in (
            ("authority", NAME, ["-selfsign"]), ("server", "vasama", ["-cert", "authority.pem"]),
        ):
            openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{name}.key")
            openssl("req", "-new", "-config", "config", "-key", f"{name}.key",
                    "-subj", f"/CN={subject}", "-out", f"{name}.csr")
            openssl("ca", "-batch", "-notext", "-config", "config", "-extensions", name,
                    "-startdate", f"{start:%y%m%d%H%M%SZ}", "-enddate", f"{end:%y%m%d%H%M%SZ}",
                    "-keyfile", "authority.key", *signer, "-in", f"{name}.csr",
                    "-out", f"{name}.pem")
        return ((path / "authority.pem").read_text(encoding="ascii"),
                (path / "server.key").read_text(encoding="ascii")
                + (path / "server.pem").read_text(encoding="ascii"))


def fingerprint(certificate):
    der = ssl.PEM_cert_to_DER_cert(certificate.read_text(encoding="ascii"))
    return hashlib.sha256(der).digest().hex(":").upper()


def url(certificate, port=8443):
    """Returns address of the collector, the first one that was given when it was created."""
    output = subprocess.run(
        ["openssl", "x509", "-in", certificate, "-noout", "-text"], check=True,
        stdin=subprocess.DEVNULL, capture_output=True, text=True,
    ).stdout
    name = re.search(r"Subject Alternative Name:[^\n]*\n\s*(?:DNS|IP Address):([^,\s]+)", output)[1]
    return f"https://{f'[{name}]' if ':' in name else name}:{port}"


def certutil(database, *args, **kwargs):
    try:
        return subprocess.run(["certutil", *args, "-d", f"sql:{database}", "-n", NAME],
                              stdin=subprocess.DEVNULL, **kwargs)
    except FileNotFoundError:
        sys.exit("Error: certutil is needed, it is in libnss3-tools or nss-tools")


class Nss:
    """Firefox and Chromium on Linux."""

    def __init__(self, database):
        self.name = database

    def remove(self):
        """Removes all our certificates, also the ones that are not used any more."""
        removed = False
        # There can be many with the same name and this removes one of them.
        while certutil(self.name, "-L", capture_output=True).returncode == 0:
            if certutil(self.name, "-D").returncode:
                sys.exit(f"Error: failed to remove the certificate from {self.name}")
            removed = True
        return removed

    def add(self, certificate):
        return certutil(self.name, "-A", "-t", "C,,", "-i", certificate).returncode == 0


class Keychain:
    """All the browsers on macOS."""

    def __init__(self, path):
        self.name = path

    def remove(self):
        removed = False
        while subprocess.run(["security", "find-certificate", "-c", NAME, self.name],
                             capture_output=True).returncode == 0:
            if subprocess.run(["security", "delete-certificate", "-c", NAME, "-t",
                               self.name]).returncode:
                sys.exit(f"Error: failed to remove the certificate from {self.name}")
            removed = True
        return removed

    def add(self, certificate):
        return subprocess.run(["security", "add-trusted-cert", "-r", "trustRoot", "-p", "ssl",
                               "-k", self.name, certificate]).returncode == 0


def stores():
    """Returns where the browsers of the current user keep their certificates."""
    home = pathlib.Path.home()
    if sys.platform == "darwin":
        return [Keychain(home / "Library/Keychains/login.keychain-db")]
    found = [
        Nss(path.parent)
        for pattern in (".mozilla/firefox/*/cert9.db", ".config/mozilla/firefox/*/cert9.db",
                        "snap/firefox/common/.mozilla/firefox/*/cert9.db",
                        ".pki/nssdb/cert9.db", "snap/chromium/current/.pki/nssdb/cert9.db")
        for path in sorted(home.glob(pattern))
    ]
    if not found:
        sys.exit("Error: no browsers found")
    return found


def trust(certificate):
    """Adds the certificate to the browsers of the current user, replaces the previous one."""
    for store in stores():
        removed = store.remove()
        if not store.add(certificate):
            sys.exit(f"Error: failed to add the certificate to {store.name}")
        print(f"{'Replaced in' if removed else 'Added to'} {store.name}")
    print("Restart the browser if it is running")


def untrust():
    """Removes the certificate from the browsers of the current user."""
    for store in stores():
        print(f"{'Removed from' if store.remove() else 'Not in'} {store.name}")
    print("Restart the browser if it is running")
