# SPDX-License-Identifier: MIT
"""Tests that the version is the tag or the commit."""

import io
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

from vasama import version

ROOT = pathlib.Path(__file__).parent.parent


@unittest.skipUnless(shutil.which("git"), "needs git")
class Version(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name) / "repository"
        (self.root / "vasama").mkdir(parents=True)
        for name in (".gitattributes", "vasama/version.py"):
            shutil.copy(ROOT / name, self.root / name)
        source = self.root / "vasama/version.py"
        line = f'ARCHIVE = "{version.ARCHIVE}"'
        original = 'ARCHIVE = "$Format:%(describe:tags,match=v*) %h$"'  # These tests may run from an archive
        source.write_text(source.read_text(encoding="utf-8").replace(line, original), encoding="utf-8")
        self.git("init", "-q")
        self.git("add", ".")
        self.commit()

    def git(self, *args):
        return subprocess.run(["git", "-C", self.root, "-c", "user.name=a", "-c", "user.email=a@example.com",
                               "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
                              check=True, stdout=subprocess.PIPE).stdout

    def commit(self):
        self.git("commit", "-q", "--allow-empty", "-m", "test")
        return self.git("rev-parse", "--short", "HEAD").decode().strip()

    def shown(self, root=None):
        return subprocess.run([sys.executable, "-B", "-c", "import version; print(version.version())"],
                              cwd=(root or self.root) / "vasama", check=True, stdout=subprocess.PIPE,
                              text=True).stdout.strip()

    def archive(self):
        """Returns what the one that is downloaded without git shows."""
        with tempfile.TemporaryDirectory() as directory:
            with tarfile.open(fileobj=io.BytesIO(self.git("archive", "HEAD"))) as tar:
                (pathlib.Path(directory) / "vasama").mkdir()
                contents = tar.extractfile("vasama/version.py").read()
            (pathlib.Path(directory) / "vasama/version.py").write_bytes(contents)
            return self.shown(pathlib.Path(directory))

    def test_version(self):
        commit = self.commit()
        self.git("tag", "other")
        self.assertEqual(self.shown(), commit)
        self.assertEqual(self.archive(), commit)
        self.git("tag", "v0.1.0")
        self.assertEqual(self.shown(), "v0.1.0")
        self.assertEqual(self.archive(), "v0.1.0")
        later = f"v0.1.0-1-g{self.commit()}"
        self.assertEqual(self.shown(), later)
        self.assertEqual(self.archive(), later)
        with open(self.root / "vasama/version.py", "a", encoding="utf-8") as file:
            file.write("\n")
        self.assertEqual(self.shown(), f"{later}-dirty")

    def test_without_git(self):
        shutil.rmtree(self.root / ".git")
        self.assertEqual(self.shown(), "unknown")


if __name__ == "__main__":
    unittest.main()
