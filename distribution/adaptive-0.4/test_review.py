"""Regression tests for the native archive review checks."""
from io import BytesIO
from pathlib import Path
import tarfile
import tempfile
import unittest

from check import PREFIX, check_lock, inspect
from prepare import HERE, split_once


class ReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stage = self.root / "stage"
        self.stage.mkdir()
        self.manifest = (HERE / "Cargo.toml.in").read_bytes()
        (self.stage / "Cargo.toml").write_bytes(self.manifest)
        (self.stage / "NOTICE").write_bytes(b"expected")
        self.entries = [
            ("Cargo.toml", b"""[package]
name = "hol-ark30-adaptive"
version = "0.4.0"
license = "Apache-2.0"
build = false

[dependencies]
ark30-core = { package = "hol-ark30-core", version = "=0.2.0" }
"""),
            ("Cargo.toml.orig", self.manifest),
            ("NOTICE", b"expected"),
        ]

    def check(self, entries):
        archive = self.root / "test.crate"
        with tarfile.open(archive, "w:gz") as stream:
            for name, content in entries:
                info = tarfile.TarInfo(PREFIX + "/" + name)
                if content is None:
                    info.type = tarfile.SYMTYPE
                    info.linkname = "../NOTICE"
                    stream.addfile(info)
                else:
                    info.size = len(content)
                    stream.addfile(info, BytesIO(content))
        return inspect(archive, self.stage)

    def test_members(self):
        self.assertEqual(self.check(self.entries), 3)
        for bad in ([], [("NOTICE", b"changed")], [("NOTICE", None)],
                    [("NOTICE", b"expected")] * 2,
                    [("NOTICE", b"expected"), ("../unexpected", b"")]):
            with self.subTest(entries=bad), self.assertRaises(ValueError):
                self.check(self.entries[:-1] + bad)

    def test_normalized_manifest(self):
        data = self.entries[0][1]
        for old, new in ((b"build = false", b'build = "build.rs"'),
                         (b'license = "Apache-2.0"', b'license = "MIT"'),
                         (b'0.4.0', b'0.4.1'),
                         (b'version = "=0.2.0"', b'path = "../local"')):
            with self.subTest(field=old), self.assertRaises(ValueError):
                self.check([("Cargo.toml", data.replace(old, new)), *self.entries[1:]])

    def test_dependency_identity(self):
        self.assertGreater(check_lock(HERE / "Cargo.lock.in"), 0)
        bad = self.root / "lock"
        bad.write_text((HERE / "Cargo.lock.in").read_text().replace(
            'checksum = "', 'checksum = "0', 1))
        with self.assertRaises(ValueError):
            check_lock(bad)

    def test_projection_boundary(self):
        self.assertEqual(split_once("a::b", "::"), ["a", "b"])
        for changed in ("absent", "twice::here::"):
            with self.assertRaises(ValueError):
                split_once(changed, "::")


if __name__ == "__main__":
    unittest.main()
