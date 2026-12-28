"""Negative qualification tests on a disposable copy. No package code executes."""
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

from check_adaptive_040 import PACKAGE, check, sha, sums


class KitTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.kit = Path(work.name) / "kit"
        shutil.copytree(ORIGINAL, self.kit)
        self.expected = check(self.kit)

    def resign_manifest_for_test(self):
        (self.kit / "SHA256SUMS").write_bytes(sums(self.kit))

    def mutate(self, name, change):
        path = self.kit / name
        data = json.loads(path.read_bytes())
        change(data)
        path.write_text(json.dumps(data))
        self.resign_manifest_for_test()

    def test_corrupt_archive(self):
        path = self.kit / PACKAGE
        path.write_bytes(path.read_bytes()[:-4])
        with self.assertRaisesRegex(ValueError, "kit digest"):
            check(self.kit)

    def test_replaced_checksum_list(self):
        (self.kit / "README.md").write_text("replacement")
        self.resign_manifest_for_test()
        with self.assertRaisesRegex(ValueError, "independent checksum"):
            check(self.kit, self.expected)

    def test_false_promotion(self):
        self.mutate("qualification.json", lambda q: q.update(publicRelease=True))
        with self.assertRaisesRegex(ValueError, "promotion"):
            check(self.kit)

    def test_missing_runtime(self):
        self.mutate("qualification.json", lambda q: q["browsers"].pop("webkit"))
        with self.assertRaisesRegex(ValueError, "browser coverage"):
            check(self.kit)

    def test_missing_node_worker(self):
        self.mutate("qualification.json", lambda q: q.pop("nodeWorker"))
        with self.assertRaisesRegex(ValueError, "missing worker results"):
            check(self.kit)

    def test_missing_worker_recovery(self):
        self.mutate("qualification.json", lambda q: q["browsers"]["chromium"].update(restart=False))
        with self.assertRaisesRegex(ValueError, "worker stress coverage"):
            check(self.kit)

    def test_substituted_benchmark(self):
        self.mutate("qualification.json", lambda q: q["workerSmoke"]["packages"]["candidate"].update(
            tarballSha256="0" * 64))
        with self.assertRaisesRegex(ValueError, "benchmark package mismatch"):
            check(self.kit)

    def test_missing_worker_timing(self):
        def remove_timing(data):
            data["workerSmoke"]["engines"]["webkit"]["raw"]["candidate"][0]["rows"].pop("rpcTransfer")
        self.mutate("qualification.json", remove_timing)
        with self.assertRaisesRegex(ValueError, "missing worker workload"):
            check(self.kit)

    def test_misreported_worker_timing(self):
        self.mutate("qualification.json", lambda q:
                    q["workerSmoke"]["engines"]["nodeWorker"]["candidate"]["root"].update(p50=0))
        with self.assertRaisesRegex(ValueError, "worker summary mismatch"):
            check(self.kit)

    def test_missing_command(self):
        self.mutate("commands.json", lambda q: q.update(runs=[]))
        with self.assertRaisesRegex(ValueError, "missing release checks"):
            check(self.kit)

    def test_wrong_lock_digest(self):
        self.mutate("commands.json", lambda q: q["npmCheck"].update(lockSha256="0" * 64))
        with self.assertRaisesRegex(ValueError, "npm (evidence|audit mode)"):
            check(self.kit)

    def test_changed_file(self):
        (self.kit / "preview.txt").write_text("different file")
        self.resign_manifest_for_test()
        with self.assertRaisesRegex(ValueError, "sample"):
            check(self.kit)

    def test_core_substitution(self):
        self.mutate("qualification.json", lambda q: q["wasm"].update(sha256=sha(b"substitute")))
        with self.assertRaisesRegex(ValueError, "module record"):
            check(self.kit)

    def test_unexpected_file(self):
        (self.kit / "extra.txt").write_text("unknown")
        with self.assertRaisesRegex(ValueError, "inventory"):
            check(self.kit)


if __name__ == "__main__":
    ORIGINAL = Path(sys.argv.pop(1))
    unittest.main()
