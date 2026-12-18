"""Negative controls use only temporary signing fixtures. No local identities are opened."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import adaptive_release_gate as gate
import check_adaptive_archives as archives
import check_adaptive_ci as ci
import check_adaptive_rollout as rollout
import check_licenses as licenses


class LicenseChecks(unittest.TestCase):
    def test_current_sources_and_inventory(self):
        reviewed = licenses.check_review()
        self.assertEqual(set(reviewed["locks"]), set(licenses.LOCKS))
        self.assertGreater(reviewed["packages"], 0)

    def test_conflicting_license_or_lost_notice(self):
        pkg = {"name": rollout.NAME, "license": "Apache-2.0"}
        text = (gate.ROOT / "LICENSE").read_bytes()
        notice = (gate.ROOT / "NOTICE").read_bytes()
        licenses.check_package(pkg, text, notice)
        for metadata, license_text, attribution in [
            (dict(pkg, **{"license-file": "LICENSE-HOL"}), text, notice),
            (dict(pkg, license="MIT"), text, notice),
            (pkg, b"All rights reserved.", notice),
            (pkg, text, b""),
        ]:
            with self.assertRaisesRegex(ValueError, "License review"):
                licenses.check_package(metadata, license_text, attribution)

    def test_unreviewed_dependency_requires_an_inventory_update(self):
        versions, hashes = licenses.locked()
        versions["unreviewed@1.0.0"] = "0" * 64
        with patch.object(licenses, "locked", return_value=(versions, hashes)), \
                self.assertRaisesRegex(ValueError, "inventory"):
            licenses.check_review()


class BetaScopeChecks(unittest.TestCase):
    def test_only_beta_can_target_crates_io(self):
        for version, expected in ((archives.BETA, ["crates-io"]), (archives.MAINTENANCE, False)):
            pkg = dict(name=rollout.NAME, version=version, publish=expected)
            archives.check_publication(version, pkg)
            for permission in (None, True, False, [], ["crates-io"], ["other", "crates-io"]):
                if permission != expected:
                    with self.assertRaisesRegex(ValueError, "publication scope"):
                        archives.check_publication(version, dict(pkg, publish=permission))

    def test_dry_run_is_beta_only_and_compares_fresh_bytes(self):
        maintenance, beta = archives.candidates()
        with TemporaryDirectory() as folder, patch.object(archives.subprocess, "run") as run:
            src = Path(folder)
            target = src / "new"
            with self.assertRaisesRegex(ValueError, "beta dry run"):
                archives.beta_dry_run(maintenance, src, target)
            run.assert_not_called()
            (src / "Cargo.toml").write_bytes((archives.SPECS / (archives.BETA + ".toml")).read_bytes())

            def mismatch(command, **kwargs):
                self.assertEqual(command, ["cargo", "publish", "--dry-run", "--locked",
                                           "--registry", "crates-io", "--target-dir", target])
                self.assertEqual(kwargs, dict(cwd=src, check=True))
                (target / "package").mkdir(parents=True)
                (target / "package" / beta["name"]).write_bytes(b"other archive")

            run.side_effect = mismatch
            with self.assertRaisesRegex(ValueError, "dry-run bytes"):
                archives.beta_dry_run(beta, src, target)
            with self.assertRaisesRegex(ValueError, "beta dry run"):
                archives.beta_dry_run(beta, src, target)
            run.assert_called_once()

    def test_reject_wider_distribution_even_if_both_archives_are_present(self):
        hashes = {s["version"]: s["sha256"] for s in archives.candidates()}
        hashes[archives.STABLE] = "0" * 64
        target = gate.beta_distribution(hashes)
        self.assertEqual(target["version"], archives.BETA)
        subject = dict(versions=hashes, distribution=target, publishDisabled=[archives.MAINTENANCE])
        for changes in (dict(publishDisabled=[]), dict(publishDisabled=[archives.BETA]),
                        dict(distribution=dict(target, version=archives.MAINTENANCE)),
                        dict(distribution=dict(target, sha256=hashes[archives.MAINTENANCE]))):
            with self.assertRaisesRegex(ValueError, "only the isolated beta"):
                gate.verify_promotion(dict(subject, **changes), None, None)

    def test_stable_cannot_be_replaced_yanked_or_advanced(self):
        valid = dict(cksum="original", yanked=False)
        index = {archives.STABLE: valid, archives.BETA: dict(cksum="beta", yanked=False)}
        self.assertTrue(rollout.stable_matches(index, "original"))
        self.assertFalse(rollout.stable_matches(index, "other"))
        for extra in ({archives.STABLE: dict(valid, yanked=True)}, {archives.MAINTENANCE: valid},
                      {"0.1.10": valid}, {"0.2.0": valid}):
            self.assertFalse(rollout.stable_matches({**index, **extra}, "original"))
        with self.assertRaisesRegex(ValueError, "Only the approved beta"):
            rollout.registry_install(archives.MAINTENANCE, "ignored")

    def test_staging_never_runs_on_missing_approval(self):
        with TemporaryDirectory() as folder, patch.object(gate, "subject", return_value={}), \
                patch.object(gate, "verify_rehearsal"), patch.object(gate, "stage_beta") as stage, \
                patch.object(gate, "verify_promotion", side_effect=ValueError("unapproved")), \
                redirect_stdout(StringIO()), patch.object(sys, "argv", [
                    "gate", "promote", folder, "--db", folder, "--stage-beta", folder]):
            with self.assertRaisesRegex(ValueError, "unapproved"):
                gate.main()
            stage.assert_not_called()

    def test_stage_checks_bytes_and_restores_only_original_inputs(self):
        spec = archives.candidates()[1]
        manifest = (archives.SPECS / (archives.BETA + ".toml")).read_bytes()
        with TemporaryDirectory() as folder:
            base = Path(folder)
            archive = base / spec["name"]
            spec["files"] = {"Cargo.toml": {"sha256": gate.digest(manifest)}}
            with tarfile.open(archive, "w") as tar:
                for name, data in (("Cargo.toml", b"normalized by Cargo"), ("Cargo.toml.orig", manifest)):
                    item = tarfile.TarInfo(archive.stem + "/" + name)
                    item.size = len(data)
                    tar.addfile(item, BytesIO(data))
            spec["sha256"] = gate.sha(archive)
            hashes = {archives.STABLE: "a" * 64, archives.MAINTENANCE: "b" * 64, archives.BETA: spec["sha256"]}
            inputs = dict(versions=hashes, distribution=gate.beta_distribution(hashes), releaseCommit="fixture")
            destination = base / "stage"
            with patch.object(gate, "candidates", return_value=[spec]):
                gate.stage_beta(inputs, base, destination)
                self.assertEqual([p.name for p in destination.iterdir()], ["Cargo.toml"])
                self.assertEqual((destination / "Cargo.toml").read_bytes(), manifest)
                with self.assertRaises(FileExistsError):
                    gate.stage_beta(inputs, base, destination)
                archive.write_bytes(b"substituted")
                with self.assertRaisesRegex(ValueError, "changed after approval"):
                    gate.stage_beta(inputs, base, base / "bad")
                self.assertFalse((base / "bad").exists())


class PublicChecks(unittest.TestCase):
    def setUp(self):
        self.candidate = rollout.candidates()[1]
        self.version = self.candidate["version"]
        self.base = (f"https://raw.githubusercontent.com/{rollout.REPO}/"
                     f"{rollout.NAME}-v{self.version}/adaptive/")
        self.doc = f"https://docs.rs/{rollout.NAME}/{self.version}/ark30_adaptive/"
        self.guide = rollout.Page()
        self.guide.feed(f"cargo install --locked --version '={self.version}' {rollout.NAME}")
        self.guide.links = [self.doc] + [self.base + name for name in (
            "examples/authorize.rs", "examples/invoice.rs", "config/starter.json", "config/example.json",
            "examples/invoice/wallet.rs")]
        self.landing = rollout.Page()
        self.landing.links = [f"https://crates.io/crates/{rollout.NAME}/{self.version}"]
        self.archive = b"fixture archive"
        self.checksum = gate.digest(self.archive)
        self.candidate["sha256"] = self.checksum
        self.record = {"cksum": self.checksum, "yanked": False}
        self.tag = f"{rollout.NAME}-v{self.version}"
        self.commit = "a" * 40
        self.ref = {"ref": "refs/tags/" + self.tag, "object": {"type": "commit", "sha": self.commit}}

    def read(self, url):
        if url == f"https://api.github.com/repos/{rollout.REPO}/git/ref/tags/{self.tag}":
            return gate.canonical(self.ref) if self.ref else None
        if url == self.doc:
            return f"{self.version} ark30_adaptive".encode()
        if url.startswith(self.base):
            return (gate.ROOT / "adaptive" / url.removeprefix(self.base)).read_bytes()
        if url.startswith("https://static.crates.io/"):
            return self.archive
        self.fail(url)

    def ready(self):
        with patch.object(rollout, "read", self.read):
            return rollout.verify_version(self.candidate, {self.version: self.record},
                                          self.guide, self.landing, self.commit)["passed"]

    def test_same_files_wrong_commit_or_absent_tag(self):
        self.assertTrue(self.ready())
        self.ref["object"]["sha"] = "b" * 40
        self.assertFalse(self.ready())
        self.ref["ref"] = "refs/heads/" + self.tag
        with self.assertRaisesRegex(ValueError, "Unexpected tag ref"):
            self.ready()
        self.ref = None
        self.assertFalse(self.ready())

    def test_annotated_tag_and_conflicting_pointers(self):
        obj = {"tag": self.tag, "sha": "c" * 40, "object": self.ref["object"]}
        self.ref["object"] = {"type": "tag", "sha": obj["sha"]}
        with patch.object(rollout, "read", side_effect=[gate.canonical(self.ref), gate.canonical(obj)]):
            self.assertEqual(rollout.public_tag(self.version), self.commit)
        obj["object"] = self.ref["object"]
        with patch.object(rollout, "read", side_effect=[gate.canonical(self.ref), gate.canonical(obj)]):
            with self.assertRaisesRegex(ValueError, "Invalid annotated tag chain"):
                rollout.public_tag(self.version)
        obj["tag"] = "other"
        with patch.object(rollout, "read", side_effect=[gate.canonical(self.ref), gate.canonical(obj)]):
            with self.assertRaisesRegex(ValueError, "Annotated tag mismatch"):
                rollout.public_tag(self.version)

    def test_wrong_guide_destination_or_different_crate(self):
        self.guide.links[0] = self.doc + "missing"
        self.assertFalse(self.ready())
        self.guide.links[0] = self.doc
        self.guide.parts[0] += "-other"
        self.assertFalse(self.ready())

    def test_install_requires_approval_before_any_network_or_build(self):
        with TemporaryDirectory() as folder, patch.object(rollout, "read") as read, \
                patch.object(rollout, "registry_install") as install:
            command = ["rollout", str(Path(folder) / "report.json"), "--install"]
            with patch.object(sys, "argv", command), self.assertRaisesRegex(ValueError, "signed decisions"):
                rollout.main()
            command += ["--receipts", folder, "--trust", folder]
            with patch.object(sys, "argv", command), patch.object(gate, "subject", return_value={}), \
                    patch.object(gate, "verify_rehearsal"), \
                    patch.object(gate, "verify_promotion", side_effect=ValueError("unapproved")), \
                    self.assertRaisesRegex(ValueError, "unapproved"):
                rollout.main()
            read.assert_not_called()
            install.assert_not_called()

    def test_public_rollout_requires_stable_and_beta_but_installs_only_beta(self):
        maintenance, beta = rollout.candidates()
        specs = [beta]
        versions = {"0.1.1": gate.load(gate.REPORT / "public-source.json")["sha256"]}
        tags = {s["version"]: self.commit for s in specs}
        tags["0.1.1"] = gate.BASE
        data, guide, landing = {}, [f"cargo install --locked --version '=0.1.1' {rollout.NAME}"], []
        for spec in specs:
            v = spec["version"]
            name = rollout.NAME
            data[f"https://static.crates.io/crates/{name}/{name}-{v}.crate"] = v.encode()
            spec["sha256"] = versions[v] = gate.digest(v.encode())
            guide.append(f"cargo install --locked --version '={v}' {name}")
            doc = f"https://docs.rs/{name}/{v}/ark30_adaptive/"
            guide.append(f'<a href="{doc}">doc</a>')
            data[doc] = f"ark30_adaptive {v}".encode()
            landing.append(f'<a href="https://crates.io/crates/{name}/{v}">crate</a>')
            for key, item in spec["files"].items():
                if key.startswith(("examples/", "config/")):
                    url = f"https://raw.githubusercontent.com/{rollout.REPO}/{name}-v{v}/adaptive/{key}"
                    guide.append(f'<a href="{url}">example</a>')
                    data[url] = (gate.ROOT / "adaptive" / item["source"]).read_bytes()
        data["https://index.crates.io/ho/l-/hol-ark30-adaptive"] = b"\n".join(
            gate.canonical(dict(name=rollout.NAME, vers=v, cksum=h, yanked=False)) for v, h in versions.items())
        data["https://hol.org/ark-30"] = " ".join(landing).encode()
        data["https://hol.org/ark-30/developers"] = " ".join(guide).encode()
        versions[maintenance["version"]] = maintenance["sha256"]
        approved = {"releaseCommit": self.commit, "versions": versions,
                    "distribution": gate.beta_distribution(versions)}
        with TemporaryDirectory() as folder, redirect_stdout(StringIO()), \
                patch.object(rollout, "candidates", return_value=[maintenance, beta]), \
                patch.object(rollout, "read", side_effect=data.__getitem__), \
                patch.object(rollout, "public_tag", side_effect=tags.__getitem__), \
                patch.object(rollout, "authorized_inputs", return_value=approved), \
                patch.object(gate, "git", side_effect=lambda root, cmd, *_: "" if cmd == "status" else self.commit), \
                patch.object(rollout, "registry_install", return_value=True) as install:
            for v in ("0.1.1", self.version):
                prior = tags[v]
                tags[v] = "b" * 40
                with patch.object(sys, "argv", ["check", str(Path(folder) / v), "--install"]), \
                        self.assertRaisesRegex(SystemExit, "incomplete"):
                    rollout.main()
                install.assert_not_called()
                tags[v] = prior
            with patch.object(sys, "argv", ["check", str(Path(folder) / "observe")]), \
                    self.assertRaisesRegex(SystemExit, "requires --install"):
                rollout.main()
            install.assert_not_called()
            with patch.object(sys, "argv", ["check", str(Path(folder) / "result"), "--install"]):
                rollout.main()
            install.assert_called_once_with(beta["version"], beta["sha256"])

    def test_version_in_prose_does_not_replace_install(self):
        self.assertTrue(self.ready())
        self.guide.parts = [f"cargo install --locked --version {self.version} {rollout.NAME}"]
        self.assertFalse(self.ready())
        self.guide.parts = [f"{self.version} cargo install --locked --version 0.1.0 {rollout.NAME}"]
        self.assertFalse(self.ready())

    def test_missing_wallet_or_unrelated_landing(self):
        link = self.guide.links.pop()
        self.assertFalse(self.ready())
        self.guide.links.append(link)
        self.landing.links = ["https://example.org/" + rollout.NAME + "/" + self.version]
        self.assertFalse(self.ready())

    def test_mismatched_download_or_yank(self):
        self.record["yanked"] = True
        self.assertFalse(self.ready())
        self.record["yanked"] = False
        self.archive = b"different archive"
        self.assertFalse(self.ready())


class EvidenceChecks(unittest.TestCase):
    def test_integration_failure_and_missing_archives(self):
        workspace = gate.load(gate.REPORT / "workspace.json")
        hashes = workspace["archiveHashes"]
        gate.validate_workspace(workspace, hashes)
        workspace["betaDryRun"]["sha256"] = hashes[archives.MAINTENANCE]
        with self.assertRaisesRegex(ValueError, "beta dry run"):
            gate.validate_workspace(workspace, hashes)
        workspace["betaDryRun"]["sha256"] = hashes[archives.BETA]
        workspace["workspace"]["failed"] = 1
        with self.assertRaisesRegex(ValueError, "Workspace suite"):
            gate.validate_workspace(workspace, hashes)
        workspace["workspace"]["failed"] = 0
        workspace["archiveTests"] = 16
        with self.assertRaisesRegex(ValueError, "archive checks"):
            gate.validate_workspace(workspace, hashes)


    def test_capacity_controls_and_stale_runner(self):
        ops = gate.load(gate.REPORT / "operations.json")
        onboarding = gate.load(gate.REPORT / "onboarding.json")
        api = gate.load(gate.REPORT / "api-diff.json")
        hashes = {entry["version"]: entry["sha256"] for entry in api["versions"]}
        gate.validate_results(ops, onboarding, api, hashes)
        test = "fifo_turns_and_overload_do_not_skip_waiters"
        ops["tests"].remove(test)
        with self.assertRaisesRegex(ValueError, "Missing durability"):
            gate.validate_results(ops, onboarding, api, hashes)
        ops["tests"].append(test)
        row = ops["load"]["samples"][1]
        row["approvalsPerSecond"] *= 2
        with self.assertRaisesRegex(ValueError, "Inconsistent throughput"):
            gate.validate_results(ops, onboarding, api, hashes)
        row["approvalsPerSecond"] /= 2
        row["approvals"] = row["receiverCount"] = row["decisionUs"]["n"] = 512
        with self.assertRaisesRegex(ValueError, "short run"):
            gate.validate_results(ops, onboarding, api, hashes)
        ops["runnerSha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "Stale operational runner"):
            gate.validate_results(ops, onboarding, api, hashes)

    def test_missing_profile_and_dropped_delivery(self):
        ops = gate.load(gate.REPORT / "operations.json")
        onboarding = gate.load(gate.REPORT / "onboarding.json")
        api = gate.load(gate.REPORT / "api-diff.json")
        hashes = {entry["version"]: entry["sha256"] for entry in api["versions"]}
        gate.validate_results(ops, onboarding, api, hashes)
        ops["profiles"]["samples"].pop()
        with self.assertRaisesRegex(ValueError, "Missing profile"):
            gate.validate_results(ops, onboarding, api, hashes)
        ops["load"]["samples"][0]["receiverCount"] -= 1
        with self.assertRaisesRegex(ValueError, "Receiver count"):
            gate.validate_results(ops, onboarding, api, hashes)


def ci_fixture():
    """Only for offline parser tests. No real commit, run, identity or approval."""
    evidence = {}
    ok = dict(status="completed", conclusion="success")
    project = {"full_name": "hashgraph-online/ark-30"}
    for number, path in enumerate((ci.ADAPTIVE, ci.WORKSPACE), 1):
        run = dict(id=number, run_attempt=2, repository=project, head_repository=project,
                   head_sha="test-commit", path=path, event="push", **ok)
        rows = []
        for name, (runner, rust) in ci.WORKFLOWS[path].items():
            steps = [dict(name=step, **ok) for step in sorted(ci.required_steps(runner, rust))]
            rows.append(dict(id=number * 10 + len(rows), run_id=number, run_attempt=2,
                             head_sha="test-commit", name=name, labels=[runner], steps=steps, **ok))
        evidence[path] = dict(run=run, jobs=dict(total_count=len(rows), jobs=rows))
    return evidence


class HostedChecks(unittest.TestCase):
    def test_missing_beta_dry_run_blocks_ci_evidence(self):
        fixture = ci_fixture()
        job = next(j for j in fixture[ci.ADAPTIVE]["jobs"]["jobs"]
                   if j["name"] == "verify (ubuntu-24.04, 1.88.0)")
        job["steps"] = [s for s in job["steps"] if "crates.io dry run" not in s["name"]]
        with self.assertRaisesRegex(ValueError, "crates.io dry run"):
            ci.validate_ci(fixture, "test-commit")

    def test_collect_one_complete_attempt_per_workflow(self):
        expected = ci_fixture()
        paths = {}
        for i, path in enumerate((ci.ADAPTIVE, ci.WORKSPACE), 1):
            paths[f"/{i}"] = expected[path]["run"]
            paths[f"/{i}/attempts/2/jobs?per_page=100"] = expected[path]["jobs"]
        with patch.object(ci, "read", side_effect=paths.__getitem__):
            self.assertEqual(ci.collect(1, 2, "test-commit"), expected)
            with self.assertRaisesRegex(ValueError, "release source"):
                ci.collect(2, 1, "test-commit")
        self.assertEqual(len(expected[ci.ADAPTIVE]["jobs"]["jobs"]), 6)

    def test_reject_other_revision_fork_merge_and_failed_workflow(self):
        for change in ({"head_sha": "other"}, {"head_repository": {"full_name": "fork/ark-30"}},
                       {"path": ci.WORKSPACE}, {"event": "pull_request"}, {"conclusion": "failure"}):
            fixture = ci_fixture()
            fixture[ci.ADAPTIVE]["run"].update(change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "release source"):
                ci.validate_ci(fixture, "test-commit")

    def test_reject_duplicate_incomplete_stale_and_skipped_jobs(self):
        for change in ({"run_attempt": 1}, {"run_attempt": None}, {"run_id": 2}, {"head_sha": "different"},
                       {"labels": ["self-hosted"]}, {"name": "verify (macos-15, stable)"},
                       {"status": "queued"}, {"conclusion": "skipped"}, {"steps": []}):
            fixture = ci_fixture()
            fixture[ci.ADAPTIVE]["jobs"]["jobs"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                ci.validate_ci(fixture, "test-commit")
        fixture = ci_fixture()
        fixture[ci.WORKSPACE]["jobs"]["total_count"] += 1
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            ci.validate_ci(fixture, "test-commit")

    def test_require_real_steps_in_both_workflows(self):
        fixture = ci_fixture()
        for path in (ci.ADAPTIVE, ci.WORKSPACE):
            workflow = (gate.ROOT / path).read_text()
            for row in fixture[path]["jobs"]["jobs"]:
                for step in row["steps"]:
                    self.assertIn("name: " + step["name"], workflow)
        recovery = next(step for step in fixture[ci.ADAPTIVE]["jobs"]["jobs"][0]["steps"]
                        if "recover after process termination" in step["name"])
        recovery["conclusion"] = "skipped"
        with self.assertRaisesRegex(ValueError, "unsuccessful CI step"):
            ci.validate_ci(fixture, "test-commit")

    def test_generic_publication_excludes_adaptive(self):
        workflow = (gate.ROOT / ".github/workflows/release.yml").read_text()
        self.assertNotIn("hol-ark30-adaptive", workflow)
        self.assertIn("hol-ark30-keystore", workflow)


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory(prefix="adaptive-negative-controls-")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.subject = {"tree": "test-tree", "releaseCommit": "test-commit", "testOnly": True}
        self.keys = {}
        self.decisions = {}
        for role in gate.ROLES:
            gate.openssl("genpkey", "-algorithm", "ED25519", "-out", role, cwd=self.root).check_returncode()
            public = gate.openssl("pkey", "-in", role, "-pubout", "-outform", "DER", cwd=self.root)
            public.check_returncode()
            self.keys[role] = public.stdout[-32:].hex()
            if role != "signer":
                record = self.root / f"{role}.evidence"
                if role == "ci":
                    record.write_bytes(gate.canonical(ci_fixture()))
                else:
                    record.write_text("disposable fixture " + role)
                self.issue(role, dict(domain=gate.DECISION, subject=self.subject, decision="approved", role=role,
                                      evidenceSha256=gate.sha(record)))
        self.issue("signer", dict(domain=gate.RELEASE, subject=self.subject, approvals=dict(self.decisions)))

    def issue(self, role, message):
        (self.root / "body").write_bytes(gate.canonical(message))
        sig = gate.openssl("pkeyutl", "-sign", "-rawin", "-inkey", role, "-in", "body", cwd=self.root)
        sig.check_returncode()
        data = gate.canonical(dict(statement=message, signature=sig.stdout.hex()))
        self.decisions[role] = gate.digest(data)
        (self.root / f"{role}.json").write_bytes(data)

    def verify(self):
        return gate.verify_decisions(self.subject, self.keys, self.root)

    def test_exact_bundle_and_evidence_substitution(self):
        self.assertEqual(len(self.verify()), len(gate.ROLES) - 1)
        (self.root / "security.evidence").write_bytes(b"altered")
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_scope_or_missing_commit(self):
        self.subject["tree"] = "different"
        with self.assertRaises(ValueError):
            self.verify()
        del self.subject["releaseCommit"]
        with self.assertRaises(ValueError):
            self.verify()

    def test_reviewer_independence(self):
        self.keys["developer-b"] = self.keys["developer-a"]
        with self.assertRaisesRegex(ValueError, "independent"):
            self.verify()

    def test_signed_ci_for_another_commit_is_rejected(self):
        wrong = ci_fixture()
        wrong[ci.WORKSPACE]["run"]["head_sha"] = "older-commit"
        evidence = self.root / "ci.evidence"
        evidence.write_bytes(gate.canonical(wrong))
        self.issue("ci", dict(domain=gate.DECISION, subject=self.subject, role="ci", decision="approved",
                              evidenceSha256=gate.sha(evidence)))
        self.issue("signer", dict(domain=gate.RELEASE, subject=self.subject, approvals=dict(self.decisions)))
        with self.assertRaisesRegex(ValueError, "release source"):
            self.verify()

    def test_untrusted_signer(self):
        self.keys["signer"] = self.keys["rights"]
        with self.assertRaisesRegex(ValueError, "signature"):
            self.verify()

    def test_rehearsal_cannot_promote(self):
        fake = gate.drill(self.subject)
        self.keys["signer"] = fake["publicKey"]
        (self.root / "signer.json").write_bytes(gate.canonical(fake))
        with self.assertRaisesRegex(ValueError, "statement"):
            self.verify()

    def test_ambiguous_json_and_missing_role(self):
        (self.root / "ci.json").write_text('{"statement":true,"statement":false}')
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            self.verify()
        del self.keys["operations"]
        with self.assertRaisesRegex(ValueError, "trust anchors"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
