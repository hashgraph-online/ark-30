"""Verify the staged public SDK update, evidence and offline release decisions.

No network, private operator key, deployment or publish command is used. A local
rehearsal signature cannot authorize promotion. The caller supplies trusted
public key pins outside the bundle when actual independent decisions exist.
"""
import argparse
import hashlib
import io
import json
import math
from pathlib import Path
import subprocess
import tempfile
import tomllib
import tarfile

from check_adaptive_archives import BETA, MAINTENANCE, STABLE, candidates, check_publication
from check_adaptive_ci import TARGET, validate_ci
from check_licenses import check_package, check_review

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "qualification/adaptive"
REPORT = APP / "evidence"
BASE = "37745bbd738829b058045b7ebca88d5b29fbe1926db89766c83c4c709313c8ec"
LOCAL = "ARK-30/ADAPTIVE-LOCAL-REHEARSAL/1"
DECISION = "ARK-30/ADAPTIVE-APPROVAL/1"
RELEASE = "ARK-30/ADAPTIVE-RELEASE/1"
ROLES = {
    "rights": "Rights holder or delegate verifies Apache-2.0 coverage and third-party notices for the official artifacts",
    "source": "Maintainer reconciles 0.1.1, public tag and reviewed release commit",
    "ci": "CI owner verifies all six native toolchain jobs and workspace CI on the release commit",
    "developer-a": "Independent developer completes the clean install and recovery walkthrough",
    "developer-b": "Second independent developer completes the same tasks",
    "security": "Independent reviewer confirms scope and retest of critical and high findings",
    "operations": "Deployment owner accepts isolation, limits, custody, recovery and failover evidence",
    "signer": "Authorized release custodian signs the payload binding all prior approvals",
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sha(path):
    return digest(path.read_bytes())


def decode(data, name):
    def distinct(pairs):
        require(len(dict(pairs)) == len(pairs), "Ambiguous JSON in " + name)
        return dict(pairs)
    return json.loads(data, object_pairs_hook=distinct)


def load(path):
    return decode(path.read_bytes(), path.name)


def git(path, *args):
    return subprocess.check_output(["git", *args], cwd=path, text=True).strip()


def scan(db, lock):
    command = ["cargo", "audit", "--db", db, "--no-fetch", "--no-yanked", "--file", "-", "--json"]
    process = subprocess.run(command, cwd=ROOT, input=lock, stdout=subprocess.PIPE)
    if process.returncode not in (0, 1):
        process.check_returncode()
    data = json.loads(process.stdout)
    if (bool(process.returncode) != data["vulnerabilities"]["found"] or data["settings"]["ignore"]
            or data["settings"]["target_arch"] or data["settings"]["target_os"]):
        raise ValueError("Unexpected audit configuration or outcome")
    findings = []
    for kind, rows in [("vulnerability", data["vulnerabilities"]["list"]), *data["warnings"].items()]:
        for row in rows:
            findings.append(dict(kind=kind, name=row["package"]["name"], version=row["package"]["version"],
                                 advisory=row["advisory"]["id"], patched=row["versions"]["patched"]))
    return dict(lockSha256=hashlib.sha256(lock).hexdigest(), packages=data["lockfile"]["dependency-count"],
                advisoryCount=data["database"]["advisory-count"], findings=findings)


def upstream(db):
    records = json.loads((ROOT / "vendor/provenance.json").read_bytes())["packages"]
    names = [(r["original_name"], r["version"]) for r in records]
    if sorted(names) != [("signature", "2.3.0-pre.4"), ("slh-dsa", "0.1.0")]:
        raise ValueError("Unexpected original identities")
    lock = "version = 3\n"
    for package in records:
        lock += ('\n[[package]]\nname = "{original_name}"\nversion = "{version}"\n'
                 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                 'checksum = "{archive_sha256}"\n').format(**package)
    result = scan(db, lock.encode())
    if result["packages"] != 2:
        raise ValueError("Original identities missing from advisory check")
    return dict(identities=names, **result)


def dependencies(repo, db):
    require(not git(db, "status", "--porcelain"), "Dirty advisory database")
    results = {"database": git(db, "rev-parse", "HEAD")}
    for name, source in (("repository", repo / "Cargo.lock"),
                         ("qualification", ROOT / "qualification/adaptive/Cargo.lock"),
                         ("maintenance", repo / "adaptive/packaging/0.1.2.lock"),
                         ("beta", repo / "adaptive/packaging/0.2.0-beta.1.lock")):
        results[name] = scan(db, source.read_bytes())
        require(results[name]["packages"] == len(tomllib.loads(source.read_text())["package"]), "Partial audit")
    for name, features in (("default", []), ("invoice", ["--no-default-features", "--features", "invoice"])):
        tree = subprocess.check_output(["cargo", "tree", "--locked", "--offline", "-p", "hol-ark30-adaptive",
                                        "--prefix", "none", "--edges", "normal,build", *features],
                                       cwd=repo, text=True)
        nodes = {tuple(s.split()[:2]) for s in tree.splitlines()}
        results[name] = dict(packages=len(nodes), findings=[
            f for f in results["repository"]["findings"] if (f["name"], "v" + f["version"]) in nodes])
    require(not upstream(db)["findings"], "Upstream identity finding")
    return results


def public_baseline(repo, archived):
    record = load(REPORT / "public-source.json")
    require(record["repository"] == TARGET and record["head"] == BASE, "Unexpected origin")
    require(sha(archived) == record["sha256"], "Wrong historical archive")
    with tarfile.open(archived) as package:
        names = {p.name.split("/", 1)[1] for p in package if p.isfile()}
        require(set(record["matches"]) == names - {"Cargo.toml", "Cargo.lock"}, "Incomplete history")
        for name, item in record["matches"].items():
            content = package.extractfile(archived.stem + "/" + name).read()
            blob = subprocess.check_output(["git", "show", BASE + ":" + item["path"]], cwd=repo)
            require(content == blob and digest(blob) == item["sha256"], "PR content changed at " + name)
    return record


def validate_results(operations, onboarding, api, hashes):
    require(operations["betaSha256"] == onboarding["betaSha256"] == hashes["0.2.0-beta.1"], "Different beta")
    require({v["version"]: v["sha256"] for v in api["versions"]} == hashes, "Different API inputs")
    require(len(api["versions"]) == 3 and all(v["count"] >= 318 and not v["removed"] for v in api["versions"]),
            "API regression")
    require({tuple(r["command"][-2:]) for r in onboarding["runs"]} ==
            {("--example", "authorize"), ("--example", "invoice")}, "Missing walkthrough")
    require(len(onboarding["runs"]) == 2 and all(r["passed"] is True and 0 < r["elapsedSeconds"] <= 600
                                               for r in onboarding["runs"]), "Walkthrough incomplete or slow")
    require(operations["runnerSha256"] == sha(ROOT / "scripts/qualify_adaptive.py"), "Stale operational runner")
    require(set(operations["tests"]) >= {
            "abrupt_exit_and_idempotent_receiver", "independent_connections_race_competing_proofs",
            "scope_role_validity_and_reference_equivalence", "backup_and_failover_retain_history_and_reject_stale_positions",
            "fifo_turns_and_overload_do_not_skip_waiters", "timed_out_and_failed_writers_release_their_slots",
            "full_authority_rolls_back_and_recovers_original_durable_proof", "locked_writer_times_out_then_accepts_once",
            "full_receiver_leaves_the_outbox_pending_until_retry",
            "fenced_restore_compares_both_databases_and_detects_same_sequence_rollback"},
            "Missing durability checks")
    load_cases = operations["load"]["samples"]
    require(len(load_cases) == 2 and {s["clients"] for s in load_cases} == {1, 4}, "Missing concurrency case")
    def distribution(series, count):
        values = [series[key] for key in ("p50", "p95", "p99", "max")]
        require(series["n"] == count and values == sorted(values) and 0 <= values[0] <= values[-1],
                "Incomplete or inconsistent measurement")

    for row in load_cases:
        # The four-worker run hit SQLITE_BUSY at 4,096 decisions per worker.
        require(row["approvals"] == row["receiverCount"] == row["decisionUs"]["n"] == 4096 * row["clients"],
                "Receiver count mismatch or short run")
        require(row["profile"] == "standard" and row["approvalWindowSeconds"] > 0 and
                math.isclose(row["approvalsPerSecond"], row["approvals"] / row["approvalWindowSeconds"]),
                "Inconsistent throughput or load profile")
        for field in ("registerUs", "durableIssueUs", "writerWaitUs", "verifyUs",
                      "writeAndSyncUs", "decisionUs", "proofBytes"):
            distribution(row[field], row["approvals"])
        for field in ("issuerReopenWithKdfUs", "provisionWithKdfUs", "databaseReopenAndHistoryUs"):
            require(len(row[field]) == row["clients"] and min(row[field]) > 0, "Missing recovery sample")
        require(row["maxLogicalDatabaseBytes"] > 0 and row["approvalWindowSeconds"] > 0,
                "Missing load measurements")
    require(all(operations[mode]["peakRssBytes"] > 0 for mode in ("load", "profiles")), "No memory observations")
    profiles = operations["profiles"]["samples"]
    required = {"classical", "standard", "hybrid-standard", "protected", "hybrid-protected", "root"}
    require(len(profiles) == 12 and {(s["profile"], s["payloadBytes"]) for s in profiles}
            == {(p, n) for p in required for n in (64, 4096)}, "Missing profile/payload")
    require(all(r["signUs"]["n"] == r["verifyUs"]["n"] >= 100 for r in profiles), "Insufficient samples")
    for row in profiles:
        for key in ("signUs", "verifyUs", "proofBytes"):
            distribution(row[key], row["signUs"]["n"])


def validate_workspace(workspace, hashes):
    require(workspace["repository"] == TARGET and workspace["head"] == BASE, "Different integration inputs")
    tracked = subprocess.check_output(["git", "ls-files", "--stage", "--", "Cargo.toml", "Cargo.lock",
                                       "rust-toolchain.toml", "adaptive", "crates", "vectors", "vendor"], cwd=ROOT)
    require(workspace["testedIndexSha256"] == digest(tracked), "Retest changed SDK sources")
    require(workspace["offlineBundle"] == dict(packages=14, sdk=12, consumerVerified=True),
            "Missing offline consumer checks")
    dry = workspace["betaDryRun"]
    require(dry["version"] == BETA and dry["registry"] == "crates-io"
            and dry["sha256"] == hashes[BETA] and dry["matches"] is True and dry["uploaded"] is False,
            "Missing or mismatched beta dry run")
    require(workspace["adaptiveTests"] >= 60 and workspace["archiveTests"] >= 67
            and workspace["archiveStdinChecks"] == 2 and workspace["archiveHashes"] == {
                key: hashes[key] for key in ("0.1.2", "0.2.0-beta.1")}, "Incomplete archive checks")
    suite = workspace["workspace"]
    require(suite["passed"] >= 308 and suite["failed"] == 0 and suite["ignored"] <= 1,
            "Workspace suite is incomplete or failed")
    require(workspace["otherChecks"] == dict(rustfmt=True, referenceVectors=28, nistCorpus=216,
                                             arkCorpus=17, vendorFiles=45), "Incomplete fixture checks")


def beta_distribution(hashes):
    """Bind the only intended upload separately from the two compatibility inputs."""
    require(set(hashes) == {STABLE, MAINTENANCE, BETA}, "Unexpected Adaptive version set")
    return dict(package="hol-ark30-adaptive", registry="crates-io", version=BETA,
                sha256=hashes[BETA], stableVersion=STABLE, stableSha256=hashes[STABLE])


def subject(artifacts, db, previous):
    require(not git(ROOT, "diff", "--name-only") and not git(ROOT, "ls-files", "--others", "--exclude-standard"),
            "Use a clean checkout or a fully staged review branch")
    git(ROOT, "merge-base", "--is-ancestor", BASE, "HEAD")
    tree = git(ROOT, "write-tree")
    check_review()
    historic = public_baseline(ROOT, previous)
    hashes = {"0.1.1": historic["sha256"]}
    publish_disabled = []
    for spec in candidates():
        version = spec["version"]
        path = artifacts / spec["name"]
        require(sha(path) == spec["sha256"], "Unreviewed archive " + version)
        hashes[version] = spec["sha256"]
        with tarfile.open(path) as archive:
            prefix = path.stem + "/"
            expected = {prefix + ("Cargo.toml.orig" if p == "Cargo.toml" else p) for p in spec["files"]}
            expected.add(prefix + "Cargo.toml")
            require(set(archive.getnames()) == expected and len(archive.getnames()) == len(expected),
                    "Different archive inventory")
            for name, reference in spec["files"].items():
                source = (ROOT / "adaptive" / reference["source"]).read_bytes()
                if name == "src/lib.rs" and "invoice" not in spec["features"]:
                    source = source.replace(b'#[cfg(feature = "invoice")]\npub mod host;\n', b"")
                member = "Cargo.toml.orig" if name == "Cargo.toml" else name
                require(digest(source) == reference["sha256"] and archive.extractfile(prefix + member).read() == source,
                        "Unverified archive input " + member)
            package = tomllib.loads(archive.extractfile(prefix + "Cargo.toml").read().decode())["package"]
            check_package(package, archive.extractfile(prefix + "LICENSE").read(),
                          archive.extractfile(prefix + "NOTICE").read())
            check_publication(version, package)
            if package["publish"] is False:
                publish_disabled.append(version)
    audits = dependencies(ROOT, db)
    require(audits == load(REPORT / "dependencies.json"), "Refresh and review changed advisory results")
    for name in ("maintenance", "beta", "qualification", "default", "invoice"):
        require(not audits[name]["findings"], f"Advisory matches in {name}")
    measurements = load(REPORT / "operations.json")
    inputs = {"Cargo.lock", "Cargo.toml", "rust-toolchain.toml", "src/database.rs", "src/fixture.rs",
              "src/lib.rs", "src/main.rs", "src/schema.sql", "src/writer.rs",
              "tests/operations.rs", "tests/capacity.rs"}
    require(set(measurements["inputs"]) == inputs, "Incomplete operational inputs")
    for name, checksum in measurements["inputs"].items():
        require(sha(APP / ("Cargo.toml.in" if name == "Cargo.toml" else name)) == checksum,
                "Stale operational input " + name)
    validate_results(measurements, load(REPORT / "onboarding.json"), load(REPORT / "api-diff.json"), hashes)
    validate_workspace(load(REPORT / "workspace.json"), hashes)
    require(git(ROOT, "write-tree") == tree and not git(ROOT, "diff", "--name-only"), "Review changed")
    return dict(repository=TARGET, baseline=BASE, tree=tree, versions=hashes, publishDisabled=publish_disabled,
                distribution=beta_distribution(hashes),
                qualification={p.name: sha(p) for p in sorted(REPORT.glob("*.json"))},
                integrationFindings=len(audits["repository"]["findings"]), protocol="ARK-30/ADAPTIVE/1")


def openssl(*args, cwd):
    return subprocess.run(["openssl", *args], cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def verify_signature(pin, message, signature):
    """Verify with the externally supplied raw Ed25519 key. Never trust a key inside a decision."""
    public = bytes.fromhex(pin)
    raw = bytes.fromhex(signature)
    require(len(public) == 32 and len(raw) == 64, "Wrong key or signature length")
    with tempfile.TemporaryDirectory(prefix="adaptive-verify-") as tmp:
        path = Path(tmp)
        (path / "key.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + public)
        (path / "statement").write_bytes(canonical(message))
        (path / "signature").write_bytes(raw)
        result = openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                         "-inkey", "key.der", "-in", "statement", "-sigfile", "signature", cwd=path)
        require(result.returncode == 0, "Detached signature verification failed")


def drill(subject):
    # The ephemeral key never leaves the temporary directory. Only the public
    # transcript is returned. This domain cannot be used for a release decision.
    message = dict(domain=LOCAL, subject=subject)
    with tempfile.TemporaryDirectory(prefix="adaptive-local-sign-") as tmp:
        path = Path(tmp)
        (path / "statement").write_bytes(canonical(message))
        openssl("genpkey", "-algorithm", "ED25519", "-out", "disposable", cwd=path).check_returncode()
        key = openssl("pkey", "-in", "disposable", "-pubout", "-outform", "DER", cwd=path)
        key.check_returncode()
        pin = key.stdout[-32:].hex()
        result = openssl("pkeyutl", "-sign", "-rawin", "-inkey", "disposable", "-in", "statement", cwd=path)
        result.check_returncode()
        signature = result.stdout.hex()
    verify_signature(pin, message, signature)
    for altered in (dict(message, domain=RELEASE), dict(message, subject=dict(subject, tree="0"*40))):
        try:
            verify_signature(pin, altered, signature)
        except ValueError:
            continue
        raise ValueError("Altered rehearsal accepted")
    return dict(statement=message, publicKey=pin, signature=signature, authorizedRelease=False)


def bind_release(subject, repo):
    """Bind the clean release checkout to the exact reviewed tree."""
    require(not git(repo, "status", "--porcelain"), "Release checkout is dirty")
    commit = git(repo, "rev-parse", "HEAD")
    require(commit != BASE and git(repo, "rev-parse", "HEAD^{tree}") == subject["tree"],
            "Clean commit does not match the qualified tree")
    git(repo, "merge-base", "--is-ancestor", BASE, commit)
    require(git(repo, "rev-parse", "refs/tags/hol-ark30-adaptive-v0.1.1^{commit}") == BASE,
            "Reconcile the 0.1.1 source tag")
    return dict(subject, releaseCommit=commit)


def verify_decisions(subject, trust, receipts):
    """Verify independent signed reviews. External policy controls who may issue them."""
    require(set(trust) == set(ROLES), "Missing or unexpected trust anchors")
    keys = {role: bytes.fromhex(pin) for role, pin in trust.items()}
    require(len({keys[r] for r in ("developer-a", "developer-b", "security", "signer")}) == 4,
            "Reviewer keys must be independent")
    require(subject.get("releaseCommit"), "No qualified release commit")
    approved = {}
    for role in ROLES:
        if role == "signer":
            continue
        decision = load(receipts / (role + ".json"))
        evidence = (receipts / (role + ".evidence")).read_bytes()
        require(evidence.strip(), "Empty review evidence")
        message = dict(domain=DECISION, role=role, decision="approved", subject=subject,
                       evidenceSha256=digest(evidence))
        require(decision["statement"] == message, "Wrong role, candidate or evidence")
        verify_signature(trust[role], message, decision["signature"])
        if role == "ci":
            validate_ci(decode(evidence, "ci.evidence"), subject["releaseCommit"])
        approved[role] = digest(canonical(decision))
    message = dict(domain=RELEASE, subject=subject, approvals=approved)
    result = load(receipts / "signer.json")
    require(result["statement"] == message, "Release statement differs")
    verify_signature(trust["signer"], message, result["signature"])
    return approved


def verify_rehearsal(current, path):
    exercise = load(path)
    require(exercise["statement"] == dict(domain=LOCAL, subject=current)
            and exercise["authorizedRelease"] is False, "Rehearsal subject mismatch")
    verify_signature(exercise["publicKey"], exercise["statement"], exercise["signature"])


def verify_promotion(current, trust, receipts):
    """Shared by offline promotion and the explicit public registry install check."""
    require(current.get("publishDisabled") == [MAINTENANCE]
            and current.get("distribution") == beta_distribution(current["versions"]),
            "Expected only the isolated beta for crates.io, with maintenance disabled")
    missing = []
    if git(ROOT, "status", "--porcelain") or git(ROOT, "rev-parse", "HEAD") == BASE:
        missing.append("reviewed clean release commit")
    elif not git(ROOT, "tag", "--list", "hol-ark30-adaptive-v0.1.1"):
        missing.append("reconciled and authenticated 0.1.1 source tag")
    else:
        current = bind_release(current, ROOT)
    if not trust or not receipts:
        missing.extend(ROLES.values())
    if missing:
        raise ValueError("Missing release requirements\n- " + "\n- ".join(missing))
    verify_decisions(current, load(trust), receipts)
    return current


def stage_beta(approved, artifacts, destination):
    """Materialize the approved Cargo inputs outside the checkout without contacting a registry."""
    target = approved["distribution"]
    require(target == beta_distribution(approved["versions"]) and approved.get("releaseCommit"),
            "Expected an approved beta release")
    require(not destination.resolve().is_relative_to(ROOT), "Stage outside the release checkout")
    spec = next(s for s in candidates() if s["version"] == BETA)
    data = (artifacts / spec["name"]).read_bytes()
    require(digest(data) == target["sha256"] == spec["sha256"], "Beta archive changed after approval")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for name, item in spec["files"].items():
            require(not Path(name).is_absolute() and ".." not in Path(name).parts, "Invalid package path")
            member = "Cargo.toml.orig" if name == "Cargo.toml" else name
            entry = archive.getmember(Path(spec["name"]).stem + "/" + member)
            require(entry.isfile(), "Expected regular package file")
            content = archive.extractfile(entry).read()
            require(digest(content) == item["sha256"], "Changed release input " + name)
            files[name] = content
    check_publication(BETA, tomllib.loads(files["Cargo.toml"].decode())["package"])
    destination.mkdir(mode=0o700)
    for name, content in files.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(content)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["rehearse","verify","promote"])
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--previous", type=Path, default=ROOT / "dist/hol-ark30-adaptive-0.1.1.crate")
    parser.add_argument("--trust", type=Path)
    parser.add_argument("--receipts", type=Path)
    parser.add_argument("--stage-beta", type=Path, help="After promotion checks, write only the approved beta to a new directory")
    parser.add_argument("--rehearsal", type=Path, default=ROOT / "dist/adaptive-rehearsal.json")
    args = parser.parse_args()
    if args.stage_beta and args.mode != "promote":
        parser.error("--stage-beta requires signed promotion checks")
    current = subject(args.artifacts, args.db.resolve(), args.previous)
    path = args.rehearsal
    if args.mode == "rehearse":
        with path.open("x") as out:
            json.dump(drill(current), out, sort_keys=True, indent=2)
            out.write("\n")
    verify_rehearsal(current, path)
    print("Verified repository tree, both archives, scoped audits, operations and rehearsal signature.")
    if args.mode == "promote":
        approved = verify_promotion(current, args.trust, args.receipts)
        if args.stage_beta:
            stage_beta(approved, args.artifacts, args.stage_beta)
            print(f"Staged beta Cargo inputs in {args.stage_beta}.")
        print(f"Verified signed decisions for hol-ark30-adaptive {BETA} only. No publication performed.")
    else:
        print("Local only. No release authorization.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError, tarfile.TarError) as exc:
        raise SystemExit(f"HOLD. Unable to verify release evidence. {exc}") from exc
