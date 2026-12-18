"""Read public distribution surfaces and compare them to the local candidates.

The command never edits a remote service. It exits with status 1 while any
observed surface is missing or disagrees. Transport failures are errors.
"""
import argparse
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import adaptive_release_gate as gate
from check_adaptive_archives import BETA, STABLE, candidates

ROOT = Path(__file__).resolve().parents[1]
NAME = "hol-ark30-adaptive"
REPO = gate.TARGET


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.skip = False
        self.parts = []
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag in {"style", "script"}:
            self.skip = True
        if tag == "a":
            self.links.append(dict(attrs).get("href") or "")

    def handle_endtag(self, tag):
        if tag in {"style", "script"}:
            self.skip = False

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)

    @property
    def visible(self):
        return " ".join(" ".join(self.parts).split())


def read(url):
    request = Request(url, headers={"User-Agent": "ARK-30-local-readiness/1 (https://hol.org/ark-30)"})
    try:
        with urlopen(request, timeout=30) as response:
            data = response.read(8_000_001)
            if len(data) > 8_000_000:
                raise ValueError("Public response exceeded the check limit")
            return data
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def page(url):
    data = read(url)
    if data is None:
        return None
    parsed = Page()
    parsed.feed(data.decode())
    return parsed


def public_tag(version):
    """Resolve a real tag ref. A raw file URL could also resolve to a branch."""
    tag = f"{NAME}-v{version}"
    git_api = f"https://api.github.com/repos/{REPO}/git"
    data = read(f"{git_api}/ref/tags/{tag}")
    if data is None:
        return None
    ref = gate.decode(data, tag)
    gate.require(ref["ref"] == "refs/tags/" + tag, "Unexpected tag ref")
    target = ref["object"]
    seen = set()
    while target["type"] == "tag":
        sha = target["sha"]
        gate.require(re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", sha)
                     and sha not in seen and len(seen) < 8, "Invalid annotated tag chain")
        obj = read(f"{git_api}/tags/{sha}")
        gate.require(obj is not None, "Missing annotated tag object")
        annotated = gate.decode(obj, tag)
        gate.require(annotated["sha"] == sha and (seen or annotated["tag"] == tag),
                     "Annotated tag mismatch")
        seen.add(sha)
        target = annotated["object"]
    gate.require(target["type"] == "commit" and re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", target["sha"]),
                 "Tag did not resolve to a commit")
    return target["sha"]


def installs(guide, *, exact=False):
    pins = re.findall(r"""cargo install --locked --version (['"]?)(=?)([0-9.a-z-]+)\1 hol-ark30-adaptive(?![\w-])""",
                      guide.visible)
    return [version for _, equals, version in pins if not exact or equals]


def stable_matches(index, checksum):
    """Check the stable line independently of the prerelease."""
    current = index.get(STABLE, {})
    active = [tuple(map(int, v.split("+")[0].split("."))) for v, row in index.items()
              if "-" not in v.split("+")[0] and row.get("yanked") is False]
    return (current.get("cksum") == checksum and current.get("yanked") is False
            and max(active, default=()) == tuple(map(int, STABLE.split("."))))


def registry_install(version, checksum):
    """Only execute explicitly requested installs after the reviewed bytes are public."""
    gate.require(version == BETA, "Only the approved beta may be installed")
    with tempfile.TemporaryDirectory(prefix="adaptive-registry-") as folder:
        work = Path(folder).resolve()
        env = dict(os.environ, CARGO_HOME=str(work / "cargo"), CARGO_TARGET_DIR=str(work / "target"),
                   RUSTUP_TOOLCHAIN="1.88.0")
        subprocess.run(["cargo", "install", "--locked", "--version", "=" + version, NAME,
                        "--root", work / "installed"], cwd=work, env=env, check=True)
        archive, = (work / "cargo/registry/cache").glob("*/" + NAME + "-" + version + ".crate")
        if hashlib.sha256(archive.read_bytes()).hexdigest() != checksum:
            raise ValueError("Installed registry archive has different bytes")
        binary = work / "installed/bin/ark30-adaptive"
        identity = subprocess.check_output([binary, "--version"], text=True, cwd=work).strip()
        if identity != "ark30-adaptive " + version:
            raise ValueError("Unexpected installed executable")
        subprocess.run([sys.executable, "-B", ROOT / "adaptive/tests/cli_workflow.py",
                        binary, "--stdin"], cwd=work, env=env, check=True)
        return True


def verify_version(candidate, index, guide, landing, expected_commit):
    version = candidate["version"]
    record = index.get(version)
    expected = candidate["sha256"]
    tag = f"{NAME}-v{version}"
    commit = public_tag(version)
    docs_url = f"https://docs.rs/{NAME}/{version}/ark30_adaptive/"
    raw = f"https://raw.githubusercontent.com/{REPO}/{tag}/adaptive/"
    paths = ["examples/authorize.rs", "config/starter.json", "config/example.json"]
    if "invoice" in candidate["features"]:
        paths.extend(["examples/invoice.rs", "examples/invoice/wallet.rs"])
    matches = {}
    for path in paths:
        data = read(raw + path)
        matches[path] = data is not None and data == (ROOT / "adaptive" / path).read_bytes()
    docs = page(docs_url)
    checks = {
        "tagCommit": bool(expected_commit and commit == expected_commit),
        "registry": bool(record and record["yanked"] is False and record["cksum"] == expected),
        "download": False,
        "docs": bool(docs and version in docs.visible and "ark30_adaptive" in docs.visible),
        "guideVersion": version in installs(guide, exact=True),
        "guideTaggedExample": all(raw + path in guide.visible.split() or raw + path in guide.links for path in paths),
        "guideDocs": any(link.rstrip("/") in {f"https://docs.rs/{NAME}/{version}", docs_url.rstrip("/")}
                         for link in guide.links),
        "landingVersion": any(link.rstrip("/") == f"https://crates.io/crates/{NAME}/{version}"
                              for link in landing.links),
        "taggedFiles": all(matches.values()),
    }
    if record and checks["registry"]:
        downloaded = read(f"https://static.crates.io/crates/{NAME}/{NAME}-{version}.crate")
        checks["download"] = downloaded is not None and hashlib.sha256(downloaded).hexdigest() == expected
    return dict(version=version, expectedSha256=expected, tag=tag, tagCommit=commit, taggedFiles=matches, checks=checks,
                registryChecksum=record["cksum"] if record else None, passed=all(checks.values()))


def authorized_inputs(args):
    gate.require(args.trust and args.receipts, "Registry installs require signed decisions and trusted public keys")
    current = gate.subject(args.artifacts, args.db.resolve(), args.previous)
    gate.verify_rehearsal(current, args.rehearsal)
    return gate.verify_promotion(current, args.trust, args.receipts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--install", action="store_true", help="Test the beta install after all public checks pass")
    parser.add_argument("--artifacts", type=Path, default=ROOT / "dist/adaptive")
    parser.add_argument("--db", type=Path, default=ROOT / "dist/rustsec")
    parser.add_argument("--previous", type=Path, default=ROOT / "dist/hol-ark30-adaptive-0.1.1.crate")
    parser.add_argument("--rehearsal", type=Path, default=ROOT / "dist/adaptive-rehearsal.json")
    parser.add_argument("--trust", type=Path)
    parser.add_argument("--receipts", type=Path)
    args = parser.parse_args()
    gate.require(not args.output.exists(), "Choose a new rollout report path")
    approved = authorized_inputs(args) if args.install else None
    head = gate.git(ROOT, "rev-parse", "HEAD")
    commit = None if gate.git(ROOT, "status", "--porcelain") else head
    if approved:
        gate.require(approved["releaseCommit"] == commit, "Release checkout changed")
    rows = read("https://index.crates.io/ho/l-/hol-ark30-adaptive")
    if not rows:
        raise ValueError("Registry unavailable")
    index = {}
    for line in rows.splitlines():
        record = gate.decode(line, "registry")
        gate.require(record["name"] == NAME and record["vers"] not in index, "Conflicting registry entry")
        index[record["vers"]] = record
    guide = page("https://hol.org/ark-30/developers")
    landing = page("https://hol.org/ark-30")
    if not guide or not landing:
        raise ValueError("HOL page missing")
    beta, = (spec for spec in candidates() if spec["version"] == BETA)
    for name, item in beta["files"].items():
        if name.startswith(("examples/", "config/")):
            path = ROOT / "adaptive" / item["source"]
            if hashlib.sha256(path.read_bytes()).hexdigest() != item["sha256"]:
                raise ValueError("Changed example or config in " + name)
    prior_commit = public_tag(STABLE)
    prior = gate.load(gate.REPORT / "public-source.json")
    stable_ok = stable_matches(index, prior["sha256"])
    prior_matches = prior_commit == gate.BASE and stable_ok
    result = verify_version(beta, index, guide, landing, commit)
    versions = installs(guide)
    consistent = (prior_matches and result["passed"] and versions == installs(guide, exact=True)
                  and set(versions) == {STABLE, BETA})
    installed = {}
    if consistent and approved:
        gate.require(not gate.git(ROOT, "status", "--porcelain") and gate.git(ROOT, "rev-parse", "HEAD") == commit,
                     "Release checkout changed during public verification")
        gate.require(approved["distribution"] == gate.beta_distribution(approved["versions"])
                     and approved["versions"][STABLE] == prior["sha256"]
                     and approved["versions"][BETA] == result["expectedSha256"],
                     "Unapproved package")
        installed[BETA] = registry_install(BETA, result["expectedSha256"])
    report = dict(package=NAME, checkedAt=datetime.now(timezone.utc).isoformat(), localHead=head,
                  expectedCommit=commit, cleanCheckout=bool(commit),
                  approvalSubjectSha256=gate.digest(gate.canonical(approved)) if approved else None,
                  baselineTagCommit=prior_commit, baselineExpectedCommit=gate.BASE, baselineMatches=prior_matches,
                  publicVersions={v: {"sha256": p["cksum"], "yanked": p["yanked"]}
                  for v, p in index.items()}, observedInstallVersions=versions, stableRegistryMatches=stable_ok,
                  candidates=[result], publicSurfacesMatch=consistent, registryInstalls=installed,
                  ready=consistent and installed == {BETA: True})
    with args.output.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(json.dumps(report, indent=2))
    if not report["ready"]:
        reason = "Registry installation still requires --install." if consistent else "Public distribution is incomplete."
        raise SystemExit("HOLD. " + reason)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError, tarfile.TarError) as exc:
        raise SystemExit(f"HOLD. Unable to verify rollout. {exc}") from exc
