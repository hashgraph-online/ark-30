"""Compare public declarations emitted by stable rustdoc for the three real archives."""
import argparse
from hashlib import sha256
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

from check_adaptive_archives import candidates

ROOT = Path(__file__).resolve().parents[1]



class Declarations(HTMLParser):
    """Collect item declarations, public methods and trait headers, excluding prose."""

    def __init__(self):
        super().__init__()
        self.found = set()
        self.tag = None
        self.pieces = []

    def handle_starttag(self, tag, attrs):
        classes = dict(attrs).get("class", "").split()
        if (tag == "pre" and "item-decl" in classes) or (tag in {"h3", "h4"} and "code-header" in classes):
            self.tag = tag
            self.pieces = []

    def handle_data(self, data):
        if self.tag:
            self.pieces.append(data)

    def handle_endtag(self, tag):
        if self.tag != tag:
            return
        self.tag = None
        text = " ".join("".join(self.pieces).split())
        text = re.sub(r"^.*?Source\s*", "", text)
        if text.startswith(("pub ", "impl", "unsafe impl", "#[")):
            self.found.add(text)


def surface(folder):
    items = set()
    for doc in sorted(folder.rglob("*.html")):
        if doc.name == "index.html" or doc.name == "all.html":
            continue
        parser = Declarations()
        parser.feed(doc.read_text())
        key = str(doc.relative_to(folder))
        items.update(key + " " + declaration for declaration in parser.found)
    for required in ("pub fn verify_as(", "pub fn install(", "pub fn prepare(", "pub enum Profile", "pub struct Proof"):
        if not any(required in item for item in items):
            raise ValueError(f"Required rustdoc item missing {required}, inspect {folder}")
    return items


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    prior = json.loads((ROOT / "qualification/adaptive/evidence/public-source.json").read_bytes())
    artifacts = [(args.previous, prior["sha256"], "0.1.1")] + [
        (args.artifacts / entry["name"], entry["sha256"], entry["version"])
        for entry in candidates()]
    report = {"rustdoc": subprocess.check_output(["rustdoc", "-V"], text=True, cwd=ROOT).strip(),
              "scope": "Default features on this host. Public item declarations, method signatures and trait headers. Excludes semantic behavior, downstream trait coherence, target-specific API and ABI.",
              "versions": []}
    with tempfile.TemporaryDirectory(prefix="adaptive-api-") as folder:
        base = Path(folder).resolve()
        baseline = None
        for path, expected, version in artifacts:
            if sha256(path.read_bytes()).hexdigest() != expected:
                raise ValueError("Unreviewed archive")
            with tarfile.open(path) as archive:
                archive.extractall(base, filter="data")
            target = base / f"docs-{version}"
            subprocess.run(["cargo", "doc", "--quiet", "--no-deps", "--lib", "--locked", "--offline",
                            "--manifest-path", base / path.stem / "Cargo.toml", "--target-dir", target],
                           cwd=ROOT, check=True)
            observed = surface(target / "doc/ark30_adaptive")
            if baseline is None:
                baseline = observed
            removed = sorted(baseline - observed)
            added = sorted(observed - baseline)
            print(version, len(observed), "declarations", len(removed), "removed", len(added), "added", flush=True)
            report["versions"].append(dict(version=version, sha256=expected, count=len(observed),
                surfaceSha256=sha256("\n".join(sorted(observed)).encode()).hexdigest(), removed=removed, added=added))
    with args.output.open("x") as out:
        json.dump(report, out, indent=2)
        out.write("\n")
    if any(entry["removed"] for entry in report["versions"]):
        raise SystemExit("Review the public declaration removals")


if __name__ == "__main__":
    main()
