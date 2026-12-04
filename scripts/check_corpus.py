"""Check retained NIST corpus byte hashes, group counts and case counts offline."""
import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1] / "vectors/nist"
provenance = json.loads((root / "provenance.json").read_text())
total = 0
for source in provenance["sources"]:
    raw = (root / source["file"]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != source["subset_sha256"]:
        raise SystemExit(f"corpus hash mismatch: {source['file']}")
    dataset = json.loads(raw)
    groups = dataset["testGroups"]
    cases = sum(len(group["tests"]) for group in groups)
    if len(groups) != source["groups"] or cases != source["tests"]:
        raise SystemExit(f"corpus coverage mismatch: {source['file']}")
    total += cases
if total != 216:
    raise SystemExit("required NIST corpus coverage changed")
print(f"Retained NIST provenance verified: {total} cases at {provenance['revision']}")
