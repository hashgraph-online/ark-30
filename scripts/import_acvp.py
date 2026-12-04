"""Import/check ARK-supported pure-signature groups from pinned NIST ACVP JSON.

Download the six internalProjection.json sources at REVISION into --source-dir
as ark30-acvp-{name}.json. This script is offline and never overwrites vectors.
The checked-in subset retains complete supported groups, not invented answers.
"""
import argparse
import hashlib
import json
from pathlib import Path

REVISION = "975de31eb83d87039ec88934fdc47d8c312b892d"
SOURCES = {
    "ml-keygen": "ML-DSA-keyGen-FIPS204",
    "ml-siggen": "ML-DSA-sigGen-FIPS204",
    "ml-sigver": "ML-DSA-sigVer-FIPS204",
    "slh-keygen": "SLH-DSA-keyGen-FIPS205",
    "slh-siggen": "SLH-DSA-sigGen-FIPS205",
    "slh-sigver": "SLH-DSA-sigVer-FIPS205",
}
PARAMETERS = {"ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-256s"}


def supported(group, mode):
    if group["parameterSet"] not in PARAMETERS:
        return False
    if mode == "keyGen":
        return True
    return (group.get("signatureInterface") == "external"
            and group.get("preHash") == "pure"
            and not group.get("externalMu", False))


def encoded(value):
    return json.dumps(value, indent=2, ensure_ascii=True) + "\n"


def emit(target, value, write):
    text = encoded(value)
    if write and not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("x", encoding="utf-8") as output:
            output.write(text)
    elif target.read_text(encoding="utf-8") != text:
        raise SystemExit(f"ACVP corpus mismatch: {target.name}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-dir", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    destination = Path(__file__).resolve().parents[1] / "vectors/nist"
    provenance = {"repository": "https://github.com/usnistgov/ACVP-Server",
                  "revision": REVISION,
                  "scope": "Complete required-parameter keyGen and external pure sigGen/sigVer groups",
                  "sources": []}
    for name, directory in SOURCES.items():
        raw = (args.source_dir / f"ark30-acvp-{name}.json").read_bytes()
        original = json.loads(raw)
        groups = [g for g in original["testGroups"] if supported(g, original["mode"])]
        if {g["parameterSet"] for g in groups} != ({"ML-DSA-65", "ML-DSA-87"}
                if name.startswith("ml-") else {"SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-256s"}):
            raise SystemExit(f"missing required parameter group: {name}")
        subset = {k: v for k, v in original.items() if k != "testGroups"}
        subset["testGroups"] = groups
        emit(destination / f"{name}.json", subset, args.write)
        count = sum(len(g["tests"]) for g in groups)
        provenance["sources"].append({
            "file": f"{name}.json",
            "url": f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{REVISION}/gen-val/json-files/{directory}/internalProjection.json",
            "upstream_sha256": hashlib.sha256(raw).hexdigest(),
            "subset_sha256": hashlib.sha256(encoded(subset).encode()).hexdigest(),
            "groups": len(groups), "tests": count,
        })
        print(f"{name}: {len(groups)} groups, {count} cases")
    emit(destination / "provenance.json", provenance, args.write)


if __name__ == "__main__":
    main()
