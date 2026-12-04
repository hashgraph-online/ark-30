"""Import complete SHA2-192s/256s groups from the same pinned public NIST commit.

Leaves archived v1 vectors untouched. Fetches only public NIST fixtures; their
published seeds are known-answer test inputs, never runtime signing material.
"""
import hashlib
import json
import urllib.request
from pathlib import Path

REVISION = "975de31eb83d87039ec88934fdc47d8c312b892d"
PARAMETERS = {"SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s"}
DESTINATION = Path(__file__).resolve().parents[1] / "vectors/nist-v2"


def main():
    DESTINATION.mkdir(exist_ok=True)
    provenance = {"revision": REVISION, "repository": "https://github.com/usnistgov/ACVP-Server", "sources": []}
    for mode in ["keyGen", "sigGen", "sigVer"]:
        url = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{REVISION}/gen-val/json-files/SLH-DSA-{mode}-FIPS205/internalProjection.json"
        with urllib.request.urlopen(url, timeout=60) as response:
            raw = response.read(64 * 1024 * 1024 + 1)
        if len(raw) > 64 * 1024 * 1024:
            raise RuntimeError("public corpus size bound")
        source = json.loads(raw)
        groups = [g for g in source["testGroups"] if g["parameterSet"] in PARAMETERS and
                  (mode == "keyGen" or (g.get("signatureInterface") == "external" and g.get("preHash") == "pure"))]
        if {g["parameterSet"] for g in groups} != PARAMETERS:
            raise RuntimeError("required NIST parameters missing")
        subset = {k: v for k, v in source.items() if k != "testGroups"}
        subset["testGroups"] = groups
        encoded = (json.dumps(subset, indent=2) + "\n").encode()
        filename = f"slh-{mode.lower()}.json"
        with (DESTINATION / filename).open("xb") as output:
            output.write(encoded)
        count = sum(len(g["tests"]) for g in groups)
        provenance["sources"].append({"file": filename, "url": url, "upstream_sha256": hashlib.sha256(raw).hexdigest(), "subset_sha256": hashlib.sha256(encoded).hexdigest(), "groups": len(groups), "tests": count})
        print(f"{filename}: {count} public NIST cases")
    with (DESTINATION / "provenance.json").open("x") as output:
        output.write(json.dumps(provenance, indent=2) + "\n")


if __name__ == "__main__":
    main()
