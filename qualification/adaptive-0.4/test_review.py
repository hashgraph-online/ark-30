"""Regression checks for the saved qualification records and advisory comparison."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest
from summarize import ranks, validate

HERE = Path(__file__).resolve().parent
DATA = HERE / "evidence/sessions"


class EvidenceTests(unittest.TestCase):
    @staticmethod
    def record(key):
        return json.loads((DATA / (key + ".json")).read_bytes())

    def test_nearest_rank(self):
        self.assertEqual(ranks(range(1,101)),dict(p50=50.5,p95=95,p99=99,maximum=100))

    def test_platform_identity(self):
        name = "x64-nodeWorker-check24"
        original = self.record(name)
        for change in [dict(arch="arm64"),dict(engine="webkit"),dict(candidate="0"*64),
                       dict(offline=False),dict(node="v26.15.0"),dict(fallback=False)]:
            with self.assertRaises(ValueError):
                validate(name, {**original, **change})

    def test_identity_and_privacy(self):
        name = "arm-nodeWorker-tail8"
        original = self.record(name)
        for change in [dict(containerCPUs=2), dict(fixtures="0"*64), dict(cpu="removed"),
                       dict(samples=["other"]), dict(warmupPerWorker=0)]:
            with self.assertRaises(ValueError):
                validate(name, {**original, **change})

    def test_worker_coverage(self):
        name = "mac-chrome-check"
        result = self.record(name)
        result["coverage"]["messages"] -= 1
        with self.assertRaises(ValueError):
            validate(name,result)

    def test_pairs(self):
        name = "arm-nodeWorker-tail8"
        for action in ["bad-time","missing","substitution","order"]:
            result = self.record(name)
            r = result["rounds"][0]
            if action == "bad-time":
                r["candidate"]["rows"]["clone"][0][0] = float("nan")
            elif action == "missing":
                r["original"]["rows"]["transfer"].pop()
            elif action == "substitution":
                result["original"] = result["candidate"]
            else:
                r["order"].reverse()
            with self.assertRaises(ValueError):
                validate(name,result)

    def test_advisory_bounds(self):
        data = [dict(id="example",name="demo",version=v,listed=False,enumerated=False,
                     ranges=[dict(type="SEMVER",events=[{"introduced":"0"},{"fixed":"1.2.0"},
                              {"introduced":"2.0.0"},{"last_affected":"2.1.0"}])])
                for v in ("1.1.9","1.2.0","2.0.0","2.1.0","2.1.1")]
        data.append(dict(id="unknown",name="other",version="0.1.0",listed=False,enumerated=False,ranges=[]))
        data.append(dict(id="enum",name="listed",version="1.0.0",listed=True,enumerated=True,ranges=[]))
        result = json.loads(subprocess.check_output([
            "node",HERE/"ranges.cjs",Path(shutil.which("npm")).resolve()],
            input=json.dumps(data),text=True))
        self.assertEqual(result["affected"],["demo@1.1.9 example","demo@2.0.0 example",
                                            "demo@2.1.0 example","listed@1.0.0 enum"])
        self.assertEqual(result["unresolved"],["other@0.1.0 unknown"])


if __name__ == "__main__":
    unittest.main()
