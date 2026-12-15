"""Incremental adoption for small teams: quick-protect --write-baseline / --baseline / --sarif-out.

- Known findings stop blocking; a new weakness, or a second copy of a known one, blocks.
- Moving code (line numbers change) keeps a finding known.
- Secret/key-leak findings (sec-*) are never baselined.
- Invalid baseline files fail closed (exit 2); SARIF carries only new findings and no secret material.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.baseline import BASELINE_SCHEMA, finding_fingerprint  # noqa: E402

WEAK_YAML = "server:\n  ssl:\n    enabled-protocols: TLSv1,TLSv1.1\n"
WEAK_JAVA = 'class C { Object c = javax.crypto.Cipher.getInstance("DESede/ECB/PKCS5Padding"); }\n'
# A syntactically valid but useless PKCS#8 header/footer pair: enough for the secret rule, no real key.
FAKE_KEY = "-----BEGIN " + "PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n-----END " + "PRIVATE KEY-----\n"


def _qp(target: Path, *extra: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    return subprocess.run(
        [sys.executable, "-m", "socrate_crypto.cli", "quick-protect", "--dir", str(target), "--skip-doctor", "--skip-feed",
         "--fail-on", "high", *extra],
        capture_output=True, text=True, env=env, timeout=300,
    )


class TestQuickProtectBaseline(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        base = Path(self._td.name).resolve()
        self.repo = base / "repo"
        self.repo.mkdir()
        (self.repo / "app.yml").write_text(WEAK_YAML)
        self.out = base / "out"
        self.out.mkdir()
        self.baseline = self.out / "baseline.json"

    def tearDown(self) -> None:
        self._td.cleanup()

    def _write_baseline(self) -> dict:
        r = _qp(self.repo, "--write-baseline", str(self.baseline))
        self.assertEqual(r.returncode, 1, r.stderr)  # legacy findings block before the baseline exists
        return json.loads(self.baseline.read_text())

    def test_baseline_accepts_known_findings(self) -> None:
        doc = self._write_baseline()
        self.assertEqual(doc["schema"], BASELINE_SCHEMA)
        self.assertTrue(doc["fingerprints"])
        r = _qp(self.repo, "--baseline", str(self.baseline))
        self.assertEqual(r.returncode, 0, r.stdout[-800:])
        rep = json.loads(r.stdout)
        self.assertEqual(rep["baseline"]["new_findings"], 0)
        self.assertGreater(rep["baseline"]["known_findings"], 0)
        self.assertGreater(rep["severity_counts"]["HIGH"], 0, "known findings are still reported")

    def test_moved_lines_stay_known(self) -> None:
        self._write_baseline()
        (self.repo / "app.yml").write_text("# header comment\n\n" + WEAK_YAML)
        self.assertEqual(_qp(self.repo, "--baseline", str(self.baseline)).returncode, 0)

    def test_new_weakness_and_second_copy_block(self) -> None:
        self._write_baseline()
        (self.repo / "Card.java").write_text(WEAK_JAVA)
        r = _qp(self.repo, "--baseline", str(self.baseline))
        self.assertEqual(r.returncode, 1)
        self.assertGreater(json.loads(r.stdout)["baseline"]["new_findings"], 0)
        (self.repo / "Card.java").unlink()
        (self.repo / "app.yml").write_text(WEAK_YAML + "other:\n  ssl:\n    enabled-protocols: TLSv1,TLSv1.1\n")
        self.assertEqual(_qp(self.repo, "--baseline", str(self.baseline)).returncode, 1, "a second copy is new")

    def test_secrets_are_never_baselined(self) -> None:
        (self.repo / "key.pem").write_text(FAKE_KEY)
        doc = self._write_baseline()
        self.assertGreater(doc["never_baselined_count"], 0)
        r = _qp(self.repo, "--baseline", str(self.baseline))
        self.assertEqual(r.returncode, 1, "a leaked key must keep blocking")
        self.assertTrue(r.stdout)

    def test_invalid_baseline_fails_closed(self) -> None:
        for bad in ('{"schema": "other"}', '{"schema": "%s", "fingerprints": {"zz": 1}}' % BASELINE_SCHEMA, "not json"):
            with self.subTest(bad=bad[:20]):
                self.baseline.write_text(bad)
                self.assertEqual(_qp(self.repo, "--baseline", str(self.baseline)).returncode, 2)

    def test_sarif_has_only_new_findings_and_no_secret_material(self) -> None:
        (self.repo / "key.pem").write_text(FAKE_KEY)
        self._write_baseline()
        (self.repo / "Card.java").write_text(WEAK_JAVA)
        sarif = self.out / "cs.sarif"
        _qp(self.repo, "--baseline", str(self.baseline), "--sarif-out", str(sarif))
        doc = json.loads(sarif.read_text())
        self.assertEqual(doc["version"], "2.1.0")
        rules = {r["ruleId"] for r in doc["runs"][0]["results"]}
        self.assertIn("crypto-forbidden-symmetric-cipher", rules)
        self.assertNotIn("tls-legacy-protocol", rules, "baselined findings are not re-uploaded")
        self.assertTrue(any(r.startswith("sec-") for r in rules), "secret findings stay in the SARIF")
        self.assertNotIn("MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8w", sarif.read_text())

    def test_baseline_committed_in_the_repo_is_not_a_finding(self) -> None:
        inside = self.repo / ".cryptoshield-baseline.json"
        r = _qp(self.repo, "--write-baseline", str(inside))
        self.assertEqual(r.returncode, 1)
        rep = json.loads(_qp(self.repo, "--baseline", str(inside)).stdout)
        self.assertEqual(rep["baseline"]["new_findings"], 0, "the baseline file itself must not raise findings")

    def test_fingerprint_ignores_line_but_not_file_or_rule(self) -> None:
        f = {"rule_id": "tls-legacy-protocol", "location": "a/app.yml:3", "matched_token": "TLSv1"}
        self.assertEqual(finding_fingerprint(f), finding_fingerprint({**f, "location": "a/app.yml:9"}))
        self.assertNotEqual(finding_fingerprint(f), finding_fingerprint({**f, "location": "b/app.yml:3"}))
        self.assertNotEqual(finding_fingerprint(f), finding_fingerprint({**f, "rule_id": "crypto-weak-hash"}))
        cert = {"rule_id": "pp26-4956-rsa-below-3072", "location": "k8s/s.yaml:7#tls.crt", "matched_token": ""}
        self.assertEqual(finding_fingerprint(cert), finding_fingerprint({**cert, "location": "k8s/s.yaml:12#tls.crt"}))


if __name__ == "__main__":
    unittest.main()
