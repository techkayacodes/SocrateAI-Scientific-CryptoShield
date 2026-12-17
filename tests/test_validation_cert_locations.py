"""Certificate findings name the file that holds the certificate (not `inline.pem`), in JSON, SARIF and baselines.

Before the fix, every certificate found by `quick-protect --dir` / `audit-pki --dir` was reported as
`inline.pem[cert#0:...]`: an adopter could not tell which Secret, bundle or keystore to fix, SARIF pointed at a file
that does not exist, and equal certificates in different files shared one baseline fingerprint.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.baseline import finding_fingerprint  # noqa: E402
from socrate_crypto.siem_governance import _parse_sarif_location  # noqa: E402


def _cli(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    return subprocess.run([sys.executable, "-m", "socrate_crypto.cli", *args], capture_output=True, text=True,
                          env=env, timeout=300)


@unittest.skipUnless(shutil.which("openssl"), "openssl is required to mint test certificates")
class TestCertificateFindingLocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        base = Path(cls._td.name).resolve()
        key, crt = base / "k.key", base / "c.crt"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt),
                        "-days", "2", "-subj", "/CN=legacy.example"], check=True, capture_output=True)
        pem = crt.read_text()
        cls.repo = base / "repo"
        (cls.repo / "k8s").mkdir(parents=True)
        (cls.repo / "pki").mkdir()
        (cls.repo / "pki" / "legacy.crt").write_text(pem)
        b64 = base64.b64encode(pem.encode()).decode()
        (cls.repo / "k8s" / "tls.yaml").write_text(
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: legacy\ntype: kubernetes.io/tls\ndata:\n"
            f"  tls.crt: {b64}\n")
        cls.sarif = base / "cs.sarif"
        r = _cli("quick-protect", "--dir", str(cls.repo), "--skip-doctor", "--skip-feed", "--fail-on", "none",
                 "--sarif-out", str(cls.sarif))
        assert r.returncode == 0, r.stderr[-800:]
        cls.report = json.loads(r.stdout)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def _locations(self) -> list:
        return [f["location"] for f in self.report["certificate_findings"] if f["rule_id"] == "pp26-4956-rsa-below-3072"]

    def test_quick_protect_names_each_source_file(self) -> None:
        locs = self._locations()
        self.assertEqual(len(locs), 2, locs)
        self.assertFalse([loc for loc in locs if "inline.pem" in loc], locs)
        self.assertTrue(any(loc.startswith("pki/legacy.crt[cert#0:") for loc in locs), locs)
        self.assertTrue(any(loc.startswith("k8s/tls.yaml:7#tls.crt[cert#0:") for loc in locs), locs)

    def test_audit_pki_dir_names_each_source_file(self) -> None:
        r = _cli("audit-pki", "--dir", str(self.repo))
        self.assertEqual(r.returncode, 0, r.stderr[-800:])
        out = json.loads(r.stdout)
        locs = [f["location"] for a in out["certificate_audits"] for f in a.get("findings", [])]
        self.assertTrue(locs)
        self.assertFalse([loc for loc in locs if "inline.pem" in loc], locs)

    def test_sarif_points_at_the_real_file_and_line(self) -> None:
        doc = json.loads(self.sarif.read_text())
        got = set()
        for res in doc["runs"][0]["results"]:
            if res["ruleId"] == "pp26-4956-rsa-below-3072":
                pl = res["locations"][0]["physicalLocation"]
                got.add((pl["artifactLocation"]["uri"], pl.get("region", {}).get("startLine")))
        self.assertEqual(got, {("pki/legacy.crt", 1), ("k8s/tls.yaml", 7)})

    def test_same_certificate_in_two_files_has_two_fingerprints(self) -> None:
        prints = {finding_fingerprint(f) for f in self.report["certificate_findings"]
                  if f["rule_id"] == "pp26-4956-rsa-below-3072"}
        self.assertEqual(len(prints), 2)


@unittest.skipUnless(shutil.which("openssl"), "openssl is required to mint test certificates")
class TestKeystoreCertificateFindingLocation(unittest.TestCase):
    """A certificate read from a PKCS#12 truststore is named `<store>#keystore`, next to the PEM file it came from."""

    def test_quick_protect_names_the_truststore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            repo = base / "repo"
            (repo / "ks").mkdir(parents=True)
            crt, p12 = repo / "ks" / "legacy.crt", repo / "ks" / "truststore.p12"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(base / "k.key"),
                            "-out", str(crt), "-days", "2", "-subj", "/CN=legacy.example"],
                           check=True, capture_output=True)
            mk = subprocess.run(["openssl", "pkcs12", "-export", "-nokeys", "-in", str(crt), "-out", str(p12),
                                 "-passout", "pass:changeit"], capture_output=True)
            if mk.returncode != 0 or not p12.is_file():
                self.skipTest("this openssl cannot write a certificate-only PKCS#12 store")
            r = _cli("quick-protect", "--dir", str(repo), "--skip-doctor", "--skip-feed", "--fail-on", "none")
            self.assertEqual(r.returncode, 0, r.stderr[-800:])
            srcs = {f["location"].split("[", 1)[0] for f in json.loads(r.stdout)["certificate_findings"]}
            self.assertEqual(srcs, {"ks/legacy.crt", "ks/truststore.p12#keystore"})


class TestSarifCertificateLocationParsing(unittest.TestCase):
    def test_certificate_location_formats(self) -> None:
        self.assertEqual(_parse_sarif_location("k8s/s.yaml:12#tls.crt[cert#0:CN=a.example]"), ("k8s/s.yaml", 12))
        self.assertEqual(_parse_sarif_location("ks/store.p12#keystore[cert#1:CN=b]"), ("ks/store.p12", 1))
        self.assertEqual(_parse_sarif_location("pki/full.pem[cert#2:CN=c]"), ("pki/full.pem", 1))
        self.assertEqual(_parse_sarif_location("app/app.yml:3"), ("app/app.yml", 3))


if __name__ == "__main__":
    unittest.main()
