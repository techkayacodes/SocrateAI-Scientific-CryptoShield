"""E-6: JDK security-property files are scanned, and their deny-lists are not reported as weak crypto."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.tls_pki_auditor import audit_config_directory  # noqa: E402

# Deny-lists as shipped in a stock JDK 21 `conf/security/java.security` (backslash continuations included).
JDK21_DENYLISTS = """\
jdk.certpath.disabledAlgorithms=MD2, MD5, SHA1 jdkCA & usage TLSServer, \\
    RSA keySize < 1024, DSA keySize < 1024, EC keySize < 224, \\
    SHA1 usage SignedJAR & denyAfter 2019-01-01
jdk.security.legacyAlgorithms=SHA1, \\
    RSA keySize < 2048, DSA keySize < 2048, \\
    DES, DESede, MD5, RC2, ARCFOUR
jdk.jar.disabledAlgorithms=MD2, MD5, RSA keySize < 1024, \\
    DSA keySize < 1024, SHA1 denyAfter 2019-01-01
jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, DTLSv1.0, RC4, DES, \\
    MD5withRSA, DH keySize < 1024, EC keySize < 224, 3DES_EDE_CBC, anon, NULL, \\
    ECDH
jdk.tls.legacyAlgorithms=NULL, anon, RC4, DES, 3DES_EDE_CBC
"""


def _scan(files: dict) -> dict:
    with tempfile.TemporaryDirectory() as td:
        for name, body in files.items():
            p = Path(td) / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        return audit_config_directory(Path(td))


class TestJdkSecurityFiles(unittest.TestCase):
    def test_stock_denylists_are_not_findings(self) -> None:
        rep = _scan({"conf/security/java.security": JDK21_DENYLISTS})
        self.assertEqual(rep["files_scanned"], 1)
        self.assertEqual(rep["findings"], [], rep["findings"])

    def test_p256_only_named_groups_is_reported(self) -> None:
        rep = _scan({"java.security": JDK21_DENYLISTS + "jdk.tls.namedGroups=secp256r1\n"})
        rules = {(f["rule_id"], f["location"].rsplit(":", 1)[1]) for f in rep["findings"]}
        last_line = str(len((JDK21_DENYLISTS + "x").splitlines()))
        self.assertIn(("ecc-p256-standalone", last_line), rules, rep["findings"])
        self.assertTrue(all(line == last_line for _, line in rules), rep["findings"])

    def test_override_file_suffix_is_scanned(self) -> None:
        # -Djava.security.properties=/etc/app/tls-override.security
        rep = _scan({"tls-override.security": "jdk.tls.namedGroups=secp256r1\n"})
        self.assertIn("ecc-p256-standalone", {f["rule_id"] for f in rep["findings"]})

    def test_denylist_continuation_ends(self) -> None:
        # The line after the deny-list (no trailing backslash) is scanned normally again.
        rep = _scan({"java.security": "jdk.tls.disabledAlgorithms=SSLv3, \\\n    TLSv1\nhttps.protocols=TLSv1.1\n"})
        self.assertEqual({f["location"] for f in rep["findings"]}, {"java.security:3"}, rep["findings"])


if __name__ == "__main__":
    unittest.main()
