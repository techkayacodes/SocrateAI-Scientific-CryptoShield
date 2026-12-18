"""Tests for Phase 2 (v2.26.0): modular rules package extraction, JS/TS JSDoc comment masking,
and the OSS precision/recall benchmark harness."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto import tls_pki_auditor  # noqa: E402
from socrate_crypto.precision_benchmark import (  # noqa: E402
    OSS_BENCHMARK_CORPUS,
    render_precision_markdown,
    run_offline_precision_benchmark,
)
from socrate_crypto.rules import (  # noqa: E402
    AuditFinding,
    CertSummary,
    RuleRecord,
    audit_live_upstream_tls_cert,
    audit_pem_chain,
    binary_secrets,
    pki_x509,
)


class TestModularRulesAndOssPrecision(unittest.TestCase):
    def test_rules_package_exports_match_tls_pki_auditor_reexports(self) -> None:
        self.assertIs(AuditFinding, tls_pki_auditor.AuditFinding)
        self.assertIs(CertSummary, tls_pki_auditor.CertSummary)
        self.assertIs(audit_pem_chain, tls_pki_auditor.audit_pem_chain)
        self.assertIs(audit_live_upstream_tls_cert, tls_pki_auditor.audit_live_upstream_tls_cert)
        self.assertIs(pki_x509.audit_pem_chain, tls_pki_auditor.audit_pem_chain)
        self.assertIs(binary_secrets._detect_binary_key_container, tls_pki_auditor._detect_binary_key_container)
        self.assertIs(binary_secrets._pkcs12_bag_summary, tls_pki_auditor._pkcs12_bag_summary)
        self.assertTrue(hasattr(RuleRecord, "__dataclass_fields__"))

    def test_js_ts_jsdoc_comments_masked_while_runtime_and_secrets_caught(self) -> None:
        """Issue #21: JS/TS /** ... */ JSDoc comments stay silent; real calls & secrets still fire."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "token.ts").write_text(
                "/**\n"
                " * Legacy migration note:\n"
                " * Previously used crypto.createHash('sha1') and RS256.\n"
                " */\n"
                "import * as crypto from 'crypto';\n"
                "export function weakHash(x: string) {\n"
                "  return crypto.createHash('sha1').update(x).digest('hex');\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "leak.js").write_text(
                "/*\n"
                "-----BEGIN EC PRIVATE KEY-----\n"
                "MHcCAQEEIA0123456789abcdef0123456789abcdef0123456789abcdef012345\n"
                "-----END EC PRIVATE KEY-----\n"
                "*/\n",
                encoding="utf-8",
            )
            rep = tls_pki_auditor.audit_config_directory(root)
            ts_hits = [f for f in rep["findings"] if f["location"].startswith("token.ts:")]
            self.assertEqual([f["rule_id"] for f in ts_hits], ["crypto-weak-hash"])
            self.assertEqual(ts_hits[0]["location"], "token.ts:7")

            js_sec = [f for f in rep["findings"] if f["location"].startswith("leak.js:") and f["rule_id"].startswith("sec-")]
            self.assertTrue(js_sec, "Raw private keys inside JS block comments must remain fail-closed!")

    def test_offline_precision_benchmark_meets_threshold_with_zero_fps(self) -> None:
        rep = run_offline_precision_benchmark(min_precision=0.98)
        self.assertTrue(rep["passed"], f"Offline precision benchmark failed: {rep}")
        self.assertEqual(rep["total_fp"], 0)
        self.assertEqual(rep["total_fn"], 0)
        self.assertEqual(rep["overall_precision"], 1.0)
        self.assertEqual(rep["overall_recall"], 1.0)
        md = render_precision_markdown(rep)
        self.assertIn("PASS", md)
        self.assertIn("crypto-weak-hash", md)

    def test_oss_benchmark_corpus_and_cli_runner(self) -> None:
        self.assertGreaterEqual(len(OSS_BENCHMARK_CORPUS), 25)
        slugs = [r.slug for r in OSS_BENCHMARK_CORPUS]
        self.assertEqual(len(slugs), len(set(slugs)))
        for r in OSS_BENCHMARK_CORPUS:
            self.assertTrue(r.url.startswith("https://github.com/"), r.url)

        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        proc = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::SyntaxWarning",
                str(ROOT / "scripts" / "oss_precision_benchmark.py"),
                "--mode",
                "offline",
                "--fail-below-precision",
            ],
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        self.assertIn("PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
