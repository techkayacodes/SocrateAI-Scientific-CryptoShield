"""Validation tests for one-command `socrate-crypto quick-protect` (OSS & Enterprise) and standalone wheel execution."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.cli import main as cli_main  # noqa: E402
from socrate_crypto.industry_plan_b import STRONGSWAN_59_TEMPLATE, STRONGSWAN_60_TEMPLATE  # noqa: E402
from socrate_crypto.quick_protect import render_quick_protect_markdown, run_quick_protect  # noqa: E402


def _make_p256_ca_pem(out_path: Path) -> bool:
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return False
    key_p = out_path.parent / "_ca_p256_tmp.key"
    try:
        subprocess.run(
            [
                openssl_bin, "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", str(key_p), "-out", str(out_path),
                "-days", "30", "-subj", "/CN=Test-P256-Issuing-CA",
                "-addext", "basicConstraints=critical,CA:TRUE",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
    finally:
        if key_p.exists():
            key_p.unlink()
    return out_path.is_file()


class TestQuickProtectOssAndEnterprise(unittest.TestCase):
    def test_clean_repo_passes_and_exports_starter_bundle_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "clean_repo"
            repo.mkdir()
            orig_text = "# Clean documentation file\napp_mode: enabled\n"
            (repo / "app.yaml").write_text(orig_text, encoding="utf-8")
            bundle = root / "out_bundle"

            rep = run_quick_protect(repo, profile="oss", out_dir=bundle, skip_doctor=True)
            self.assertEqual(rep["verdict"], "PASS")
            self.assertEqual(rep["exit_code"], 0)
            self.assertEqual(rep["blocking_findings_count"], 0)
            self.assertEqual(rep["strongswan_template_selection"]["template"], STRONGSWAN_59_TEMPLATE)
            self.assertTrue(rep["threat_feed"]["verified"])
            self.assertEqual((repo / "app.yaml").read_text(encoding="utf-8"), orig_text)

            # Integrity SHA-256 matches canonical body
            body_copy = dict(rep)
            got_sha = body_copy.pop("integrity_sha256")
            expected_sha = hashlib.sha256(
                json.dumps(body_copy, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
            ).hexdigest()
            self.assertEqual(got_sha, expected_sha)

            # Bundle files written cleanly
            self.assertTrue((bundle / "quick_protect_report.json").is_file())
            self.assertTrue((bundle / "quick_protect_summary.md").is_file())
            self.assertTrue((bundle / "cbom.cdx.json").is_file())
            self.assertGreaterEqual(len(rep["exported_bundle"]["recommended_templates_copied"]), 1)

    def test_vulnerable_multi_stack_enterprise_and_option_b_strongswan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            infra = root / "enterprise_infra"
            infra.mkdir()

            sshd_orig = (
                "KexAlgorithms diffie-hellman-group14-sha1,ecdh-sha2-nistp256\n"
                "HostKeyAlgorithms ssh-rsa\n"
                "PubkeyAcceptedAlgorithms ssh-rsa\n"
            )
            swan_orig = (
                "connections {\n"
                "  corp {\n"
                "    version = 2\n"
                "    proposals = aes256-sha256-modp2048\n"
                "    ppk_required = no\n"
                "  }\n"
                "}\n"
            )
            kms_orig = (
                'resource "aws_kms_key" "legacy" {\n'
                '  customer_master_key_spec = "ECC_NIST_P256"\n'
                "  deletion_window_in_days  = 7\n"
                '  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "kms:*", Resource = "*" }] })\n'
                "}\n"
            )
            (infra / "sshd_config").write_text(sshd_orig, encoding="utf-8")
            (infra / "swanctl.conf").write_text(swan_orig, encoding="utf-8")
            (infra / "kms.tf").write_text(kms_orig, encoding="utf-8")
            has_cert = _make_p256_ca_pem(infra / "ca_p256.pem")

            # Enterprise profile with strongSwan 6.0 hint selects strongSwan 6.0 ML-KEM+PPK template!
            bundle6 = root / "bundle_ent_60"
            rep = run_quick_protect(
                infra,
                profile="enterprise",
                out_dir=bundle6,
                ike_version_hint="6.0.1",
                skip_doctor=True,
            )
            self.assertEqual(rep["verdict"], "ACTION_REQUIRED")
            self.assertEqual(rep["exit_code"], 1)
            self.assertEqual(rep["fail_on"], "high")
            self.assertGreater(rep["severity_counts"]["CRITICAL"], 0)
            self.assertGreater(rep["dry_run_patch_diffs_count"], 0)
            self.assertEqual(rep["strongswan_template_selection"]["template"], STRONGSWAN_60_TEMPLATE)
            self.assertIn(STRONGSWAN_60_TEMPLATE, rep["recommended_templates"])
            self.assertNotIn(STRONGSWAN_59_TEMPLATE, rep["recommended_templates"])
            self.assertTrue((bundle6 / "recommended_templates" / "strongswan6_mlkem_ppk_swanctl.conf").is_file())
            self.assertFalse((bundle6 / "recommended_templates" / "strongswan_rfc8784_ppk_swanctl.conf").exists())
            self.assertGreaterEqual(len(rep["exported_bundle"]["dry_run_patches"]), 2)

            if has_cert:
                self.assertGreaterEqual(rep["certificate_files_audited"], 1)
                self.assertGreaterEqual(rep["certificate_finding_count"], 1)
                self.assertTrue(
                    any(f.get("rule_id") == "chrome164-p256-ca-distrust" for f in rep["certificate_findings"]),
                    rep["certificate_findings"],
                )

            # Strictly read-only: target files byte-identical
            self.assertEqual((infra / "sshd_config").read_text(encoding="utf-8"), sshd_orig)
            self.assertEqual((infra / "swanctl.conf").read_text(encoding="utf-8"), swan_orig)
            self.assertEqual((infra / "kms.tf").read_text(encoding="utf-8"), kms_orig)

            # Markdown summary includes key guidance (monitor before enforce, P-384 note, strongSwan selection)
            md = render_quick_protect_markdown(rep)
            self.assertIn("`ENTERPRISE` profile", md)
            self.assertIn("--mode monitor", md)
            self.assertIn("strongswan6_mlkem_ppk_swanctl.conf", md)
            self.assertIn("NOT an ECDLP hedge", md)

            # Default strongSwan selection (no hint, or 5.9 hint) picks 5.9 LTS-safe template
            rep59 = run_quick_protect(infra, profile="oss", ike_version_hint="5.9.13", skip_doctor=True, skip_feed=True)
            self.assertEqual(rep59["strongswan_template_selection"]["template"], STRONGSWAN_59_TEMPLATE)
            self.assertIn(STRONGSWAN_59_TEMPLATE, rep59["recommended_templates"])
            self.assertNotIn(STRONGSWAN_60_TEMPLATE, rep59["recommended_templates"])

    def test_fail_closed_security_invariants_and_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            (repo / "clean.yaml").write_text("enabled: true\n", encoding="utf-8")

            # out_dir == target_dir rejected fail-closed
            with self.assertRaises(ValueError):
                run_quick_protect(repo, out_dir=repo, skip_doctor=True, skip_feed=True)

            # Symlinked target_dir rejected fail-closed
            link_dir = root / "sym_repo"
            link_dir.symlink_to(repo)
            with self.assertRaises(ValueError):
                run_quick_protect(link_dir, skip_doctor=True, skip_feed=True)

            # Symlinked out_dir rejected fail-closed
            real_out = root / "real_out"
            real_out.mkdir()
            link_out = root / "sym_out"
            link_out.symlink_to(real_out)
            with self.assertRaises(ValueError):
                run_quick_protect(repo, out_dir=link_out, skip_doctor=True, skip_feed=True)

            # Invalid profile / fail_on rejected fail-closed
            with self.assertRaises(ValueError):
                run_quick_protect(repo, profile="unknown", skip_doctor=True, skip_feed=True)
            with self.assertRaises(ValueError):
                run_quick_protect(repo, fail_on="bogus", skip_doctor=True, skip_feed=True)

            # Nested out_dir inside target_dir MUST be rejected fail-closed (keeps target_dir strictly read-only!)
            nested_out = repo / "cryptoshield-out"
            with self.assertRaises(ValueError):
                run_quick_protect(repo, out_dir=nested_out, skip_doctor=True, skip_feed=True)
            self.assertFalse(nested_out.exists())

            # CLI smoke test (JSON + Markdown + exit code 2 on error)
            rc_md = cli_main(["quick-protect", "--dir", str(repo), "--profile", "oss", "--format", "md", "--skip-doctor", "--skip-feed"])
            self.assertEqual(rc_md, 0)
            rc_err = cli_main(["quick-protect", "--dir", str(root / "does_not_exist"), "--skip-doctor", "--skip-feed"])
            self.assertEqual(rc_err, 2)

    def test_malformed_pem_does_not_abort_quick_protect_and_k8s_secret_audited(self) -> None:
        """One broken PEM must never abort quick-protect; K8s base64-embedded P-256 certs are audited."""
        import base64

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            infra = root / "mixed_infra"
            infra.mkdir()
            (infra / "broken.pem").write_text(
                "-----BEGIN CERTIFICATE-----\nNOT_VALID_ASN1_DATA\n-----END CERTIFICATE-----\n",
                encoding="utf-8",
            )
            (infra / "mq.mqsc").write_text(
                "DEFINE CHANNEL(APP.SVRCONN) CHLTYPE(SVRCONN) SSLCAUTH(OPTIONAL) SSLCIPH(TLS_RSA_WITH_AES_256_GCM_SHA384)\n",
                encoding="utf-8",
            )
            ca_p = root / "tmp_ca.pem"
            has_cert = _make_p256_ca_pem(ca_p)
            if has_cert:
                b64_cert = base64.b64encode(ca_p.read_bytes()).decode("ascii")
                (infra / "tls_secret.yaml").write_text(
                    "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\n"
                    f"data:\n  tls.crt: {b64_cert}\n",
                    encoding="utf-8",
                )

            rep = run_quick_protect(infra, profile="enterprise", skip_doctor=True, skip_feed=True)
            self.assertEqual(rep["verdict"], "ACTION_REQUIRED")
            self.assertEqual(rep["exit_code"], 1)
            self.assertTrue(any(f["rule_id"] == "ibm-mq-tls-weak" for f in rep["config_findings"]), rep["config_findings"])
            if has_cert:
                self.assertTrue(
                    any(f["rule_id"] == "chrome164-p256-ca-distrust" for f in rep["certificate_findings"]),
                    rep["certificate_findings"],
                )

    @unittest.skipUnless(importlib.util.find_spec("setuptools"), "setuptools needed to build wheel offline")
    def test_installed_wheel_runs_quick_protect_outside_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ, PIP_NO_INDEX="1", PIP_DISABLE_PIP_VERSION_CHECK="1")
            env.pop("PYTHONPATH", None)
            r = subprocess.run(
                [sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "-q", "-w", td, str(ROOT)],
                capture_output=True,
                text=True,
                env=env,
                timeout=600,
            )
            if r.returncode != 0:
                self.skipTest(f"wheel build unavailable offline: {r.stderr.strip()[-300:]}")
            wheel = next(Path(td).glob("socrate_crypto-*.whl"))
            site = Path(td) / "site"
            zipfile.ZipFile(wheel).extractall(site)

            # Empty CWD outside any git checkout + small sample target directory
            empty_cwd = Path(td) / "outside_checkout"
            empty_cwd.mkdir()
            sample = empty_cwd / "sample_app"
            sample.mkdir()
            (sample / "sshd_config").write_text("HostKeyAlgorithms ssh-rsa\n", encoding="utf-8")
            bundle_out = empty_cwd / "protect_bundle"

            env["PYTHONPATH"] = str(site)
            code = "import sys; from socrate_crypto.cli import main; sys.exit(main(sys.argv[1:]))"
            proc = subprocess.run(
                [
                    sys.executable, "-c", code,
                    "quick-protect", "--dir", str(sample),
                    "--profile", "enterprise",
                    "--out-dir", str(bundle_out),
                    "--skip-doctor",
                ],
                cwd=empty_cwd,
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr[-500:])
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["verdict"], "ACTION_REQUIRED")
            self.assertTrue(payload["threat_feed"]["verified"])
            self.assertEqual(payload["threat_feed"]["source"], "bundled_wheel")
            self.assertGreaterEqual(len(payload["exported_bundle"]["recommended_templates_copied"]), 1)
            self.assertGreaterEqual(len(payload["exported_bundle"]["dry_run_patches"]), 1)
            self.assertTrue((bundle_out / "cbom.cdx.json").is_file())
            self.assertTrue((bundle_out / "quick_protect_summary.md").is_file())


if __name__ == "__main__":
    unittest.main()
