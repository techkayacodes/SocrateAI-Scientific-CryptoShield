"""Enterprise finding E-1: `audit-pki --dir` must parse certificates, not only scan them as text.

A P-256 issuing CA inside `fullchain.pem` (leaf + CA bundle) or a DER `.crt` must raise the same
`chrome164-p256-ca-distrust` finding that `audit-pki --pem` raises on the same file.
Certificates are generated at run time with the system `openssl`; no private key stays in the scanned tree.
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


def _run(*args: str) -> None:
    subprocess.run(list(args), check=True, capture_output=True)


def _audit_dir(target: Path) -> dict:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    out = subprocess.run(
        [sys.executable, "-m", "socrate_crypto.cli", "audit-pki", "--dir", str(target), "--json"],
        check=True, capture_output=True, text=True, env=env,
    ).stdout
    return json.loads(out)


def _rules(audit: dict) -> set:
    return {f["rule_id"] for f in audit.get("findings", [])}


@unittest.skipUnless(shutil.which("openssl"), "system openssl required")
class TestAuditPkiDirCertificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        base = Path(cls._td.name)
        keys = base / "keys"
        keys.mkdir()
        cls.p256_dir = base / "p256_estate"
        cls.p256_dir.mkdir()
        cls.p384_dir = base / "p384_estate"
        cls.p384_dir.mkdir()
        for curve, out_dir in (("prime256v1", cls.p256_dir), ("secp384r1", cls.p384_dir)):
            ca_key, ca_pem = keys / f"{curve}_ca.key", keys / f"{curve}_ca.pem"
            _run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", f"ec_paramgen_curve:{curve}", "-nodes",
                 "-keyout", str(ca_key), "-out", str(ca_pem), "-days", "30", "-subj", f"/CN=Lab {curve} CA",
                 "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
            leaf_key, csr, leaf = keys / f"{curve}_leaf.key", keys / f"{curve}.csr", keys / f"{curve}_leaf.pem"
            _run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-nodes",
                 "-keyout", str(leaf_key), "-out", str(csr), "-subj", "/CN=svc.lab")
            _run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_pem), "-CAkey", str(ca_key),
                 "-CAcreateserial", "-days", "10", "-sha384", "-out", str(leaf))
            (out_dir / "fullchain.pem").write_text(leaf.read_text() + ca_pem.read_text())
            _run("openssl", "x509", "-in", str(ca_pem), "-outform", "DER", "-out", str(out_dir / "issuing_ca.crt"))
            # The same chain as a Kubernetes/OpenShift TLS Secret (base64 PEM), a webhook caBundle (base64 PEM)
            # and a JSON ConfigMap holding the CA as base64 DER.
            b64 = lambda data: base64.b64encode(data).decode("ascii")  # noqa: E731
            (out_dir / "k8s").mkdir()
            (out_dir / "k8s" / "tls-secret.yaml").write_text(
                "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: svc-tls\ndata:\n"
                f"  tls.crt: {b64((out_dir / 'fullchain.pem').read_bytes())}\n")
            (out_dir / "k8s" / "webhook.yaml").write_text(
                "kind: ValidatingWebhookConfiguration\nwebhooks:\n- name: v.lab\n  clientConfig:\n"
                f"    caBundle: {b64(ca_pem.read_bytes())}\n")
            (out_dir / "k8s" / "ca-configmap.json").write_text(json.dumps(
                {"kind": "ConfigMap", "binaryData": {"ca.crt": b64((out_dir / "issuing_ca.crt").read_bytes())}}))
        cls.p256 = _audit_dir(cls.p256_dir)
        cls.p384 = _audit_dir(cls.p384_dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def _by_file(self, result: dict) -> dict:
        return {a["file"]: a for a in result["certificate_audits"]}

    def test_p256_ca_in_fullchain_bundle_is_flagged(self) -> None:
        audits = self._by_file(self.p256)
        self.assertIn("chrome164-p256-ca-distrust", _rules(audits["fullchain.pem"]))

    def test_p256_ca_in_der_file_is_flagged(self) -> None:
        audits = self._by_file(self.p256)
        self.assertIn("chrome164-p256-ca-distrust", _rules(audits["issuing_ca.crt"]))

    def test_dir_matches_pem_mode_on_the_same_file(self) -> None:
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        pem_mode = json.loads(subprocess.run(
            [sys.executable, "-m", "socrate_crypto.cli", "audit-pki", "--pem", str(self.p256_dir / "fullchain.pem"),
             "--json"], check=True, capture_output=True, text=True, env=env).stdout)
        self.assertEqual(_rules(pem_mode["pem_audit"]), _rules(self._by_file(self.p256)["fullchain.pem"]))

    def test_certificates_embedded_in_k8s_manifests_are_flagged(self) -> None:
        audits = self._by_file(self.p256)
        for prefix in ("k8s/tls-secret.yaml:7#tls.crt", "k8s/webhook.yaml:5#caBundle", "k8s/ca-configmap.json:1#ca.crt"):
            with self.subTest(source=prefix):
                self.assertIn(prefix, audits)
                self.assertIn("chrome164-p256-ca-distrust", _rules(audits[prefix]))

    def test_embedded_p384_chain_is_parsed_but_not_flagged(self) -> None:
        audits = self._by_file(self.p384)
        self.assertIn("k8s/tls-secret.yaml:7#tls.crt", audits)
        self.assertNotIn("chrome164-p256-ca-distrust", _rules(audits["k8s/tls-secret.yaml:7#tls.crt"]))

    def test_finding_count_is_reported(self) -> None:
        self.assertGreaterEqual(self.p256["certificate_finding_count"], 2)

    def test_p384_chain_is_not_flagged_as_p256(self) -> None:
        for audit in self.p384["certificate_audits"]:
            self.assertNotIn("chrome164-p256-ca-distrust", _rules(audit), audit["file"])

    def test_malformed_certificate_is_reported_without_aborting_the_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td).resolve()
            (target / "broken.pem").write_text(
                "-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAKHHIG1kZWFkYmVlZjANBgkqhkiG9w0BAQsFADAR\n-----END CERTIFICATE-----\n")
            shutil.copy(self.p256_dir / "fullchain.pem", target / "fullchain.pem")
            audits = self._by_file(_audit_dir(target))
            self.assertIn("error", audits["broken.pem"])
            self.assertIn("chrome164-p256-ca-distrust", _rules(audits["fullchain.pem"]))

    def test_config_audit_is_still_present(self) -> None:
        self.assertIn("config_audit", self.p256)



@unittest.skipUnless(shutil.which("openssl"), "system openssl required")
class TestAuditPkiDirKeystores(unittest.TestCase):
    """Java truststores/keystores: certificates are read with $CRYPTOSHIELD_KEYSTORE_PASSWORD, the JDK default
    `changeit` or an empty password; private keys never reach the output; unknown passwords stay opaque."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        base = Path(cls._td.name).resolve()
        keys = base / "keys"
        keys.mkdir()
        cls.estate = base / "stores"
        cls.estate.mkdir()
        cert, key = keys / "rsa1024.pem", keys / "rsa1024.key"
        _run("openssl", "req", "-x509", "-newkey", "rsa:1024", "-nodes", "-keyout", str(key), "-out", str(cert),
             "-days", "30", "-subj", "/CN=legacy.lab")
        for name, pw in (("truststore.p12", "changeit"), ("empty.p12", ""), ("custom.p12", "S3cret-store")):
            _run("openssl", "pkcs12", "-export", "-nokeys", "-in", str(cert), "-out", str(cls.estate / name), "-passout", f"pass:{pw}")
        _run("openssl", "pkcs12", "-export", "-in", str(cert), "-inkey", str(key), "-out", str(cls.estate / "server.pfx"),
             "-passout", "pass:changeit")
        cls.has_keytool = shutil.which("keytool") is not None
        if cls.has_keytool:
            _run("keytool", "-importcert", "-noprompt", "-alias", "legacy", "-file", str(cert), "-keystore",
                 str(cls.estate / "cacerts.jks"), "-storetype", "JKS", "-storepass", "changeit")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def _audit(self, password: str = "") -> dict:
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        env.pop("CRYPTOSHIELD_KEYSTORE_PASSWORD", None)
        if password:
            env["CRYPTOSHIELD_KEYSTORE_PASSWORD"] = password
        out = subprocess.run([sys.executable, "-m", "socrate_crypto.cli", "audit-pki", "--dir", str(self.estate), "--json"],
                             check=True, capture_output=True, text=True, env=env).stdout
        return json.loads(out)

    def test_default_password_stores_are_inventoried(self) -> None:
        audits = {a["file"]: a for a in self._audit()["certificate_audits"]}
        for name in ("truststore.p12#keystore", "empty.p12#keystore", "server.pfx#keystore"):
            with self.subTest(store=name):
                self.assertIn("pp26-4956-rsa-below-3072", _rules(audits[name]))
        if self.has_keytool:
            self.assertIn("pp26-4956-rsa-below-3072", _rules(audits["cacerts.jks#keystore"]))

    def test_custom_password_needs_the_environment_variable(self) -> None:
        self.assertNotIn("custom.p12#keystore", {a["file"] for a in self._audit()["certificate_audits"]})
        audits = {a["file"]: a for a in self._audit("S3cret-store")["certificate_audits"]}
        self.assertIn("pp26-4956-rsa-below-3072", _rules(audits["custom.p12#keystore"]))

    def test_private_keys_and_passwords_never_reach_the_output(self) -> None:
        raw = json.dumps(self._audit("S3cret-store"))
        self.assertNotIn("PRIVATE KEY", raw)
        self.assertNotIn("S3cret-store", raw)
        self.assertNotIn("changeit", raw)


if __name__ == "__main__":
    unittest.main()
