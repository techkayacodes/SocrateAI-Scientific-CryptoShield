"""Enterprise-estate coverage: JVM/.NET crypto APIs, disabled verification, cleartext channels, XML
signatures, payment-HSM key management, cloud KMS inventory and SSH authorized keys.

Each weak fixture must produce its rule; each hardened twin must produce none of the new rules.
"""

from __future__ import annotations

import base64
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.enterprise_estate_rules import ENTERPRISE_RULE_WORKSTREAMS  # noqa: E402
from socrate_crypto.industry_plan_b import _RULE_TO_WORKSTREAM  # noqa: E402
from socrate_crypto.tls_pki_auditor import audit_config_directory  # noqa: E402


def _ssh_rsa_line(bits: int) -> str:
    def s(b: bytes) -> bytes:
        return struct.pack(">I", len(b)) + b
    n = (1 << (bits - 1)) | 1
    blob = s(b"ssh-rsa") + s(b"\x01\x00\x01") + s(b"\x00" + n.to_bytes(bits // 8, "big"))
    return f"ssh-rsa {base64.b64encode(blob).decode()} user@host\n"


# (relative path, content, expected rule id, expected matched_token prefix)
WEAK = [
    ("a/TrustAll.java", "class T implements javax.net.ssl.X509TrustManager {\n  public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {}\n}\n",
     "enterprise-tls-verification-disabled", "jvm-trust-all"),
    ("a/Hv.java", "class H { javax.net.ssl.HostnameVerifier v = (h, s) -> true; }\n", "enterprise-tls-verification-disabled", "jvm-trust-all"),
    ("a/Http.java", "class X { Object c = HttpClients.custom().setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE); }\n",
     "enterprise-tls-verification-disabled", "jvm-trust-all"),
    ("ci/Jenkinsfile", "pipeline { stages { stage('a') { steps { sh 'curl -k https://x.example/a -o a' } } } }\n",
     "enterprise-tls-verification-disabled", "shell-tls-verify-off"),
    ("ci/fetch.sh", "wget --no-check-certificate https://x.example/a\n", "enterprise-tls-verification-disabled", "shell-tls-verify-off"),
    ("k/values.yaml", "tls:\n  insecureSkipVerify: true\n", "enterprise-tls-verification-disabled", "config-skip-tls-verify"),
    ("k/cfg.json", '{"tls": {"insecureSkipVerify": true}}\n', "enterprise-tls-verification-disabled", "config-skip-tls-verify"),
    ("ans/site.yml", "- name: fetch\n  get_url:\n    url: https://x.example/a\n    validate_certs: false\n",
     "enterprise-tls-verification-disabled", "config-skip-tls-verify"),
    ("yum/internal.repo", "[internal]\nbaseurl=https://repo.example/el9\nsslverify=0\n", "enterprise-tls-verification-disabled", "config-skip-tls-verify"),
    ("d/db.properties", "url=jdbc:sqlserver://db.example:1433;encrypt=true;trustServerCertificate=true\n",
     "enterprise-tls-verification-disabled", "jdbc-trust-server-certificate"),
    ("k/route.yaml", "kind: Route\nspec:\n  tls:\n    termination: edge\n    insecureEdgeTerminationPolicy: Allow\n",
     "enterprise-cleartext-channel", "openshift-route-insecure-allow"),
    ("m/client.properties", "security.protocol=SASL_PLAINTEXT\nsasl.mechanism=PLAIN\n", "enterprise-cleartext-channel", "kafka-sasl_plaintext"),
    ("m/app.yml", "spring:\n  ldap:\n    urls: ldap://dir.corp.example:389\n", "enterprise-cleartext-channel", "ldap-cleartext-url"),
    ("m/ds.properties", "spring.datasource.url=jdbc:postgresql://db.example/app?sslmode=disable\n", "enterprise-cleartext-channel", "db-url-tls-off"),
    ("m/my.properties", "url=jdbc:mysql://db.example:3306/app?useSSL=false\n", "enterprise-cleartext-channel", "db-url-tls-off"),
    ("v/vault.hcl", 'listener "tcp" {\n  tls_disable = 1\n}\n', "enterprise-cleartext-channel", "vault-tls-disable"),
    ("v/daemon.json", '{"insecure-registries": ["reg.example:5000"]}\n', "enterprise-cleartext-channel", "docker-insecure-registry"),
    ("c/Keys.java", 'class K { void k() throws Exception { java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("RSA"); g.initialize(1024); } }\n',
     "code-weak-asymmetric-keygen", "jca-keygen-1024"),
    ("c/Dsa.java", 'class D { Object g = java.security.KeyPairGenerator.getInstance("DSA"); }\n', "code-weak-asymmetric-keygen", "jca-dsa-keygen"),
    ("c/Rsa.cs", "class R { System.Security.Cryptography.RSA r = new RSACryptoServiceProvider(1024); }\n", "code-weak-asymmetric-keygen", "dotnet-keygen-1024"),
    ("c/gen.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n",
     "code-weak-asymmetric-keygen", "python-keygen-1024"),
    ("c/mk.sh", "openssl genrsa -out k.pem 1024\n", "code-weak-asymmetric-keygen", "openssl-keygen-1024"),
    ("x/sp.xml", '<ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>\n', "xmldsig-sha1-signature", "xmldsig-rsa-sha1"),
    ("x/web.config", '<configuration><system.web><machineKey validation="SHA1" decryption="AES"/></system.web></configuration>\n',
     "dotnet-machinekey-weak", "machinekey-validation-sha1"),
    ("p/hsm.properties", "zpk.algorithm=TDES\n", "payments-legacy-key-management", "payment-key-tdes"),
    ("p/kb.yaml", "tr31:\n  key_block_version: A\n", "payments-legacy-key-management", "tr31-keyblock-version-a"),
    ("p/kb.properties", "key.block.version=A\n", "payments-legacy-key-management", "tr31-keyblock-version-a"),
    ("i/kv.tf", 'resource "azurerm_key_vault_key" "k" {\n  key_type = "RSA"\n  key_size = 2048\n}\n', "kms-quantum-vulnerable-key", "azure-kv-rsa-2048"),
    ("i/kv_ec.tf", 'resource "azurerm_key_vault_key" "k" {\n  key_type = "EC-HSM"\n  curve = "P-256"\n}\n', "kms-quantum-vulnerable-key", "azure-kv-ec-hsm-p-256"),
    ("i/kms.tf", 'resource "aws_kms_key" "k" {\n  customer_master_key_spec = "RSA_2048"\n}\n', "kms-quantum-vulnerable-key", "kms-rsa_2048"),
    ("i/gcp.tf", 'resource "google_kms_crypto_key" "k" {\n  version_template {\n    algorithm = "EC_SIGN_P256_SHA256"\n  }\n}\n', "kms-quantum-vulnerable-key", "kms-ec_sign_p256_sha256"),
    ("s/authorized_keys", "ssh-dss AAAAB3NzaC1kc3MAAACBAP1/U4EddRIpUt9KnC7s5Of2EbdSPO9EAMMeP4C2USZpRV1A ops@legacy\n",
     "ssh-authorized-key-weak", "authorized-key-ssh-dss"),
    ("s2/authorized_keys", _ssh_rsa_line(1024), "ssh-authorized-key-weak", "authorized-key-rsa-1024"),
    ("s3/authorized_keys", _ssh_rsa_line(2048), "ssh-authorized-key-weak", "authorized-key-rsa-2048"),
    # IBM MQ TLS / CipherSpecs
    ("mq/chan_opt.mqsc", "DEFINE CHANNEL(APP.SVRCONN) CHLTYPE(SVRCONN) SSLCAUTH(OPTIONAL) SSLCIPH(ANY_TLS13_OR_HIGHER)\n",
     "ibm-mq-tls-weak", "ibmmq-sslcauth-optional"),
    ("mq/chan_rsa.mqsc", "ALTER CHANNEL(APP.SVRCONN) CHLTYPE(SVRCONN) SSLCAUTH(REQUIRED) SSLCIPH(TLS_RSA_WITH_AES_256_GCM_SHA384)\n",
     "ibm-mq-tls-weak", "ibmmq-sslciph-non-pfs-rsa"),
    ("mq/chan_cbc.mqsc", "DEFINE CHANNEL(APP.SVRCONN) CHLTYPE(SVRCONN) SSLCAUTH(REQUIRED) SSLCIPH(ECDHE_RSA_AES_256_CBC_SHA384)\n",
     "ibm-mq-tls-weak", "ibmmq-sslciph-legacy"),
    # Enterprise API Gateways: Apigee XML, Azure APIM XML/Terraform, Kong declarative YAML
    ("gw/apigee_jwt.xml", "<VerifyJWT name='VJ-1'><Algorithm>RS256</Algorithm></VerifyJWT>\n",
     "api-gateway-jwt-mtls-weak", "apigee-verifyjwt-rs256"),
    ("gw/apigee_jwt_none.xml", "<VerifyJWT name='VJ-2'><Algorithm>none</Algorithm></VerifyJWT>\n",
     "api-gateway-jwt-mtls-weak", "apigee-verifyjwt-none"),
    ("gw/apigee_ssl.xml", "<TargetEndpoint><HTTPTargetConnection><SSLInfo><Enabled>true</Enabled><ClientAuthEnabled>false</ClientAuthEnabled><IgnoreValidationErrors>true</IgnoreValidationErrors><Protocols><Protocol>TLSv1.1</Protocol></Protocols></SSLInfo></HTTPTargetConnection></TargetEndpoint>\n",
     "api-gateway-jwt-mtls-weak", "apigee-sslinfo-ignore-validation"),
    ("gw/apim_policy.xml", '<policies><inbound><validate-jwt header-name="Authorization" require-signed-tokens="false" require-expiration-time="false" /></inbound></policies>\n',
     "api-gateway-jwt-mtls-weak", "apim-jwt-unsigned-allowed"),
    ("gw/apim_backend.tf", 'resource "azurerm_api_management_backend" "b" {\n  tls {\n    validate_certificate_chain = false\n    validate_certificate_name  = true\n  }\n}\n',
     "api-gateway-jwt-mtls-weak", "apim-backend-validate_certificate_chain"),
    ("gw/kong_mtls.yaml", "_format_version: '3.0'\nplugins:\n  - name: mtls-auth\n    config:\n      skip_consumer_lookup: true\n      anonymous: guest-user\n",
     "api-gateway-jwt-mtls-weak", "kong-mtls-skip-consumer-lookup"),
    ("gw/kong_jwt_default.yaml", "_format_version: '3.0'\nplugins:\n- name: jwt\n  config:\n    key_claim_name: iss\n",
     "api-gateway-jwt-mtls-weak", "kong-jwt-exp-not-verified"),
    ("gw/kong_svc_jwt.yaml", "_format_version: '3.0'\nservices:\n- name: booking\n  url: https://booking.internal\n  plugins:\n  - name: jwt\n    config:\n      claims_to_verify:\n      - nbf\n  routes:\n  - name: r1\n    paths: [/b]\n",
     "api-gateway-jwt-mtls-weak", "kong-jwt-exp-not-verified"),
    ("gw/kong_jwt.yaml", "_format_version: '3.0'\nplugins:\n  - name: jwt\n    config:\n      claims_to_verify: []\n      maximum_expiration: 0\n",
     "api-gateway-jwt-mtls-weak", "kong-jwt-unbounded-expiration"),
]

# Existing rules extended for enterprise spellings: (path, content, rule id, token substring)
EXTENDED = [
    ("e/Card.java", 'class C { Object c = javax.crypto.Cipher.getInstance("DESede/CBC/PKCS5Padding"); }\n', "crypto-forbidden-symmetric-cipher", "DESede"),
    ("e/Des.java", 'class C { Object c = javax.crypto.Cipher.getInstance("DES/ECB/PKCS5Padding"); }\n', "crypto-forbidden-symmetric-cipher", "DES/ECB"),
    ("e/Md.java", 'class M { Object d = java.security.MessageDigest.getInstance("SHA-1"); }\n', "crypto-weak-hash", "MessageDigest"),
    ("e/Md.cs", "class M { object h = MD5.Create(); }\n", "crypto-weak-hash", "MD5.Create"),
    ("e/envoy.yaml", "tls_params:\n  tls_minimum_protocol_version: TLSv1_0\n", "tls-legacy-protocol", "TLSv1_0"),
    ("e/qm.mqsc", "DEFINE CHANNEL(A) CHLTYPE(SVRCONN) SSLCIPH(TLS_RSA_WITH_3DES_EDE_CBC_SHA)\n", "crypto-forbidden-symmetric-cipher", "3DES"),
]

HARDENED = [
    ("a/Good.java", 'class G {\n  // curl -k and ldap://old.example and DESede in a comment\n  public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) throws java.security.cert.CertificateException { d.checkServerTrusted(c, a); }\n'
     '  void k() throws Exception { java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("RSA"); g.initialize(3072); }\n}\n'),
    ("ci/Jenkinsfile", "pipeline { stages { stage('a') { steps { sh 'curl -fsSL --proto =https https://x.example/a -o a' } } } }\n"),
    ("a/Msg.java", 'class Msg { String m = "Never use NoopHostnameVerifier, (h, s) -> true, or g.initialize(1024)"; }\n'),
    ("k/values.yaml", "tls:\n  insecureSkipVerify: false\n  ssl_verify: true\n"),
    ("ans/site.yml", "- name: fetch\n  get_url:\n    url: https://x.example/a\n    validate_certs: true\n"),
    ("yum/internal.repo", "[internal]\nbaseurl=https://repo.example/el9\nsslverify=1\n"),
    ("k/notes.json", '{"notes": "the auditor detects `InsecureSkipVerify: true` in Go"}\n'),
    ("k/route.yaml", "kind: Route\nspec:\n  tls:\n    termination: reencrypt\n    insecureEdgeTerminationPolicy: Redirect\n"),
    ("m/app.properties", "spring.ldap.urls=ldaps://dir.corp.example:636\nlocal.ldap=ldap://localhost:389\nsecurity.protocol=SASL_SSL\n"
     "spring.datasource.url=jdbc:postgresql://db.example/app?sslmode=verify-full\n"),
    ("v/vault.hcl", 'listener "tcp" {\n  tls_disable = 0\n}\n'),
    ("v/daemon.json", '{"insecure-registries": []}\n'),
    ("x/sp.xml", '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"/>\n'),
    ("x/web.config", '<configuration><system.web><machineKey validation="HMACSHA512" decryption="AES"/></system.web></configuration>\n'),
    ("p/hsm.properties", "zpk.algorithm=AES\nkey.block.version=D\n"),
    ("i/kv.tf", 'resource "azurerm_key_vault_key" "k" {\n  key_type = "RSA-HSM"\n  key_size = 4096\n}\nresource "azurerm_key_vault_key" "e" {\n  key_type = "EC"\n  curve = "P-384"\n}\n'
     'resource "aws_kms_key" "s" {\n  customer_master_key_spec = "ECC_NIST_P384"\n}\n'),
    ("s/authorized_keys", _ssh_rsa_line(4096)),
    ("mq/hardened.mqsc", "DEFINE CHANNEL(APP.SVRCONN) CHLTYPE(SVRCONN) SSLCAUTH(REQUIRED) SSLCIPH(ANY_TLS13_OR_HIGHER)\nALTER CHANNEL(CL.RCVR) CHLTYPE(RCVR) SSLCAUTH(REQUIRED) SSLCIPH(TLS_AES_256_GCM_SHA384)\n"),
    ("gw/apigee_ok.xml", "<!-- <SSLInfo><IgnoreValidationErrors>true</IgnoreValidationErrors></SSLInfo> -->\n<VerifyJWT name='VJ-OK'><Algorithm>ES384</Algorithm></VerifyJWT>\n<SSLInfo><Enabled>true</Enabled><ClientAuthEnabled>true</ClientAuthEnabled><IgnoreValidationErrors>false</IgnoreValidationErrors><Protocols><Protocol>TLSv1.3</Protocol></Protocols></SSLInfo>\n"),
    ("gw/apim_ok.xml", '<policies><inbound><validate-jwt header-name="Authorization" require-signed-tokens="true" require-expiration-time="true" /></inbound></policies>\n'),
    ("gw/apim_ok.tf", 'resource "azurerm_api_management_backend" "ok" {\n  tls {\n    validate_certificate_chain = true\n    validate_certificate_name  = true\n  }\n}\n'),
    ("gw/kong_inline_ok.yaml", "_format_version: '3.0'\nplugins:\n- name: jwt\n  config:\n    claims_to_verify: [exp, nbf]\n    maximum_expiration: 900\n"),
    ("gw/kong_ok.yaml", "_format_version: '3.0'\nplugins:\n  - name: mtls-auth\n    config:\n      skip_consumer_lookup: false\n  - name: jwt\n    config:\n      claims_to_verify:\n        - exp\n      maximum_expiration: 900\n"),
]


def _scan(files) -> list:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        for rel, body, *_ in files:
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        return audit_config_directory(root)["findings"]


class TestEnterpriseEstateRules(unittest.TestCase):
    def test_each_weak_fixture_reports_its_rule(self) -> None:
        for rel, body, rule, token in WEAK:
            with self.subTest(rel=rel):
                hits = [f for f in _scan([(rel, body)]) if f["rule_id"] == rule]
                self.assertTrue(hits, f"{rel}: no {rule}")
                self.assertTrue(any(f["matched_token"].startswith(token) for f in hits), [f["matched_token"] for f in hits])
                self.assertTrue(all(f["location"].startswith(rel + ":") for f in hits))

    def test_existing_rules_cover_enterprise_spellings(self) -> None:
        for rel, body, rule, token in EXTENDED:
            with self.subTest(rel=rel):
                hits = [f for f in _scan([(rel, body)]) if f["rule_id"] == rule]
                self.assertTrue(any(token.lower() in f["matched_token"].lower() for f in hits), (rel, [f["matched_token"] for f in hits]))

    def test_hardened_twins_report_none_of_the_new_rules(self) -> None:
        findings = _scan(HARDENED)
        noisy = [(f["rule_id"], f["location"], f["matched_token"]) for f in findings
                 if f["rule_id"] in ENTERPRISE_RULE_WORKSTREAMS or "desede" in f["matched_token"].lower()]
        self.assertEqual(noisy, [])

    def test_kong_jwt_reports_once_per_plugin_at_its_name_line(self) -> None:
        explicit = "_format_version: '3.0'\nplugins:\n- name: jwt\n  config:\n    claims_to_verify: []\n"
        toks = [f["matched_token"] for f in _scan([("k/explicit.yaml", explicit)]) if f["rule_id"] == "api-gateway-jwt-mtls-weak"]
        self.assertEqual(toks, ["kong-jwt-unbounded-expiration"])
        nested = [w for w in WEAK if w[0] == "gw/kong_svc_jwt.yaml"][0]
        locs = [f["location"] for f in _scan([nested[:2]]) if f["matched_token"] == "kong-jwt-exp-not-verified"]
        self.assertEqual(locs, ["gw/kong_svc_jwt.yaml:6"])

    def test_severities_and_planner_mapping(self) -> None:
        sev = {f["matched_token"]: f["severity"] for f in _scan([w[:2] for w in WEAK])}
        self.assertEqual(sev["authorized-key-rsa-1024"], "HIGH")
        self.assertEqual(sev["authorized-key-rsa-2048"], "MEDIUM")
        self.assertEqual(sev["kms-rsa_2048"], "MEDIUM")
        self.assertEqual(sev["kong-auth-anonymous-fallback"], "MEDIUM")
        for rule_id, value in ENTERPRISE_RULE_WORKSTREAMS.items():
            self.assertEqual(_RULE_TO_WORKSTREAM[rule_id], value)

    def test_apigee_jwt_algorithm_emits_single_gateway_finding(self) -> None:
        """PR #9 review note: Apigee <Algorithm>HS256</Algorithm> should not also emit duplicate jwt-legacy-256-alg."""
        findings = _scan([("gw/vj_hs256.xml", "<VerifyJWT name='VJ-HS'><Algorithm>HS256</Algorithm></VerifyJWT>\n")])
        rules = [f["rule_id"] for f in findings]
        self.assertEqual(rules, ["api-gateway-jwt-mtls-weak"])

    def test_kong_anonymous_suppressed_with_paired_acl_and_medium_without(self) -> None:
        """PR #9 review note: Kong `anonymous:` + `acl` in the same plugins block is suppressed; unpaired is MEDIUM."""
        paired = (
            "_format_version: '3.0'\n"
            "services:\n"
            "  - name: mixed-svc\n"
            "    url: https://mixed.internal\n"
            "    plugins:\n"
            "      - name: mtls-auth\n"
            "        config:\n"
            "          anonymous: guest-user\n"
            "      - name: acl\n"
            "        config:\n"
            "          allow: [admins, guests]\n"
            "  - name: open-svc\n"
            "    url: https://open.internal\n"
            "    plugins:\n"
            "      - name: mtls-auth\n"
            "        config:\n"
            "          anonymous: open-guest\n"
        )
        hits = [f for f in _scan([("gw/kong_acl.yaml", paired)]) if f["matched_token"] == "kong-auth-anonymous-fallback"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "MEDIUM")
        self.assertIn("open-guest", hits[0]["summary"])

    def test_python_docstrings_masked_for_weak_hash_while_runtime_and_secrets_caught(self) -> None:
        """PR #10 Flask run note: docstrings mentioning hashlib.sha1 do not false-trigger; runtime calls & secrets still do."""
        flask_like = (
            '"""Session helpers; legacy docs mention hashlib.sha1 and MD5."""\n'
            "import hashlib\n"
            "class SecureCookieSessionInterface:\n"
            '    """The default digest_method was historically ``hashlib.sha1``."""\n'
            "    digest_method = staticmethod(hashlib.sha1)\n"
            '    """Attribute docstring also mentioning ``hashlib.sha1``."""\n'
            "    def make_legacy(self):\n"
            '        """Function docstring mentioning hashlib.md5."""\n'
            '        return hashlib.new("sha1")\n'
        )
        hits = [f for f in _scan([("src/sessions.py", flask_like)]) if f["rule_id"] == "crypto-weak-hash"]
        lines = sorted(int(f["location"].rsplit(":", 1)[1]) for f in hits)
        # Only lines 5 (`hashlib.sha1`) and 9 (`hashlib.new("sha1")`) — NOT docstrings on lines 1, 4, 6, 8!
        self.assertEqual(lines, [5, 9])

        # Raw secrets inside a docstring MUST still trigger (secret scanners run on unmasked text)
        leak_in_doc = (
            '"""Accidentally pasted key:\n'
            "-----BEGIN EC PRIVATE KEY-----\n"
            "MHcCAQEEIA0123456789abcdef0123456789abcdef0123456789abcdef012345\n"
            "-----END EC PRIVATE KEY-----\n"
            '"""\n'
        )
        sec_hits = [f for f in _scan([("src/leak_doc.py", leak_in_doc)]) if f["rule_id"].startswith("sec-")]
        self.assertTrue(sec_hits, "Secrets inside Python docstrings must remain fail-closed!")

    def test_darwin_os_root_symlink_ancestor_handling(self) -> None:
        """PR #9/#10 macOS note: root-owned /tmp and /var -> private/... ancestors allowed on darwin; user symlinks still rejected."""
        from unittest import mock
        from socrate_crypto import user_rex

        with tempfile.TemporaryDirectory() as td:
            real_dir = Path(td).resolve()
            evil_link = real_dir / "evil_sym"
            evil_link.symlink_to(real_dir)
            # User-created symlinks are ALWAYS refused even on darwin
            with mock.patch.object(user_rex.sys, "platform", "darwin"):
                with self.assertRaises(ValueError):
                    user_rex.reject_symlink_components(evil_link / "out.json")
                # Simulated Apple APFS /var -> private/var root-owned ancestor
                fake_st = mock.Mock(st_uid=0)
                with mock.patch.object(user_rex.os, "lstat", return_value=fake_st), \
                     mock.patch.object(user_rex.os, "readlink", return_value="private/var"):
                    self.assertTrue(user_rex._is_darwin_os_root_symlink(Path("/var")))
                    self.assertFalse(user_rex._is_darwin_os_root_symlink(Path("/var/evil")))
                # Non-root uid must NEVER be allowed
                nonroot_st = mock.Mock(st_uid=501)
                with mock.patch.object(user_rex.os, "lstat", return_value=nonroot_st), \
                     mock.patch.object(user_rex.os, "readlink", return_value="private/var"):
                    self.assertFalse(user_rex._is_darwin_os_root_symlink(Path("/var")))


if __name__ == "__main__":
    unittest.main()
