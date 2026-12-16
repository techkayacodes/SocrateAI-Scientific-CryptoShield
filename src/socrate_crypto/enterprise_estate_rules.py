"""Enterprise-estate rules: JVM/.NET crypto APIs, disabled TLS verification, cleartext channels,
XML signatures, payment-HSM key management, cloud KMS key inventory and SSH authorized keys.

Called once per scanned file by ``tls_pki_auditor.audit_config_directory``. Every rule is line-based
on active (comment-stripped) text, anchored on a product-specific key or API call so that a bare
algorithm name in prose does not fire.
"""

from __future__ import annotations

import base64
import re
import struct
from typing import Callable, List, Optional, Sequence, Tuple

# rule id -> (Plan B workstream, priority, remediation headline); merged into industry_plan_b's map.
ENTERPRISE_RULE_WORKSTREAMS = {
    "enterprise-tls-verification-disabled": ("B1", "P0", "Re-enable certificate and hostname verification (JVM TrustManager/HostnameVerifier, curl/wget/git, K8s/Helm insecureSkipVerify, JDBC trustServerCertificate); pin a private CA instead"),
    "enterprise-cleartext-channel": ("B1", "P0", "Close cleartext channels: OpenShift Route `insecureEdgeTerminationPolicy: Redirect|None`, Kafka SASL_SSL with SCRAM-SHA-512, LDAPS/StartTLS, JDBC sslmode=verify-full, Vault TLS, no insecure registries"),
    "code-weak-asymmetric-keygen": ("B4", "P1", "Generate RSA >= 3072 (CNSA 2.0 / PP-26-4956) or ECDSA P-384 keys; plan ML-DSA for signatures"),
    "xmldsig-sha1-signature": ("B4", "P1", "Sign SAML/WS-Security/XML documents with rsa-sha384 or ecdsa-sha384 (RFC 9231) and SHA-384 digests; reject SHA-1 in the IdP/SP policy"),
    "dotnet-machinekey-weak": ("B4", "P1", "Set ASP.NET machineKey validation=\"HMACSHA512\" decryption=\"AES\" (keys from a vault, not web.config)"),
    "payments-legacy-key-management": ("B4", "P1", "Migrate payment HSM keys from TDEA to AES (ANSI X9.24-3 / PCI PIN 18-3) and TR-31 key blocks to version D (AES)"),
    "kms-quantum-vulnerable-key": ("B4", "P1", "Inventory cloud KMS/Key Vault keys: rotate RSA-2048/P-256 to RSA-3072+/P-384 now and adopt ML-DSA/ML-KEM key types as providers ship them"),
    "ssh-authorized-key-weak": ("B4", "P1", "Replace DSA and RSA < 3072 authorized keys with ECDSA P-384 (or ed25519 as transition) user keys or SSH certificates"),
    "ibm-mq-tls-weak": ("B1", "P0", "Enforce IBM MQ mTLS `SSLCAUTH(REQUIRED)` and TLS 1.3 CipherSpec `ANY_TLS13_OR_HIGHER` / `TLS_AES_256_GCM_SHA384` (eliminate non-PFS `TLS_RSA_*` and CBC/SHA-1 suites)"),
    "api-gateway-jwt-mtls-weak": ("B4", "P1", "Harden API Gateway (Apigee/Azure APIM/Kong) JWT verification (`ES384`/`PS384`, require signed+expiring tokens) and upstream/client mTLS verification"),
}

# ---------------------------------------------------------------- disabled verification
_JVM_EMPTY_TRUST_RE = re.compile(r"\bvoid\s+checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*\}")
_JVM_TRUST_ALL_RE = re.compile(
    r"\b(?:NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|TrustAllStrategy|"
    r"InsecureTrustManagerFactory\.INSTANCE|TrustSelfSignedStrategy)\b"
)
_JVM_HOSTNAME_TRUE_RE = re.compile(
    r"\b(?:HostnameVerifier\b[^;]*?\(\s*\w+\s*,\s*\w+\s*\)\s*->\s*true\b|"
    r"setHostnameVerifier\s*\(\s*\(\s*\w+\s*,\s*\w+\s*\)\s*->\s*true\b|"
    r"boolean\s+verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true\s*;)"
)
_SHELL_INSECURE_RE = re.compile(
    r"(?:\bcurl\b[^|;&\n]*?\s(?:-k|--insecure)(?=\s|$|['\"])|\bwget\b[^|;&\n]*?\s--no-check-certificate\b|"
    r"\bhttp\.sslVerify\s*=?\s*false\b|\bGIT_SSL_NO_VERIFY\s*=\s*['\"]?(?:1|true)\b)",
    re.IGNORECASE,
)
_SKIP_VERIFY_KEYS = (
    r"(insecureSkipVerify|insecure_skip_verify|insecure-skip-tls-verify|skipTLSVerify|"
    r"skip_tls_verify|tlsSkipVerify|tls_skip_verify|disableSslVerification|"
    r"ssl_verify|verify_ssl|validate_certs|tls_verify|sslverify)"
)
# Keys whose *false* value turns verification off (Ansible validate_certs, yum/dnf sslverify, ...).
_POSITIVE_VERIFY_KEYS = {"ssl_verify", "verify_ssl", "validate_certs", "tls_verify", "sslverify"}
# A real key/value: YAML/properties/HCL key at line start, or a quoted JSON key with a bare boolean.
# Prose such as "detects `InsecureSkipVerify: true`" inside a JSON string matches neither.
_CFG_SKIP_VERIFY_RE = re.compile(
    r"^\s*(?:-\s+)?['\"]?" + _SKIP_VERIFY_KEYS + r"['\"]?\s*[:=]\s*['\"]?(true|yes|on|1|false|no|off|0)['\"]?\s*[,;]?\s*$"
    r"|(?<![A-Za-z0-9_`])\"" + _SKIP_VERIFY_KEYS + r"\"\s*:\s*(true|false)\b",
    re.IGNORECASE,
)
_JDBC_TRUST_SERVER_RE = re.compile(r"\btrustServerCertificate\s*=\s*true\b", re.IGNORECASE)

# ---------------------------------------------------------------- cleartext channels
_ROUTE_ALLOW_RE = re.compile(r"^\s*insecureEdgeTerminationPolicy\s*:\s*['\"]?Allow['\"]?\s*$")
_KAFKA_PLAINTEXT_RE = re.compile(r"(?<![A-Za-z0-9_.])security[._]protocol\s*[:=]\s*['\"]?(SASL_PLAINTEXT|PLAINTEXT)\b", re.IGNORECASE)
_LDAP_URL_RE = re.compile(r"(?<![A-Za-z0-9+.-])ldap://(?!localhost\b|127\.0\.0\.1\b|\[::1\])[A-Za-z0-9.-]+", re.IGNORECASE)
_DB_TLS_OFF_RE = re.compile(
    r"(?:jdbc:|postgres(?:ql)?://|mysql://|mongodb(?:\+srv)?://|sqlserver://)[^\s'\"]*?[?&;](?:sslmode=(disable|allow|prefer)|useSSL=false|"
    r"encrypt=false|requireSSL=false|ssl=false|tls=false)\b",
    re.IGNORECASE,
)
_VAULT_TLS_DISABLE_RE = re.compile(r"^\s*tls_disable\s*=\s*['\"]?(1|true)['\"]?\s*$", re.IGNORECASE)
_DOCKER_INSECURE_REG_RE = re.compile(r"['\"]insecure-registries['\"]\s*:\s*\[\s*['\"]")

# ---------------------------------------------------------------- weak key generation in code
_RSA_KEYGEN_SMALL_RES: Sequence[Tuple[re.Pattern, str]] = (
    (re.compile(r"\b(?:KeyPairGenerator|kpg|keyGen|generator|gen|g)\s*\.\s*initialize\s*\(\s*(512|768|1024|1536)\b"), "jca"),
    (re.compile(r"\bnew\s+(?:RSACryptoServiceProvider|DSACryptoServiceProvider)\s*\(\s*(512|768|1024|1536)\s*\)"), "dotnet"),
    (re.compile(r"\b(?:RSA|DSA)\.Create\s*\(\s*(512|768|1024|1536)\s*\)"), "dotnet"),
    (re.compile(r"\bgenerate_private_key\s*\([^)]*?key_size\s*=\s*(512|768|1024|1536)\b"), "python"),
    (re.compile(r"\brsa\.GenerateKey\s*\([^,]+,\s*(512|768|1024|1536)\s*\)"), "go"),
    (re.compile(r"\bgenerateKeyPairSync\s*\(\s*['\"]rsa['\"][^)]*?modulusLength\s*:\s*(512|768|1024|1536)\b"), "node"),
    (re.compile(r"\bopenssl\s+genrsa\b[^\n|;&]*?\s(512|768|1024|1536)\b"), "openssl"),
    (re.compile(r"\bssh-keygen\b[^\n|;&]*?-t\s+(?:rsa|dsa)\b[^\n|;&]*?-b\s+(512|768|1024|1536)\b"), "ssh-keygen"),
)
_JCA_DSA_RE = re.compile(r"\bKeyPairGenerator\.getInstance\s*\(\s*['\"]DSA['\"]")

# ---------------------------------------------------------------- XML signatures / .NET machineKey
_XMLDSIG_SHA1_RE = re.compile(
    r"http://www\.w3\.org/2000/09/xmldsig#(?:rsa-sha1|dsa-sha1|hmac-sha1|sha1)\b|"
    r"http://www\.w3\.org/2001/04/xmldsig-more#(?:rsa-md5|md5|hmac-md5)\b|"
    r"http://www\.w3\.org/2009/xmldsig11#dsa-sha256\b"
)
_MACHINEKEY_RE = re.compile(r"<machineKey\b[^>]*>", re.IGNORECASE)
_MACHINEKEY_WEAK_ATTR_RE = re.compile(r"\b(validation|decryption)\s*=\s*['\"](SHA1|MD5|3DES|DES|TripleDES|HMACSHA1)['\"]", re.IGNORECASE)

# ---------------------------------------------------------------- payments / HSM
_PAY_KEY_ALG_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:zmk|zpk|zek|zak|tmk|tpk|tak|pvk|cvk|bdk|ipek|kek|kbpk|lmk|pek|mk[-_.]?(?:ac|smi|smc))"
    r"[\w.-]*\s*[:=]\s*['\"]?(TDES|TDEA|2TDEA|3TDEA|DES|DESede|double(?:[-_ ]length)?|single(?:[-_ ]length)?)\b",
    re.IGNORECASE,
)
_PAY_KEY_BLOCK_A_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:tr[-_.]?31|key[-_.]?block)[\w.-]*?(?:version|ver|format)\s*[:=]\s*['\"]?([ABC])['\"]?(?![A-Za-z0-9])",
    re.IGNORECASE,
)

# ---------------------------------------------------------------- cloud KMS inventory
_KMS_SPEC_RE = re.compile(
    r"\b(?:customer_master_key_spec|key_spec|KeySpec|algorithm)\s*[:=]\s*['\"]"
    r"(RSA_2048|ECC_NIST_P256|ECC_SECG_P256K1|RSA_SIGN_PKCS1_2048_SHA256|RSA_SIGN_PSS_2048_SHA256|"
    r"RSA_DECRYPT_OAEP_2048_SHA(?:1|256)|EC_SIGN_P256_SHA256|EC_SIGN_SECP256K1_SHA256)['\"]"
)
_TF_RESOURCE_RE = re.compile(r'^\s*resource\s+"([A-Za-z0-9_]+)"')
_TF_KV_KEY_TYPE_RE = re.compile(r'^\s*key_type\s*=\s*"(RSA|RSA-HSM|EC|EC-HSM)"', re.IGNORECASE)
_TF_KV_KEY_SIZE_RE = re.compile(r"^\s*key_size\s*=\s*(\d+)")
_TF_KV_CURVE_RE = re.compile(r'^\s*curve\s*=\s*"(P-256K?|P-384|P-521)"', re.IGNORECASE)

# ---------------------------------------------------------------- SSH authorized keys
_AUTH_KEY_RE = re.compile(r"(?:^|\s)(ssh-dss|ssh-rsa)\s+([A-Za-z0-9+/]{40,}={0,2})(?:\s|$)")

# ---------------------------------------------------------------- IBM MQ TLS / CipherSpecs
_IBMMQ_SSLCAUTH_OPT_RE = re.compile(r"\bSSLCAUTH\s*\(\s*OPTIONAL\s*\)", re.IGNORECASE)
_IBMMQ_SSLCIPH_NON_PFS_RE = re.compile(r"\bSSLCIPH\s*\(\s*(TLS_RSA_WITH_[A-Z0-9_]+)\s*\)", re.IGNORECASE)
_IBMMQ_SSLCIPH_LEGACY_RE = re.compile(
    r"\bSSLCIPH\s*\(\s*([A-Z0-9_]*(?:_CBC_|_SHA\b|NULL_|RC4_|TRIPLE_DES_|DES_)[A-Z0-9_]*)\s*\)",
    re.IGNORECASE,
)

# ---------------------------------------------------------------- Enterprise API Gateways (Apigee, Azure APIM, Kong)
_APIGEE_JWT_ALG_RE = re.compile(r"<\s*Algorithm\s*>\s*(none|HS256|RS256|ES256|PS256)\s*<\s*/\s*Algorithm\s*>", re.IGNORECASE)
_APIGEE_SSL_IGNORE_ERR_RE = re.compile(r"<\s*IgnoreValidationErrors\s*>\s*true\s*<\s*/\s*IgnoreValidationErrors\s*>", re.IGNORECASE)
_APIGEE_SSL_CLIENT_AUTH_OFF_RE = re.compile(r"<\s*ClientAuthEnabled\s*>\s*false\s*<\s*/\s*ClientAuthEnabled\s*>", re.IGNORECASE)
_APIGEE_SSL_ENABLED_OFF_RE = re.compile(r"<\s*Enabled\s*>\s*false\s*<\s*/\s*Enabled\s*>", re.IGNORECASE)
_APIGEE_SSL_LEGACY_PROTO_RE = re.compile(r"<\s*Protocol\s*>\s*(SSLv3|TLSv1(?:\.0)?|TLSv1\.1)\s*<\s*/\s*Protocol\s*>", re.IGNORECASE)
_APIM_VALIDATE_JWT_START_RE = re.compile(r"<\s*(?:validate-jwt|validate-azure-ad-token)\b", re.IGNORECASE)
_APIM_REQ_SIGNED_FALSE_RE = re.compile(r'\brequire-signed-tokens\s*=\s*["\']false["\']', re.IGNORECASE)
_APIM_REQ_EXP_FALSE_RE = re.compile(r'\brequire-expiration-time\s*=\s*["\']false["\']', re.IGNORECASE)
_APIM_TF_VALIDATE_FALSE_RE = re.compile(
    r"^\s*(validate_certificate_chain|validate_certificate_name)\s*=\s*false\b",
    re.IGNORECASE,
)
_KONG_PLUGIN_NAME_RE = re.compile(r"^\s*(?:-\s+)?name\s*:\s*['\"]?([A-Za-z0-9_-]+)['\"]?\s*$", re.IGNORECASE)
_KONG_SKIP_CONSUMER_RE = re.compile(r"^\s*skip_consumer_lookup\s*:\s*true\b", re.IGNORECASE)
_KONG_ANON_FALLBACK_RE = re.compile(r"^\s*anonymous\s*:\s*['\"]?([A-Za-z0-9_.-]+)['\"]?\s*$", re.IGNORECASE)
_KONG_CLAIMS_EMPTY_RE = re.compile(r"^\s*claims_to_verify\s*:\s*\[\s*\]\s*$", re.IGNORECASE)
_KONG_MAX_EXP_ZERO_RE = re.compile(r"^\s*maximum_expiration\s*:\s*0\s*$", re.IGNORECASE)
# `exp` named in claims_to_verify, inline (`[exp, nbf]`) or as a block-list item (`- exp`).
_KONG_CLAIMS_EXP_RE = re.compile(r"^\s*(?:claims_to_verify\s*:.*\bexp\b|-\s*['\"]?exp['\"]?\s*$)", re.IGNORECASE)

_CODE_EXTS = {".java", ".kt", ".kts", ".scala", ".groovy", ".cs", ".py", ".go", ".js", ".mjs", ".cjs", ".ts"}
_SHELL_LIKE_EXTS = {".sh", ".bash", ".yml", ".yaml", ".groovy", ".txt", ".cfg", ".conf"}
_SHELL_LIKE_NAMES = {"jenkinsfile", "dockerfile", "makefile", ".gitlab-ci.yml"}
_CONFIG_EXTS = {".yml", ".yaml", ".json", ".properties", ".conf", ".cnf", ".cfg", ".ini", ".toml", ".env", ".xml", ".tf", ".hcl", ".tfvars", ".repo"}


def _rsa_bits_from_ssh_blob(b64: str) -> Optional[int]:
    """Modulus size of an ssh-rsa public-key blob (RFC 4253 §6.6), or None if it does not parse."""
    try:
        blob = base64.b64decode(b64, validate=True)
        fields = []
        off = 0
        for _ in range(3):
            (n,) = struct.unpack(">I", blob[off:off + 4])
            fields.append(blob[off + 4:off + 4 + n])
            off += 4 + n
        if fields[0] != b"ssh-rsa":
            return None
        modulus = fields[2].lstrip(b"\x00")
        return len(modulus) * 8 - (8 - modulus[0].bit_length()) if modulus else None
    except (ValueError, struct.error, IndexError):
        return None


def scan_enterprise_estate(
    rel: str,
    name_lower: str,
    ext_lower: str,
    active_lines: Sequence[Tuple[int, str]],
    add: Callable[..., None],
    string_masked_lines: Optional[Sequence[str]] = None,
) -> None:
    """Report enterprise-estate findings for one file through ``add(rule_id=..., severity=..., ...)``.

    ``string_masked_lines`` (C-style code only) has string literals blanked: rules that match API or class
    names use it, so a message such as ``"never use NoopHostnameVerifier"`` does not fire."""
    is_code = ext_lower in _CODE_EXTS
    is_jvm = ext_lower in {".java", ".kt", ".kts", ".scala", ".groovy"}
    is_shell_like = ext_lower in _SHELL_LIKE_EXTS or name_lower in _SHELL_LIKE_NAMES
    is_config = ext_lower in _CONFIG_EXTS or name_lower in {"jenkinsfile"}
    is_tf = ext_lower in {".tf", ".hcl", ".tfvars"}
    is_authorized_keys = name_lower in {"authorized_keys", "authorized_keys2"}

    def emit(rule_id: str, severity: str, standard: str, lineno: int, summary: str, token: str) -> None:
        add(
            rule_id=rule_id,
            severity=severity,
            standard=standard,
            location=f"{rel}:{lineno}",
            summary=summary,
            remediation=ENTERPRISE_RULE_WORKSTREAMS[rule_id][2],
            matched_token=token,
        )

    is_xml = ext_lower == ".xml"
    is_yaml = ext_lower in {".yml", ".yaml"}
    is_mqsc = ext_lower == ".mqsc"
    joined_lower = "\n".join(a for _, a in active_lines).lower()
    is_apigee_jwt = is_xml and ("<verifyjwt" in joined_lower or "<generatejwt" in joined_lower)
    is_kong_yaml = is_yaml and (
        "_format_version" in joined_lower
        or (
            "plugins:" in joined_lower
            and any(k in joined_lower for k in ("mtls-auth", "claims_to_verify", "maximum_expiration", "skip_consumer_lookup"))
        )
    )

    tf_resource = ""
    kv_block: dict = {}
    in_xml_comment = False
    in_apigee_sslinfo = False
    in_apim_jwt_tag = False
    kong_plugin = ""
    kong_plugin_ind = -1
    kong_plugin_dash = False  # plugin opened by a `- name:` list item (its keys sit deeper than the dash)
    kong_jwt = {"line": 0, "exp": False, "flagged": False}
    kong_plugins_ind = -1
    kong_scope_has_acl = False
    kong_scope_anons: List[Tuple[int, str, str]] = []

    def close_kong_plugin() -> None:
        """Kong's jwt plugin verifies no registered claim by default: without `exp` in claims_to_verify,
        expired tokens are accepted. Reported when the plugin block ends."""
        nonlocal kong_plugin, kong_plugin_ind
        if kong_plugin == "jwt" and kong_jwt["line"] and not kong_jwt["exp"] and not kong_jwt["flagged"]:
            emit("api-gateway-jwt-mtls-weak", "HIGH", "RFC 8725 / Kong Gateway JWT Hardening",
                 kong_jwt["line"], "Kong `jwt` plugin does not list `exp` in `claims_to_verify` (Kong's default): expired tokens are accepted.",
                 "kong-jwt-exp-not-verified")
        kong_plugin = ""
        kong_plugin_ind = -1
        kong_jwt.update(line=0, exp=False, flagged=False)

    def flush_kong_plugins_scope() -> None:
        """Emit buffered Kong `anonymous:` fallbacks at MEDIUM unless paired with an `acl` plugin in the same scope."""
        nonlocal kong_plugins_ind, kong_scope_has_acl
        if kong_scope_anons and not kong_scope_has_acl:
            for a_line, a_plugin, a_val in kong_scope_anons:
                emit("api-gateway-jwt-mtls-weak", "MEDIUM", "Kong Gateway Auth Hardening",
                     a_line, f"Kong `{a_plugin}` plugin configures `anonymous: {a_val}` fallback without a paired `acl` plugin (verify unauthenticated fallback is intended).",
                     "kong-auth-anonymous-fallback")
        kong_scope_anons.clear()
        kong_scope_has_acl = False
        kong_plugins_ind = -1

    def flush_kv() -> None:
        if not kv_block:
            return
        kt = kv_block.get("type", "").upper()
        if kt.startswith("RSA"):
            size = kv_block.get("size")
            if size is not None and size < 3072:
                emit("kms-quantum-vulnerable-key", "MEDIUM", "NSA PP-26-4956 (RSA >= 3072) / NIST IR 8547 (RSA deprecated 2030)",
                     kv_block["line"], f"Azure Key Vault key `{kt}` {size}-bit: below the 3072-bit floor and quantum-vulnerable; inventory for migration.",
                     f"azure-kv-{kt.lower()}-{size}")
        elif kt.startswith("EC"):
            curve = kv_block.get("curve", "P-256")
            if curve.upper() in {"P-256", "P-256K"}:
                emit("kms-quantum-vulnerable-key", "MEDIUM", "CNSA 2.0 (P-384) / NIST IR 8547",
                     kv_block["line"], f"Azure Key Vault key `{kt}` on {curve}: below CNSA 2.0 P-384 and quantum-vulnerable; inventory for migration.",
                     f"azure-kv-{kt.lower()}-{curve.lower()}")
        kv_block.clear()

    for lineno, act in active_lines:
        if not act.strip():
            continue

        # Strip XML comments (`<!-- ... -->`) on .xml files so commented-out gateway policies never fire
        xml_act = act
        if is_xml:
            if in_xml_comment:
                if "-->" in xml_act:
                    xml_act = xml_act.split("-->", 1)[1]
                    in_xml_comment = False
                else:
                    continue
            xml_act = re.sub(r"<!--.*?-->", "", xml_act)
            if "<!--" in xml_act:
                xml_act = xml_act.split("<!--", 1)[0]
                in_xml_comment = True
            if not xml_act.strip():
                continue

        # -- disabled TLS verification
        code = string_masked_lines[lineno - 1] if string_masked_lines is not None and lineno <= len(string_masked_lines) else act
        if is_jvm:
            m = _JVM_EMPTY_TRUST_RE.search(code) or _JVM_TRUST_ALL_RE.search(code) or _JVM_HOSTNAME_TRUE_RE.search(code)
            if m:
                emit("enterprise-tls-verification-disabled", "HIGH", "RFC 6125 / OWASP ASVS 9.2.1",
                     lineno, "JVM TLS client accepts any certificate or host name (empty checkServerTrusted, trust-all strategy, or HostnameVerifier returning true).",
                     "jvm-trust-all")
        if is_shell_like:
            m = _SHELL_INSECURE_RE.search(act)
            if m:
                emit("enterprise-tls-verification-disabled", "HIGH", "RFC 6125 / SLSA (artifact fetch integrity)",
                     lineno, "Command disables TLS verification while fetching (curl -k/--insecure, wget --no-check-certificate, git sslVerify=false).",
                     "shell-tls-verify-off")
        if is_config and ext_lower != ".go":
            m = _CFG_SKIP_VERIFY_RE.search(act)
            if m:
                key = (m.group(1) or m.group(3)).lower()
                val = (m.group(2) or m.group(4)).lower()
                verify_off = (val in {"false", "no", "off", "0"}) if key in _POSITIVE_VERIFY_KEYS else (val in {"true", "yes", "on", "1"})
                if verify_off:
                    emit("enterprise-tls-verification-disabled", "HIGH", "RFC 6125 / CIS Kubernetes Benchmark",
                         lineno, f"Configuration disables TLS certificate verification (`{m.group(0).strip()}`).", "config-skip-tls-verify")
        if (is_config or is_code) and _JDBC_TRUST_SERVER_RE.search(act):
            emit("enterprise-tls-verification-disabled", "HIGH", "RFC 6125 / Microsoft JDBC & ODBC TLS guidance",
                 lineno, "Database connection trusts any server certificate (`trustServerCertificate=true`).", "jdbc-trust-server-certificate")

        # -- cleartext channels
        if ext_lower in {".yml", ".yaml", ".json"} and _ROUTE_ALLOW_RE.search(act):
            emit("enterprise-cleartext-channel", "HIGH", "OpenShift Route TLS / PCI DSS 4.0 Req 4.2.1",
                 lineno, "OpenShift Route serves the same host over plain HTTP (`insecureEdgeTerminationPolicy: Allow`).", "openshift-route-insecure-allow")
        if is_config or is_code:
            m = _KAFKA_PLAINTEXT_RE.search(act)
            if m:
                emit("enterprise-cleartext-channel", "HIGH", "Kafka security / PCI DSS 4.0 Req 4.2.1",
                     lineno, f"Kafka client uses `security.protocol={m.group(1).upper()}`: records{' and SASL credentials' if 'SASL' in m.group(1).upper() else ''} travel unencrypted.",
                     f"kafka-{m.group(1).lower()}")
            m = _LDAP_URL_RE.search(act)
            if m:
                emit("enterprise-cleartext-channel", "HIGH", "RFC 4513 §3 (StartTLS/LDAPS) / PCI DSS 4.0 Req 8.3.2",
                     lineno, "LDAP directory reached over cleartext `ldap://`: bind credentials and directory data are exposed.", "ldap-cleartext-url")
            m = _DB_TLS_OFF_RE.search(act)
            if m:
                emit("enterprise-cleartext-channel", "HIGH", "PCI DSS 4.0 Req 4.2.1 / NSA PP-26-4956 Action 2",
                     lineno, "Database connection string disables or makes TLS optional (sslmode=disable/allow/prefer, useSSL=false, encrypt=false).",
                     "db-url-tls-off")
        if is_tf and _VAULT_TLS_DISABLE_RE.search(act):
            emit("enterprise-cleartext-channel", "HIGH", "HashiCorp Vault production hardening",
                 lineno, "Vault listener runs with `tls_disable`: tokens and secrets cross the network in cleartext.", "vault-tls-disable")
        if ext_lower == ".json" and _DOCKER_INSECURE_REG_RE.search(act):
            emit("enterprise-cleartext-channel", "HIGH", "SLSA / CIS Docker Benchmark 2.4",
                 lineno, "Docker daemon trusts `insecure-registries`: images are pulled over HTTP or unverified TLS.", "docker-insecure-registry")

        # -- IBM MQ TLS & CipherSpecs (.mqsc or explicit MQSC directives)
        if is_mqsc or ("sslcauth(" in act.lower() or "sslciph(" in act.lower()):
            if _IBMMQ_SSLCAUTH_OPT_RE.search(act):
                emit("ibm-mq-tls-weak", "HIGH", "IBM MQ TLS Hardening / PCI DSS 4.0 Req 4.2.1",
                     lineno, "IBM MQ channel sets `SSLCAUTH(OPTIONAL)` — client certificate mTLS authentication is not enforced.",
                     "ibmmq-sslcauth-optional")
            m_mq_rsa = _IBMMQ_SSLCIPH_NON_PFS_RE.search(act)
            if m_mq_rsa:
                emit("ibm-mq-tls-weak", "HIGH", "RFC 8446 / NSA PP-26-4956 / IBM MQ TLS 1.3",
                     lineno, f"IBM MQ channel uses non-PFS static RSA CipherSpec `{m_mq_rsa.group(1)}` (no forward secrecy; migrate to `ANY_TLS13_OR_HIGHER`).",
                     "ibmmq-sslciph-non-pfs-rsa")
            else:
                m_mq_leg = _IBMMQ_SSLCIPH_LEGACY_RE.search(act)
                if m_mq_leg:
                    emit("ibm-mq-tls-weak", "HIGH", "RFC 8446 / IBM MQ TLS 1.3",
                         lineno, f"IBM MQ channel uses legacy CBC/SHA-1/NULL/RC4 CipherSpec `{m_mq_leg.group(1)}` (migrate to `ANY_TLS13_OR_HIGHER`).",
                         "ibmmq-sslciph-legacy")

        # -- Enterprise API Gateways: Apigee XML, Azure APIM XML/TF, Kong declarative YAML
        if is_xml:
            xml_l = xml_act.lower()
            if is_apigee_jwt:
                m_ajwt = _APIGEE_JWT_ALG_RE.search(xml_act)
                if m_ajwt:
                    alg = m_ajwt.group(1)
                    sev_a = "CRITICAL" if alg.lower() == "none" else "HIGH"
                    emit("api-gateway-jwt-mtls-weak", sev_a, "RFC 8725 / Apigee VerifyJWT Policy",
                         lineno, f"Apigee JWT policy configures weak/legacy `<Algorithm>{alg}</Algorithm>` (migrate to ES384/PS384).",
                         f"apigee-verifyjwt-{alg.lower()}")
            if "<sslinfo" in xml_l:
                in_apigee_sslinfo = True
            if in_apigee_sslinfo:
                if _APIGEE_SSL_IGNORE_ERR_RE.search(xml_act):
                    emit("api-gateway-jwt-mtls-weak", "HIGH", "RFC 6125 / Apigee SSLInfo Hardening",
                         lineno, "Apigee `<SSLInfo>` sets `<IgnoreValidationErrors>true</IgnoreValidationErrors>` (disables upstream TLS certificate validation).",
                         "apigee-sslinfo-ignore-validation")
                if _APIGEE_SSL_CLIENT_AUTH_OFF_RE.search(xml_act):
                    emit("api-gateway-jwt-mtls-weak", "HIGH", "Apigee mTLS Hardening / NSA PP-26-4956",
                         lineno, "Apigee `<SSLInfo>` sets `<ClientAuthEnabled>false</ClientAuthEnabled>` (mutual TLS disabled).",
                         "apigee-sslinfo-mtls-disabled")
                if _APIGEE_SSL_ENABLED_OFF_RE.search(xml_act):
                    emit("api-gateway-jwt-mtls-weak", "HIGH", "Apigee TLS Hardening / PCI DSS 4.0",
                         lineno, "Apigee `<SSLInfo>` sets `<Enabled>false</Enabled>` (upstream TLS disabled).",
                         "apigee-sslinfo-tls-disabled")
                m_ap_proto = _APIGEE_SSL_LEGACY_PROTO_RE.search(xml_act)
                if m_ap_proto:
                    emit("api-gateway-jwt-mtls-weak", "HIGH", "RFC 8996 / Apigee SSLInfo Hardening",
                         lineno, f"Apigee `<SSLInfo>` allows deprecated protocol `<Protocol>{m_ap_proto.group(1)}</Protocol>`.",
                         "apigee-sslinfo-legacy-protocol")
                if "</sslinfo>" in xml_l:
                    in_apigee_sslinfo = False

            if _APIM_VALIDATE_JWT_START_RE.search(xml_act):
                in_apim_jwt_tag = True
            if in_apim_jwt_tag:
                if _APIM_REQ_SIGNED_FALSE_RE.search(xml_act):
                    emit("api-gateway-jwt-mtls-weak", "CRITICAL", "RFC 8725 / Azure APIM JWT Validation",
                         lineno, "Azure APIM `<validate-jwt>` sets `require-signed-tokens=\"false\"` (accepts unsigned JWTs!).",
                         "apim-jwt-unsigned-allowed")
                if _APIM_REQ_EXP_FALSE_RE.search(xml_act):
                    emit("api-gateway-jwt-mtls-weak", "HIGH", "RFC 8725 / Azure APIM JWT Validation",
                         lineno, "Azure APIM `<validate-jwt>` sets `require-expiration-time=\"false\"` (accepts non-expiring JWTs).",
                         "apim-jwt-no-expiration")
                if ">" in xml_act:
                    in_apim_jwt_tag = False

        if is_kong_yaml:
            ind_k = len(act) - len(act.lstrip(" "))
            if kong_plugin and (ind_k <= kong_plugin_ind if kong_plugin_dash else ind_k < kong_plugin_ind):
                close_kong_plugin()
            if re.match(r"^\s*plugins\s*:\s*$", act):
                close_kong_plugin()
                flush_kong_plugins_scope()
                kong_plugins_ind = ind_k
            elif kong_plugins_ind >= 0 and (
                ind_k < kong_plugins_ind
                or (ind_k == kong_plugins_ind and not act.lstrip().startswith("-"))
            ):
                close_kong_plugin()
                flush_kong_plugins_scope()
            m_kp = _KONG_PLUGIN_NAME_RE.match(act)
            if m_kp:
                close_kong_plugin()
                pname = m_kp.group(1).lower()
                if pname == "acl":
                    kong_scope_has_acl = True
                elif pname in {"jwt", "mtls-auth"}:
                    kong_plugin = pname
                    kong_plugin_ind = ind_k
                    kong_plugin_dash = act.lstrip().startswith("-")
                    if pname == "jwt":
                        kong_jwt["line"] = lineno
            elif kong_plugin:
                if kong_plugin == "jwt" and _KONG_CLAIMS_EXP_RE.match(act):
                    kong_jwt["exp"] = True
                if kong_plugin == "mtls-auth" and _KONG_SKIP_CONSUMER_RE.search(act):
                    emit("api-gateway-jwt-mtls-weak", "HIGH", "Kong Gateway mTLS-Auth Hardening",
                         lineno, "Kong `mtls-auth` plugin enables `skip_consumer_lookup: true` without explicit consumer binding.",
                         "kong-mtls-skip-consumer-lookup")
                m_kanon = _KONG_ANON_FALLBACK_RE.match(act)
                if m_kanon and m_kanon.group(1).lower() not in {"null", "none", "~", "false"}:
                    kong_scope_anons.append((lineno, kong_plugin, m_kanon.group(1)))
                if kong_plugin == "jwt" and (_KONG_CLAIMS_EMPTY_RE.match(act) or _KONG_MAX_EXP_ZERO_RE.match(act)):
                    kong_jwt["flagged"] = True
                    emit("api-gateway-jwt-mtls-weak", "HIGH", "RFC 8725 / Kong Gateway JWT Hardening",
                         lineno, "Kong `jwt` plugin disables `exp` claim enforcement (`claims_to_verify: []` or `maximum_expiration: 0`).",
                         "kong-jwt-unbounded-expiration")

        # -- weak key generation in code / scripts
        if is_code or is_shell_like:
            for rx, kind in _RSA_KEYGEN_SMALL_RES:
                m = rx.search(code)
                if m:
                    emit("code-weak-asymmetric-keygen", "HIGH", "NIST SP 800-131A Rev 2 / NSA PP-26-4956 (RSA >= 3072)",
                         lineno, f"Code generates a {m.group(1)}-bit RSA/DSA key ({kind}).", f"{kind}-keygen-{m.group(1)}")
                    break
            if is_jvm and _JCA_DSA_RE.search(act):
                emit("code-weak-asymmetric-keygen", "HIGH", "FIPS 186-5 (DSA withdrawn for signing)",
                     lineno, "Code generates DSA keys (`KeyPairGenerator.getInstance(\"DSA\")`), withdrawn for signature generation by FIPS 186-5.", "jca-dsa-keygen")

        # -- XML signatures / machineKey
        if ext_lower in {".xml", ".config", ".wsdl", ".xsd", ".json", ".yml", ".yaml", ".properties"} or is_code:
            m = _XMLDSIG_SHA1_RE.search(xml_act if is_xml else act)
            if m:
                emit("xmldsig-sha1-signature", "HIGH", "NIST SP 800-131A Rev 2 (SHA-1 signatures disallowed) / RFC 9231",
                     lineno, f"XML signature uses a SHA-1/MD5 algorithm URI (`{m.group(0).rsplit('#', 1)[1]}`) — SAML assertions/metadata or WS-Security.",
                     f"xmldsig-{m.group(0).rsplit('#', 1)[1]}")
        if ext_lower in {".config", ".xml"}:
            mk = _MACHINEKEY_RE.search(xml_act if is_xml else act)
            if mk:
                for wm in _MACHINEKEY_WEAK_ATTR_RE.finditer(mk.group(0)):
                    emit("dotnet-machinekey-weak", "HIGH", "NIST SP 800-131A Rev 2 / ASP.NET machineKey guidance",
                         lineno, f"ASP.NET machineKey `{wm.group(1)}=\"{wm.group(2)}\"` protects view state / auth cookies with a legacy algorithm.",
                         f"machinekey-{wm.group(1).lower()}-{wm.group(2).lower()}")

        # -- payments / HSM key management
        if is_config:
            m = _PAY_KEY_ALG_RE.search(act)
            if m:
                emit("payments-legacy-key-management", "HIGH", "PCI PIN Security Req 18-3 / ANSI X9.24-3 / NIST SP 800-131A Rev 2 (TDEA disallowed after 2023)",
                     lineno, f"Payment HSM key configured as `{m.group(1)}` (TDEA/DES): disallowed for encryption after 2023; migrate to AES keys.",
                     f"payment-key-{m.group(1).lower()}")
            m = _PAY_KEY_BLOCK_A_RE.search(act)
            if m and m.group(1).upper() == "A":
                emit("payments-legacy-key-management", "HIGH", "PCI PIN Security Req 18-3 / ANSI X9.143 (TR-31)",
                     lineno, "TR-31 key block version A (key variant binding) is no longer accepted by PCI PIN; use version D (AES key derivation binding).",
                     "tr31-keyblock-version-a")

        # -- cloud KMS inventory & Azure APIM backend Terraform TLS verification
        if is_config or is_code:
            m = _KMS_SPEC_RE.search(act)
            if m:
                emit("kms-quantum-vulnerable-key", "MEDIUM", "NSA PP-26-4956 / CNSA 2.0 / NIST IR 8547",
                     lineno, f"Cloud KMS key spec `{m.group(1)}`: below RSA-3072/P-384 and quantum-vulnerable; inventory for migration.",
                     f"kms-{m.group(1).lower()}")
        if is_tf:
            rm = _TF_RESOURCE_RE.match(act)
            if rm:
                flush_kv()
                tf_resource = rm.group(1)
                if tf_resource == "azurerm_key_vault_key":
                    kv_block["line"] = lineno
            elif tf_resource == "azurerm_key_vault_key":
                tm = _TF_KV_KEY_TYPE_RE.match(act)
                if tm:
                    kv_block["type"] = tm.group(1)
                sm = _TF_KV_KEY_SIZE_RE.match(act)
                if sm:
                    kv_block["size"] = int(sm.group(1))
                cm = _TF_KV_CURVE_RE.match(act)
                if cm:
                    kv_block["curve"] = cm.group(1)
            elif tf_resource == "azurerm_api_management_backend":
                m_apim_tf = _APIM_TF_VALIDATE_FALSE_RE.match(act)
                if m_apim_tf:
                    emit("api-gateway-jwt-mtls-weak", "HIGH", "RFC 6125 / Azure APIM Backend TLS",
                         lineno, f"Azure APIM backend disables `{m_apim_tf.group(1)} = false` (upstream certificate validation bypassed).",
                         f"apim-backend-{m_apim_tf.group(1).lower()}")

        # -- SSH authorized keys
        if is_authorized_keys:
            m = _AUTH_KEY_RE.search(act)
            if m:
                if m.group(1) == "ssh-dss":
                    emit("ssh-authorized-key-weak", "HIGH", "OpenSSH 7.0+ (DSA disabled) / FIPS 186-5",
                         lineno, "authorized_keys grants access to a DSA (`ssh-dss`) key.", "authorized-key-ssh-dss")
                else:
                    bits = _rsa_bits_from_ssh_blob(m.group(2))
                    if bits is not None and bits < 3072:
                        emit("ssh-authorized-key-weak", "HIGH" if bits < 2048 else "MEDIUM", "NIST SP 800-131A Rev 2 / NSA PP-26-4956 (RSA >= 3072)",
                             lineno, f"authorized_keys grants access to a {bits}-bit RSA key.", f"authorized-key-rsa-{bits}")
    flush_kv()
    close_kong_plugin()
    flush_kong_plugins_scope()
