"""X.509 PEM certificate chain and live out-of-band TLS certificate auditing.

Extracted from `tls_pki_auditor.py` (Roadmap Direction 4) to isolate PKI certificate
classification, Chrome 164 P-256 CA distrust, NSA PP-26-4956 allowlisting, and
`openssl s_client` live-endpoint auditing into a dedicated module.
"""

from __future__ import annotations

import ipaddress
import math
import re
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


@dataclass(frozen=True)
class AuditFinding:
    """Single structured compliance or cryptographic risk finding."""

    rule_id: str
    severity: str  # CRITICAL | HIGH | MEDIUM | INFO
    standard: str
    location: str
    summary: str
    remediation: str
    matched_token: str = ""


@dataclass(frozen=True)
class CertSummary:
    """Parsed summary of a single X.509 certificate in a PEM chain."""

    position: int
    subject: str
    issuer: str
    is_ca: bool
    key_algorithm: str
    curve_or_bits: str
    signature_algorithm: str
    x509_version: int = 3


def _split_pem_blocks(pem_text: str) -> List[str]:
    # L2-M1 fix: Support CERTIFICATE, TRUSTED CERTIFICATE, and X509 CERTIFICATE PEM headers.
    return re.findall(
        r"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----.*?-----END (?:TRUSTED |X509 )?CERTIFICATE-----",
        pem_text,
        flags=re.S,
    )


def _parse_single_cert_openssl(pem_block: str, position: int) -> CertSummary:
    """Parse one X.509 PEM certificate safely using local OpenSSL."""
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-text"],
        input=pem_block,
        capture_output=True,
        text=True,
        check=True,
    )
    txt = proc.stdout

    def grab(pattern: str, default: str = "unknown") -> str:
        m = re.search(pattern, txt)
        return m.group(1).strip() if m else default

    ver_str = grab(r"Version:\s*(\d+)", "3")
    x509_ver = int(ver_str) if ver_str.isdigit() else 3
    subject = grab(r"Subject:\s*(.+)")
    issuer = grab(r"Issuer:\s*(.+)")
    sig_alg = grab(r"Signature Algorithm:\s*(.+)")
    pub_alg = grab(r"Public Key Algorithm:\s*(.+)")

    # H2 fix: When Signature Algorithm is rsassaPss, capture Hash Algorithm & Mask Algorithm!
    if "rsassapss" in sig_alg.lower():
        pss_hash = grab(r"Hash Algorithm:\s*([^\n]+)", "sha1 (default)")
        sig_alg = f"{sig_alg} ({pss_hash})"

    # C2 fix: Parse CA:TRUE strictly inside the X509v3 Basic Constraints extension block,
    # NEVER across Subject/CN! Also detect explicit Key Usage: Certificate Sign and v1 roots.
    bc_match = re.search(
        r"X509v3 Basic Constraints:(?:\s*critical)?\s*\n\s*([^\n]+)",
        txt,
    )
    bc_val = bc_match.group(1).strip() if bc_match else ""
    ku_match = re.search(
        r"X509v3 Key Usage:(?:\s*critical)?\s*\n\s*([^\n]+)",
        txt,
    )
    ku_val = ku_match.group(1).strip() if ku_match else ""

    if bc_val:
        is_ca = "CA:TRUE" in bc_val
    else:
        # X.509 v1 or missing Basic Constraints: self-signed cert or Key Usage Certificate Sign => treat as CA!
        is_ca = (subject == issuer and subject != "unknown") or ("Certificate Sign" in ku_val)

    curve_or_bits = "unknown"
    pub_up = pub_alg.upper()
    if "ID-ECPUBLICKEY" in pub_up or "EC" in pub_up:
        nist_name = grab(r"NIST CURVE:\s*([^\s]+)", "")
        asn1_oid = grab(r"ASN1 OID:\s*([^\s]+)", "")
        bits = grab(r"Public-Key:\s*\((\d+)\s*bit\)", "")
        if nist_name:
            curve_or_bits = nist_name
        elif asn1_oid:
            curve_or_bits = asn1_oid
        elif bits:
            curve_or_bits = f"EC-explicit-{bits}"
        else:
            curve_or_bits = "EC-unknown"
    elif "RSAENCRYPTION" in pub_up or "RSA" in pub_up:
        bits = grab(r"Public-Key:\s*\((\d+)\s*bit\)", "0")
        curve_or_bits = f"RSA-{bits}"
    elif "DSAENCRYPTION" in pub_up or pub_up == "DSA":
        bits = grab(r"Public-Key:\s*\((\d+)\s*bit\)", "0")
        curve_or_bits = f"DSA-{bits}"
    elif "ED25519" in pub_up:
        curve_or_bits = "Ed25519"
    elif "ED448" in pub_up:
        curve_or_bits = "Ed448"
    elif "ML-DSA" in pub_up or "DILITHIUM" in pub_up or "SLH-DSA" in pub_up:
        curve_or_bits = pub_alg

    return CertSummary(
        position=position,
        subject=subject,
        issuer=issuer,
        is_ca=is_ca,
        key_algorithm=pub_alg,
        curve_or_bits=curve_or_bits,
        signature_algorithm=sig_alg,
        x509_version=x509_ver,
    )


def _classify_cert_key(curve_or_bits: str) -> Tuple[str, Optional[int]]:
    """Classify parsed cert key into strict allowlist vs disallowed buckets."""
    c_low = curve_or_bits.lower()
    if any(tok in c_low for tok in ("p-384", "secp384r1", "p-521", "secp521r1")):
        return ("ALLOWED_ECC_INTERIM", 384 if "384" in c_low else 521)
    if any(tok in c_low for tok in ("ml-dsa", "dilithium", "slh-dsa")):
        return ("ALLOWED_PQC", None)
    if c_low.startswith("rsa-"):
        bits = int(c_low.split("-")[1]) if c_low.split("-")[1].isdigit() else 0
        return ("ALLOWED_RSA_INTERIM" if bits >= 3072 else "WEAK_RSA", bits)
    if any(tok in c_low for tok in ("p-256", "prime256v1", "secp256r1")):
        return ("P256", 256)
    if "ed25519" in c_low or "ed448" in c_low:
        return ("EDDSA", 255 if "25519" in c_low else 448)
    if c_low.startswith("dsa-"):
        bits = int(c_low.split("-")[1]) if c_low.split("-")[1].isdigit() else 0
        return ("DSA", bits)
    return ("DISALLOWED_OR_UNKNOWN", None)


def audit_pem_chain(pem_path: Union[Path, str], label: Optional[str] = None) -> Dict[str, object]:
    """Audit an X.509 PEM certificate chain (Path or inline PEM string) using a strict allowlist (Chrome 164 & NSA PP-26-4956).

    `label` names the source of inline PEM text (e.g. `k8s/tls.yaml:7#tls.crt` or `ks/store.p12#keystore`) so that
    findings point at the file that holds the certificate instead of `inline.pem`.
    """
    if isinstance(pem_path, str):
        if "-----BEGIN " in pem_path:
            pem_text = pem_path
            chain_label = label or "inline.pem"
            chain_file_repr = label or "inline.pem"
        else:
            p_obj = Path(pem_path)
            pem_text = p_obj.read_text(encoding="utf-8")
            chain_label = p_obj.name
            chain_file_repr = str(p_obj)
    else:
        pem_text = pem_path.read_text(encoding="utf-8")
        chain_label = pem_path.name
        chain_file_repr = str(pem_path)

    blocks = _split_pem_blocks(pem_text)
    if not blocks:
        raise ValueError(f"No PEM CERTIFICATE blocks found in {chain_file_repr}")

    raw_certs = [_parse_single_cert_openssl(blk, idx) for idx, blk in enumerate(blocks)]
    # L2-H1 fix: Promote ANY certificate that issued a different certificate in the chain,
    # regardless of ordering (handles leaf-first, root-first, or intermediate-first chains).
    certs: List[CertSummary] = []
    for c in raw_certs:
        issued_another = (
            c.subject != "unknown"
            and any(other.position != c.position and other.issuer == c.subject for other in raw_certs)
        )
        promoted_ca = c.is_ca or issued_another
        certs.append(
            CertSummary(
                position=c.position,
                subject=c.subject,
                issuer=c.issuer,
                is_ca=promoted_ca,
                key_algorithm=c.key_algorithm,
                curve_or_bits=c.curve_or_bits,
                signature_algorithm=c.signature_algorithm,
                x509_version=c.x509_version,
            )
        )

    findings: List[AuditFinding] = []
    per_cert_chrome_ok: Dict[int, bool] = {}
    per_cert_pp26_ok: Dict[int, bool] = {}

    for cert in certs:
        loc = f"{chain_label}[cert#{cert.position}:{cert.subject}]"
        key_class, bits = _classify_cert_key(cert.curve_or_bits)
        cert_findings: List[AuditFinding] = []

        # 1. Key algorithm allowlist checks (C1 fix: fail-closed on P-224, P-192, secp256k1, EC-explicit, DSA, unknown!)
        if key_class == "P256":
            if cert.is_ca:
                cert_findings.append(
                    AuditFinding(
                        rule_id="chrome164-p256-ca-distrust",
                        severity="CRITICAL",
                        standard="Google Chrome 164 (Mar 15, 2027 00:00 UTC) / NSA PP-26-4956",
                        location=loc,
                        summary="CA certificate uses ECDSA P-256 key; Chrome 164 blocks this chain on Mar 15, 2027.",
                        remediation="Re-chain to a P-384 or RSA >= 3072 CA before Mar 15, 2027, and plan ML-DSA CA transition.",
                        matched_token=cert.curve_or_bits,
                    )
                )
            else:
                cert_findings.append(
                    AuditFinding(
                        rule_id="pp26-4956-p256-leaf",
                        severity="HIGH",
                        standard="NSA PP-26-4956 Action 1 / Chrome 164 Guidance",
                        location=loc,
                        summary="Leaf certificate uses ECDSA P-256 (flagged by NSA PP-26-4956; Chrome strongly advises migrating).",
                        remediation="Rotate leaf key to P-384 / RSA-3072+ as interim step and prepare ML-DSA-87 certificates.",
                        matched_token=cert.curve_or_bits,
                    )
                )
        elif key_class == "EDDSA":
            cert_findings.append(
                AuditFinding(
                    rule_id="pp26-4956-eddsa-flagged",
                    severity="CRITICAL" if cert.is_ca else "HIGH",
                    standard="NSA PP-26-4956 Action 1",
                    location=loc,
                    summary=f"Certificate uses {cert.curve_or_bits} (EdDSA is explicitly flagged as non-CNSA).",
                    remediation="Use P-384/RSA-3072+ interim roots for NSS compatibility and migrate to ML-DSA-87.",
                    matched_token=cert.curve_or_bits,
                )
            )
        elif key_class == "WEAK_RSA":
            cert_findings.append(
                AuditFinding(
                    rule_id="pp26-4956-rsa-below-3072",
                    severity="CRITICAL" if cert.is_ca else "HIGH",
                    standard="NSA PP-26-4956 Action 3 / CNSA 1.0",
                    location=loc,
                    summary=f"RSA-{bits} key is below the NSA PP-26-4956 Action 3 baseline of RSA-3072.",
                    remediation="Upgrade to RSA-3072/4096 or P-384 interim root, then transition to ML-DSA-87.",
                    matched_token=cert.curve_or_bits,
                )
            )
        elif key_class == "DSA":
            cert_findings.append(
                AuditFinding(
                    rule_id="pp26-4956-dsa-disallowed",
                    severity="CRITICAL",
                    standard="NSA PP-26-4956 Action 1 / Chrome Root Policy",
                    location=loc,
                    summary=f"Certificate uses disallowed DSA key ({cert.curve_or_bits}).",
                    remediation="Immediately replace DSA certificate with P-384 / RSA-3072+ interim or ML-DSA-87.",
                    matched_token=cert.curve_or_bits,
                )
            )
        elif key_class == "DISALLOWED_OR_UNKNOWN":
            cert_findings.append(
                AuditFinding(
                    rule_id="pp26-4956-unapproved-key-curve",
                    severity="CRITICAL" if cert.is_ca else "HIGH",
                    standard="NSA PP-26-4956 Action 1 / Chrome 164 Allowlist",
                    location=loc,
                    summary=(
                        f"Certificate uses unapproved/weak/explicit key `{cert.curve_or_bits}` "
                        f"({cert.key_algorithm}) outside strict allowlist (P-384, P-521, RSA>=3072, ML-DSA)."
                    ),
                    remediation="Replace with P-384 / RSA-3072+ interim key or CNSA 2.0 ML-DSA-87.",
                    matched_token=cert.curve_or_bits,
                )
            )
        elif key_class in ("ALLOWED_ECC_INTERIM", "ALLOWED_RSA_INTERIM"):
            cert_findings.append(
                AuditFinding(
                    rule_id="nist-ir8547-classical-stopgap",
                    severity="INFO",
                    standard="NIST IR 8547 ipd (initial public draft, Nov 2024): 112-bit deprecated after 2030, RSA/ECC disallowed after 2035 / CNSA 2.0",
                    location=loc,
                    summary=f"Certificate key ({cert.curve_or_bits}) is acceptable as an interim stopgap only (deprecated >2030, disallowed >2035).",
                    remediation="Stand up parallel ML-DSA-87 / CNSA 2.0 PKI roots per NSA PP-26-4956 Action 3.",
                    matched_token=cert.curve_or_bits,
                )
            )

        # 2. Weak signature hash check (including RSA-PSS SHA-1 — H2 fix!)
        if re.search(r"sha1|md5", cert.signature_algorithm, re.I):
            cert_findings.append(
                AuditFinding(
                    rule_id="cert-weak-sig-hash",
                    severity="CRITICAL",
                    standard="CNSA 2.0 / WebPKI Baseline",
                    location=loc,
                    summary=f"Certificate signed with weak hash algorithm: {cert.signature_algorithm}.",
                    remediation="Re-issue certificate using SHA-384 / SHA-512 or ML-DSA.",
                    matched_token=cert.signature_algorithm,
                )
            )

        findings.extend(cert_findings)
        # L2-H3 fix: Chrome 164 / Root Program fails on ANY CA with P-256, EdDSA, DSA,
        # RSA < 2048, explicit/unapproved curves, or any cert with SHA-1/MD5 signature.
        ca_rsa_below_2048 = cert.is_ca and key_class == "WEAK_RSA" and (bits is None or bits < 2048)
        per_cert_chrome_ok[cert.position] = not (
            ca_rsa_below_2048
            or any(
                (cert.is_ca and f.rule_id in (
                    "chrome164-p256-ca-distrust",
                    "pp26-4956-eddsa-flagged",
                    "pp26-4956-dsa-disallowed",
                    "pp26-4956-unapproved-key-curve",
                ))
                or f.rule_id == "cert-weak-sig-hash"
                for f in cert_findings
            )
        )
        per_cert_pp26_ok[cert.position] = not any(
            f.severity in ("CRITICAL", "HIGH") for f in cert_findings
        )

    chrome164_pass = all(per_cert_chrome_ok.values())
    pp26_interim_pass = all(per_cert_pp26_ok.values())
    return {
        "epistemic_tag": "OFFICIAL_POLICY",
        "chain_file": chain_file_repr,
        "certificates": [
            {
                **asdict(c),
                "chrome_164_compliant": per_cert_chrome_ok[c.position],
                "nsa_pp26_4956_interim_compliant": per_cert_pp26_ok[c.position],
            }
            for c in certs
        ],
        "chrome_164_mar2027_compliant": chrome164_pass,
        "chrome_164_ready": chrome164_pass,
        "nsa_pp26_4956_interim_compliant": pp26_interim_pass,
        "pp26_4956_compliant": pp26_interim_pass,
        "findings": [asdict(f) for f in findings],
    }


def _validate_live_host_port(host: str, port: int, timeout: float) -> Tuple[str, Optional[str]]:
    if not isinstance(host, str) or not host or host.startswith("-"):
        raise ValueError(f"Invalid host identifier: {host!r}")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in host):
        raise ValueError(f"Invalid whitespace/control characters in host: {host!r}")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Port must be an integer in 1..65535, got {port!r}")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0.0:
        raise ValueError(f"Timeout must be a positive finite float, got {timeout!r}")

    bare = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    if "%" in bare:
        raise ValueError(f"IPv6 scope/zone identifiers are not permitted: {host!r}")
    try:
        ip_obj = ipaddress.ip_address(bare)
        # RFC 6066 §3: literal IPv4 and IPv6 addresses MUST NOT be sent in TLS SNI (`-servername`)
        if ip_obj.version == 6:
            return f"[{ip_obj.compressed}]:{port}", None
        return f"{ip_obj.compressed}:{port}", None
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(host):
        raise ValueError(f"Invalid RFC 1123 hostname or IP address: {host!r}")
    return f"{host}:{port}", host


def audit_live_upstream_tls_cert(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Connect out-of-band to `(host, port)` via `openssl s_client`, extract post-ServerHello PEM chain, and audit it.

    Closes the Zero-TLS-Termination blind spot without touching server private keys.
    Fails closed on timeouts, unreachable endpoints, or missing certificate chains.
    """
    connect_target, servername = _validate_live_host_port(host, port, timeout)
    cmd = ["openssl", "s_client", "-showcerts"]
    if servername:
        cmd.extend(["-servername", servername])
    cmd.extend(["-connect", connect_target])

    try:
        proc = subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=float(timeout),
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Timed out retrieving upstream TLS certificate chain from {connect_target}") from exc
    except OSError as exc:
        raise RuntimeError(f"Failed executing openssl s_client against {connect_target}: {exc}") from exc

    combined = proc.stdout + "\n" + proc.stderr
    raw_blocks = _split_pem_blocks(combined)
    pems: List[str] = []
    seen_pems = set()
    for blk in raw_blocks:
        if blk not in seen_pems:
            seen_pems.add(blk)
            pems.append(blk)

    if not pems:
        raise RuntimeError(f"Failed to retrieve X.509 certificate chain from {connect_target}")

    with tempfile.TemporaryDirectory(prefix="socrate_upstream_tls_") as td:
        chain_file = Path(td) / "upstream_chain.pem"
        chain_file.write_text("\n".join(pems) + "\n", encoding="utf-8")
        chain_audit = audit_pem_chain(chain_file)

    chrome_ok = bool(chain_audit["chrome_164_mar2027_compliant"])
    pp26_ok = bool(chain_audit["nsa_pp26_4956_interim_compliant"])
    blocking_reasons = [
        f"{f['rule_id']} ({f['severity']}): {f['summary']}"
        for f in chain_audit.get("findings", [])
        if str(f.get("severity", "")).upper() in ("CRITICAL", "HIGH")
    ]
    if not (chrome_ok and pp26_ok) and not blocking_reasons:
        blocking_reasons.append("Upstream TLS certificate chain failed Chrome 164 / NSA PP-26-4956 compliance")

    return {
        "epistemic_tag": "OFFICIAL_POLICY",
        "host": host,
        "port": port,
        "compliant": bool(chrome_ok and pp26_ok),
        "blocking_reasons": blocking_reasons,
        "chain_audit": chain_audit,
    }
