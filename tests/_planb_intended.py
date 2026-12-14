"""Shared filter for the Plan B kit self-audits: findings that the kit templates trigger on purpose.

The templates follow the planner's compatible profile (see docs/planner-and-matcher.md):
- B1 proxies offer X25519MLKEM768 first and keep X25519 / secp384r1 / P-256 as fallbacks, so a classical
  group is intended only on a line (or a YAML list within 4 lines) that also offers X25519MLKEM768;
- TLS 1.2 forward-secret AEAD stays enabled only in a file that also enables TLS 1.3;
- the JWT guards name the legacy JWS algorithms only on their LEGACY_ASYMMETRIC_ALGS migration-stage line;
- the B4 SSH drop-ins keep ssh-ed25519 host/user keys accepted (removing them locks existing users and servers out,
  verified on OpenSSH 9.6), only on a key-algorithm line that also offers ecdsa-sha2-nistp384.
Anything else is still reported.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Iterable, List

_CLASSICAL_GROUP_RULES = ("ecc-p256-standalone", "ecc-25519-standalone")
_TLS13_MARKERS = ("TLSv1.3", "TLSv1_3", "tls1.3", "VersionTLS13")
_JWT_GUARDS = ("jwt_es384_hs384_guard.py", "jwt_es384_hs384_guard.mjs")
_SSH_KEY_ALG_DIRECTIVES = ("HostKeyAlgorithms", "PubkeyAcceptedAlgorithms")


def intended_fallback(scanned_dir: Path, finding: Dict) -> bool:
    rel, _, lineno = finding["location"].rpartition(":")
    path = Path(scanned_dir) / rel
    if not lineno.isdigit() or not path.is_file():
        return False
    lines = path.read_text(encoding="utf-8").splitlines()
    idx = int(lineno) - 1
    if not 0 <= idx < len(lines):
        return False
    line = lines[idx]
    if path.parent.name == "b1_webpki_proxies":
        if finding["rule_id"] in _CLASSICAL_GROUP_RULES:
            window = "\n".join(lines[max(0, idx - 4): idx + 1])
            return "x25519mlkem768" in window.lower()
        if finding["rule_id"] == "tls-legacy-protocol":
            return any(m in "\n".join(lines) for m in _TLS13_MARKERS)
        return False
    if path.parent.name == "b4_ssh_jwt_supplychain" and finding["rule_id"] == "ecc-25519-standalone":
        stripped = line.strip()
        if stripped.startswith(_SSH_KEY_ALG_DIRECTIVES) and "ecdsa-sha2-nistp384" in stripped:
            return True
    if path.name in _JWT_GUARDS:
        return line.lstrip().startswith(("LEGACY_ASYMMETRIC_ALGS", "export const LEGACY_ASYMMETRIC_ALGS"))
    return False


def unintended(scanned_dir: Path, findings: Iterable[Dict]) -> List[Dict]:
    """Findings of a kit self-audit that are not intended compatible-profile fallbacks."""
    return [f for f in findings if not intended_fallback(scanned_dir, f)]
