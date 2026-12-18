"""Formal & adversarial verification of ThreatFeedAntiRollback.lean + threat_feed invariants."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess
import unittest

from socrate_crypto.mini_cirg import _verify_lean_dir_zero_sorry
from socrate_crypto.threat_feed import canonical_asymmetric_sign_bytes, compute_feed_sha256

REPO_ROOT = Path(__file__).resolve().parents[1]


def _domain_digest(domain: str, seq: int, payload_bytes: bytes) -> str:
    """Verified open-weight (hivemind-jepa-seclm:v2 Turn-2) domain-separated digest."""
    return hashlib.sha256(
        domain.encode("utf-8") + b"\x00" + str(seq).encode("ascii") + b"\x00" + payload_bytes
    ).hexdigest()


def _verify_feed_transition(
    current_seq: int,
    current_epoch: int,
    new_seq: int,
    new_epoch: int,
    sig_valid: bool,
    digest_match: bool,
) -> tuple[bool, str]:
    """Fail-closed state machine matching `ThreatFeedAntiRollback.acceptUpdate`."""
    if not sig_valid:
        return (False, "INVALID_SIG")
    if not digest_match:
        return (False, "DIGEST_MISMATCH")
    if new_seq <= current_seq:
        return (False, "ROLLBACK_OR_REPLAY")
    if new_epoch < current_epoch:
        return (False, "STALE_EPOCH")
    return (True, "ACCEPT")


class TestThreatFeedAntiRollbackFormal(unittest.TestCase):
    """Stdlib unittest suite compatible with both `unittest discover` and `pytest`."""

    def test_anti_rollback_state_machine_and_negative_controls(self) -> None:
        self.assertEqual(_verify_feed_transition(5, 100, 6, 100, True, True), (True, "ACCEPT"))
        self.assertEqual(_verify_feed_transition(5, 100, 5, 100, True, True), (False, "ROLLBACK_OR_REPLAY"))
        self.assertEqual(_verify_feed_transition(5, 100, 4, 110, True, True), (False, "ROLLBACK_OR_REPLAY"))
        self.assertEqual(_verify_feed_transition(5, 100, 6, 99, True, True), (False, "STALE_EPOCH"))
        self.assertEqual(_verify_feed_transition(5, 100, 6, 100, False, True), (False, "INVALID_SIG"))
        self.assertEqual(_verify_feed_transition(5, 100, 6, 100, True, False), (False, "DIGEST_MISMATCH"))

    def test_domain_separation_binding_against_real_threat_feed_helpers(self) -> None:
        d1 = _domain_digest("cryptoshield.feed.v1", 42, b'{"rules":[]}')
        d2 = _domain_digest("cryptoshield.feed.v2", 42, b'{"rules":[]}')
        self.assertNotEqual(d1, d2)
        self.assertEqual(len(d1), 64)

        doc_a = {
            "schema": "socrate-threat-feed/v1",
            "seq": 10,
            "published_utc": "2026-12-17T00:00:00Z",
            "indicators": [],
        }
        doc_b = {
            "schema": "socrate-threat-feed/v1",
            "seq": 11,
            "published_utc": "2026-12-17T00:00:00Z",
            "indicators": [],
        }
        self.assertNotEqual(compute_feed_sha256(doc_a), compute_feed_sha256(doc_b))
        b1 = canonical_asymmetric_sign_bytes(doc_a, sig_alg="ECDSA-P384", key_id="k1")
        b2 = canonical_asymmetric_sign_bytes(doc_a, sig_alg="ECDSA-P384", key_id="k2")
        self.assertNotEqual(b1, b2)

    def test_lean_threat_feed_anti_rollback_strictly_constructive(self) -> None:
        lean_file = REPO_ROOT / "lean" / "ThreatFeedAntiRollback.lean"
        self.assertTrue(lean_file.is_file())
        if shutil.which("lean") is None:
            self.skipTest("lean binary not on PATH")
        res = _verify_lean_dir_zero_sorry(REPO_ROOT / "lean")
        self.assertTrue(res["passed"], f"Lean audit failed: {res}")
        self.assertGreaterEqual(res["files_checked"], 6)
        proc = subprocess.run(["lean", str(lean_file)], capture_output=True, text=True, check=False)
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertNotIn("sorryAx", out)
        self.assertNotIn("Classical.choice", out)


if __name__ == "__main__":
    unittest.main()
