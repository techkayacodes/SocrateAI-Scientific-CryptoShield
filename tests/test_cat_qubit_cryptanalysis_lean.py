"""Constructive Lean 4 verification & independent Python cross-checks for
``lean/CatQubitCryptanalysisThresholds.lean``.

Checks enforced:
1. ``lean/CatQubitCryptanalysisThresholds.lean`` compiles cleanly (exit code 0, zero warnings)
   under ``/home/antigravity/.elan/bin/lean`` (or ``lean`` on ``PATH``).
2. Static source hygiene: zero ``sorry``, ``admit``, ``native_decide``, or custom ``axiom``
   tokens in executable Lean code, and every public theorem in the module is audited by
   ``#print axioms``.
3. Constructive kernel axiom gate: ``#print axioms`` on every theorem is either empty or a
   subset of ``{"propext", "Quot.sound"}`` — strictly forbidding ``Classical.choice``,
   ``sorryAx``, ``Lean.ofReduceBool``, and ``Lean.trustCompiler``.
4. Independent Python arithmetic cross-checks (via exact ``fractions.Fraction`` + ``math.ceil``
   and exhaustive Boolean truth tables) for Gouzien et al. (``arXiv:2302.06639``) ECDLP bounds,
   ``DelayedMBU`` XOR phase cancellation (``arXiv:2610.37839``) + buggy-OR negative control,
   1D cat-repetition bit-flip saturation cliffs, and hybrid ``ML-KEM-1024 + ECDH`` security floors.
"""

from __future__ import annotations

import itertools
import math
import os
import re
import shutil
import subprocess
import sys
import unittest
from fractions import Fraction
from pathlib import Path
from typing import Dict, Optional, Set

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
LEAN_FILE = ROOT / "lean" / "CatQubitCryptanalysisThresholds.lean"
DOC_FILE = ROOT / "docs" / "LEAN4_CAT_QUBIT_CRYPTANALYSIS.md"
STRICT_TOOLCHAINS = os.environ.get("CRYPTOSHIELD_REQUIRE_TOOLCHAINS", "") == "1"

REQUIRED_THEOREMS = (
    "secp256k1_gouzien_qubits_exact",
    "secp256k1_gouzien_cx_exact",
    "secp256k1_gouzien_ccx_exact",
    "p384_gouzien_qubits_exact",
    "p521_gouzien_qubits_exact",
    "gouzien_table_iv_n8_we9",
    "gouzien_table_iv_n16_we11",
    "gouzien_table_iv_n128_we17",
    "gouzien_table_iv_n512_we20",
    "ecdlp_qubits_strict_mono_bits",
    "ceilDiv_mul_ge",
    "ceilDiv_mul_lt_add_den",
    "phaseSignBit_mul_xor",
    "delayed_mbu_merged_xor_sound",
    "delayed_mbu_buggy_or_unsound",
    "delayed_mbu_list_xor_sound",
    "rep1d_floor_mono_distance",
    "secp256k1_1d_psat_2e13_exceeds_budget_from_d23",
    "secp256k1_1d_psat_2e13_below_budget_below_d23",
    "secp256k1_1d_psat_1e14_within_budget_at_d19",
    "ecc_only_collapses_above_qpu_threshold",
    "ecc_below_qpu_threshold_retains_max",
    "hybrid_pqc_combiner_preserves_256bit_floor",
    "secp256k1_broken_at_2326_logical_cats_without_pqc",
)

# All 7 published rows `(n, w_e, w_m, expected_qubits, expected_cx, expected_ccx)` from
# Gouzien et al. (`arXiv:2302.06639` App. C.10-C.11 & App. F Table IV, p. 37; `anb-estimator`).
GOUZIEN_TABLE_IV_ROWS = (
    (8, 9, 2, 85, 25_487, 19_798),
    (16, 11, 4, 159, 166_819, 129_583),
    (32, 13, 4, 305, 1_129_236, 877_175),
    (64, 15, 4, 595, 7_829_368, 6_081_741),
    (128, 17, 5, 1_173, 55_266_124, 42_929_936),
    (256, 18, 6, 2_326, 417_566_265, 324_359_510),
    (512, 20, 7, 4_632, 3_006_477_108, 2_335_388_468),
)

ALLOWED_AXIOMS: Set[str] = {"propext", "Quot.sound"}
FORBIDDEN_AXIOMS: Set[str] = {
    "Classical.choice",
    "sorryAx",
    "Lean.ofReduceBool",
    "Lean.trustCompiler",
}


def resolve_lean_binary() -> Optional[str]:
    """Prefer `lean` on `PATH` (matching `test_socrate_crypto.py`), falling back to `~/.elan/bin/lean`."""
    found = shutil.which("lean")
    if found:
        return found
    candidate = Path.home() / ".elan" / "bin" / "lean"
    if candidate.is_file():
        return str(candidate)
    return None


# elan (the Lean toolchain manager) prints these two notices on stderr whenever the toolchain
# comes from `elan override set`, e.g. on a checkout pinned that way. They are not Lean output.
_ELAN_OVERRIDE_NOTICE_RE = re.compile(r"^note: (using toolchain '[^']+' from override set on |to remove: elan override unset )")


def lean_env() -> Dict[str, str]:
    """Environment for Lean subprocesses: suppress elan's override notice (elan >= 4.1)."""
    env = dict(os.environ)
    env["ELAN_NO_OVERRIDE_NOTICE"] = "1"
    return env


def unexpected_lean_stderr(stderr: str) -> list:
    """Stderr lines that are neither elan `info:` lines nor elan's override notice."""
    return [
        ln
        for ln in stderr.splitlines()
        if ln.strip() and not ln.lstrip().startswith("info:") and not _ELAN_OVERRIDE_NOTICE_RE.match(ln.strip())
    ]


def require_pinned_lean(test: unittest.TestCase) -> str:
    """Resolve and warm the pinned `./lean-toolchain` binary, matching `test_socrate_crypto.require_lean`."""
    strict = STRICT_TOOLCHAINS or (os.environ.get("CRYPTOSHIELD_REQUIRE_TOOLCHAINS", "") == "1")
    pinned = (ROOT / "lean-toolchain").read_text(encoding="utf-8").strip()
    wanted = pinned.rsplit(":", 1)[-1].lstrip("v")
    lean_bin = resolve_lean_binary()
    reason: Optional[str] = None
    if lean_bin is None:
        reason = f"lean not installed (proofs are pinned to {pinned}, see ./lean-toolchain)"
    else:
        try:
            warm = subprocess.run(
                [lean_bin, "--version"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=900,
            )
            out = (warm.stdout + warm.stderr).strip()
            if warm.returncode != 0:
                reason = f"lean toolchain {pinned} not available: {out.splitlines()[-1] if out else warm.returncode}"
            else:
                m = re.search(r"version ([0-9][^\s,]*)", out)
                found_ver = m.group(1) if m else out
                if found_ver != wanted:
                    reason = (
                        f"lean {found_ver} found but proofs are pinned to {pinned} "
                        "(./lean-toolchain); results would not be meaningful"
                    )
        except (OSError, subprocess.TimeoutExpired) as exc:
            reason = f"lean toolchain {pinned} not usable: {exc}"
    if reason is not None:
        if strict:
            test.fail(f"CRYPTOSHIELD_REQUIRE_TOOLCHAINS=1 but required tool is unavailable: {reason}")
        test.skipTest(reason)
    assert lean_bin is not None
    return lean_bin


def strip_lean_comments(source: str) -> str:
    """Remove block `/- ... -/` comments and `-- ...` line comments for token scanning."""
    no_block = re.sub(r"/-.*?-/", "", source, flags=re.DOTALL)
    return re.sub(r"--[^\n]*", "", no_block)


def parse_print_axioms(stdout: str) -> Dict[str, Set[str]]:
    """Parse Lean 4 `#print axioms` lines into `{fully_qualified_theorem: set_of_axioms}`."""
    parsed: Dict[str, Set[str]] = {}
    no_ax_re = re.compile(r"^'([^']+)' does not depend on any axioms$")
    dep_ax_re = re.compile(r"^'([^']+)' depends on axioms: \[([^\]]+)\]$")
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("info:"):
            continue
        m_no = no_ax_re.match(line)
        if m_no:
            parsed[m_no.group(1)] = set()
            continue
        m_dep = dep_ax_re.match(line)
        if m_dep:
            axioms = {tok.strip() for tok in m_dep.group(2).split(",") if tok.strip()}
            parsed[m_dep.group(1)] = axioms
            continue
        raise AssertionError(f"Unexpected stdout line from Lean `#print axioms`: {line!r}")
    return parsed


# Independent Python reference implementations (using exact rational math.ceil(Fraction(...)))
def py_ceil_div_exact(num: int, den: int) -> int:
    if den <= 0:
        raise ValueError("den must be > 0")
    return math.ceil(Fraction(num, den))


def py_ecdlp_windowed_qubits(n: int, w_e: int) -> int:
    return 9 * n + w_e + 4


def py_ecdlp_windowed_cx(n: int, w_e: int) -> int:
    return py_ceil_div_exact(448 * (n**3), w_e)


def py_ecdlp_windowed_ccx(n: int, w_e: int) -> int:
    return py_ceil_div_exact(348 * (n**3), w_e)


def py_phase_sign(b: bool) -> int:
    return -1 if b else 1


def py_rep1d_bitflip_floor_scaled(d: int, p_sat_scaled: int) -> int:
    return d * max(d - 1, 0) * p_sat_scaled


def py_effective_classical_bits_under_qpu(
    ecc_bits: int, pqc_bits: int, qpu_logical_qubits: int, ecc_req_logical_qubits: int
) -> int:
    ecc_surviving = 0 if qpu_logical_qubits >= ecc_req_logical_qubits else ecc_bits
    return max(ecc_surviving, pqc_bits)


class TestCatQubitCryptanalysisLean(unittest.TestCase):
    """End-to-end Lean 4 kernel verification + independent Python cross-checks."""

    def test_lean_source_hygiene_and_documentation_present(self) -> None:
        self.assertTrue(LEAN_FILE.is_file(), f"Missing Lean file: {LEAN_FILE}")
        self.assertTrue(DOC_FILE.is_file(), f"Missing documentation file: {DOC_FILE}")

        raw_src = LEAN_FILE.read_text(encoding="utf-8")
        code_only = strip_lean_comments(raw_src)

        for forbidden_token in (r"\bsorry\b", r"\badmit\b", r"\bnative_decide\b", r"\baxiom\b"):
            self.assertIsNone(
                re.search(forbidden_token, code_only),
                f"Forbidden non-constructive/unsound token {forbidden_token} found in Lean code",
            )

        public_theorems = re.findall(
            r"^(?!private\s+)theorem\s+([A-Za-z0-9_']+)", code_only, flags=re.MULTILINE
        )
        self.assertGreaterEqual(len(public_theorems), 24)
        for req in REQUIRED_THEOREMS:
            self.assertIn(req, public_theorems, f"Missing required theorem {req}")

        doc_text = DOC_FILE.read_text(encoding="utf-8")
        for req in REQUIRED_THEOREMS:
            self.assertIn(req, doc_text, f"Theorem {req} missing from docs/LEAN4_CAT_QUBIT_CRYPTANALYSIS.md")

    def test_elan_override_notice_is_not_lean_stderr(self) -> None:
        notice = (
            "note: using toolchain 'leanprover/lean4:v4.36.0' from override set on '/work/repo'\n"
            "note: to remove: elan override unset --path '/work/repo' | to suppress: ELAN_NO_OVERRIDE_NOTICE=1\n"
        )
        self.assertEqual(unexpected_lean_stderr(notice + "info: downloading component 'lean'\n"), [])
        # Anything else on stderr still fails the compilation check.
        self.assertEqual(
            unexpected_lean_stderr(notice + "note: something else\nerror: unknown package\n"),
            ["note: something else", "error: unknown package"],
        )

    def test_lean_kernel_compilation_and_strict_constructive_axioms(self) -> None:
        lean_bin = require_pinned_lean(self)
        proc = subprocess.run(
            [lean_bin, str(LEAN_FILE)],
            cwd=ROOT,
            env=lean_env(),
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )
        combined = proc.stdout + proc.stderr
        self.assertEqual(
            proc.returncode,
            0,
            f"Lean compilation failed (rc={proc.returncode}):\n{combined}",
        )
        non_info_stderr = unexpected_lean_stderr(proc.stderr)
        self.assertEqual(non_info_stderr, [], f"Unexpected Lean stderr:\n{proc.stderr}")
        self.assertNotIn("warning:", combined)
        self.assertNotIn("error:", combined)
        for bad in FORBIDDEN_AXIOMS:
            self.assertNotIn(bad, combined, f"Forbidden axiom {bad} detected in Lean output")

        axiom_map = parse_print_axioms(proc.stdout)

        code_only = strip_lean_comments(LEAN_FILE.read_text(encoding="utf-8"))
        public_theorems = re.findall(
            r"^(?!private\s+)theorem\s+([A-Za-z0-9_']+)", code_only, flags=re.MULTILINE
        )
        self.assertGreaterEqual(len(axiom_map), len(public_theorems))

        for thm in public_theorems:
            fqn = f"SocrateCrypto.CatQubitThresholds.{thm}"
            self.assertIn(fqn, axiom_map, f"Missing `#print axioms` audit for {fqn}")
            axioms = axiom_map[fqn]
            self.assertTrue(
                axioms.isdisjoint(FORBIDDEN_AXIOMS),
                f"{fqn} depends on forbidden axioms: {axioms & FORBIDDEN_AXIOMS}",
            )
            self.assertTrue(
                axioms.issubset(ALLOWED_AXIOMS),
                f"{fqn} depends on axioms outside {{propext, Quot.sound}}: {axioms}",
            )

    def test_gouzien_2023_windowed_ecdlp_resource_bounds_in_python(self) -> None:
        # Verify all 7 published rows of Gouzien Table IV (arXiv:2302.06639 App. C.10-C.11 & App. F)
        self.assertEqual(len(GOUZIEN_TABLE_IV_ROWS), 7)
        for n, w_e, _w_m, expected_q, expected_cx, expected_ccx in GOUZIEN_TABLE_IV_ROWS:
            self.assertEqual(
                py_ecdlp_windowed_qubits(n, w_e),
                expected_q,
                f"Table IV qubit mismatch at (n={n}, w_e={w_e})",
            )
            self.assertEqual(
                py_ecdlp_windowed_cx(n, w_e),
                expected_cx,
                f"Table IV CX mismatch at (n={n}, w_e={w_e})",
            )
            self.assertEqual(
                py_ecdlp_windowed_ccx(n, w_e),
                expected_ccx,
                f"Table IV CCX mismatch at (n={n}, w_e={w_e})",
            )

        # Explicit checks matching Lean Theorems 1-9
        self.assertEqual(py_ecdlp_windowed_qubits(256, 18), 2326)
        self.assertEqual(py_ecdlp_windowed_cx(256, 18), 417_566_265)
        self.assertEqual(py_ecdlp_windowed_ccx(256, 18), 324_359_510)
        self.assertEqual(py_ecdlp_windowed_qubits(384, 18), 3478)
        self.assertEqual(py_ecdlp_windowed_qubits(521, 18), 4711)
        self.assertEqual(py_ecdlp_windowed_qubits(8, 9), 85)
        self.assertEqual(py_ecdlp_windowed_qubits(16, 11), 159)
        self.assertEqual(py_ecdlp_windowed_qubits(128, 17), 1173)
        self.assertEqual(py_ecdlp_windowed_qubits(512, 20), 4632)

        # Strict monotonicity in curve bit-length n
        for w_e in (1, 9, 11, 13, 15, 17, 18, 20):
            prev = py_ecdlp_windowed_qubits(8, w_e)
            for n in (16, 32, 64, 128, 192, 224, 255, 256, 384, 512, 521):
                cur = py_ecdlp_windowed_qubits(n, w_e)
                self.assertLess(prev, cur)
                prev = cur

        # Cross-check `(num + den - 1) // den` against `math.ceil(Fraction(num, den))`
        # and verify `num <= ceilDiv * den < num + den`
        for num in [0, 1, 2, 17, 18, 19, 448 * (256**3), 348 * (256**3)]:
            for den in [1, 2, 9, 11, 17, 18, 19, 20, 31]:
                lean_formula = (num + den - 1) // den
                exact_ceil = py_ceil_div_exact(num, den)
                self.assertEqual(lean_formula, exact_ceil)
                self.assertLessEqual(num, lean_formula * den)
                self.assertLess(lean_formula * den, num + den)

    def test_delayed_mbu_phaseup_xor_soundness_and_buggy_or_negative_control(self) -> None:
        # Exhaustive 2-kick truth table
        for t, m1, m2 in itertools.product((False, True), repeat=3):
            two_kicks = py_phase_sign(t and m1) * py_phase_sign(t and m2)
            merged_xor = py_phase_sign(t and (m1 ^ m2))
            self.assertEqual(two_kicks, merged_xor)

        # Negative control: OR-merged phase correction fails at (True, True, True)
        two_kicks_ttt = py_phase_sign(True and True) * py_phase_sign(True and True)
        buggy_or_ttt = py_phase_sign(True and (True or True))
        self.assertEqual(two_kicks_ttt, 1)
        self.assertEqual(buggy_or_ttt, -1)
        self.assertNotEqual(two_kicks_ttt, buggy_or_ttt)

        # Exhaustive k-kick list generalization for 0 <= k <= 5
        for k in range(6):
            for t in (False, True):
                for ms in itertools.product((False, True), repeat=k):
                    prod_kicks = 1
                    xor_acc = False
                    for m in ms:
                        prod_kicks *= py_phase_sign(t and m)
                        xor_acc ^= m
                    self.assertEqual(prod_kicks, py_phase_sign(t and xor_acc))

    def test_rep1d_bitflip_saturation_cliff_vs_secp256k1_budget(self) -> None:
        budget_scaled = 97_084  # 9.7084e-11 in 1e-15 units

        # Monotonicity in code distance d
        for p_sat in (0, 1, 10, 200):
            floors = [py_rep1d_bitflip_floor_scaled(d, p_sat) for d in range(55)]
            self.assertEqual(floors, sorted(floors))

        # Sharp crossover at p_sat = 200 (2e-13): d <= 22 <= budget < d >= 23
        self.assertEqual(py_rep1d_bitflip_floor_scaled(21, 200), 84_000)
        self.assertEqual(py_rep1d_bitflip_floor_scaled(22, 200), 92_400)
        self.assertLessEqual(py_rep1d_bitflip_floor_scaled(22, 200), budget_scaled)
        self.assertEqual(py_rep1d_bitflip_floor_scaled(23, 200), 101_200)
        for d in range(23, 80):
            self.assertGreater(py_rep1d_bitflip_floor_scaled(d, 200), budget_scaled)

        # Improved saturation p_sat = 10 (1e-14) at d = 19 remains well within budget
        self.assertEqual(py_rep1d_bitflip_floor_scaled(19, 10), 3_420)
        self.assertLessEqual(py_rep1d_bitflip_floor_scaled(19, 10), budget_scaled)

    def test_hybrid_mlkem1024_ecdh_security_floor_and_ecc_collapse(self) -> None:
        req_q = py_ecdlp_windowed_qubits(256, 18)
        self.assertEqual(req_q, 2326)

        # Below QPU threshold: retains max(ecc, pqc)
        self.assertEqual(py_effective_classical_bits_under_qpu(128, 0, 2325, req_q), 128)
        self.assertEqual(py_effective_classical_bits_under_qpu(128, 256, 2325, req_q), 256)

        # At and above QPU threshold: standalone ECC collapses to 0, hybrid stays >= 256
        for qpu_q in (2326, 2500, 4096, 10_000):
            self.assertEqual(py_effective_classical_bits_under_qpu(128, 0, qpu_q, req_q), 0)
            self.assertGreaterEqual(
                py_effective_classical_bits_under_qpu(128, 256, qpu_q, req_q), 256
            )


if __name__ == "__main__":
    unittest.main()
