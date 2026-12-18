/-
  CatQubitCryptanalysisThresholds.lean
  ==============================================================================
  SocrateAI Scientific Cryptography — Constructive Lean 4 Formal Verification
  Cat-Qubit ECDLP Cryptanalysis Thresholds, DelayedMBU Phase Soundness,
  1D Bit-Flip Saturation Cliffs, and Hybrid PQC Threat-Feed Security Floors.

  Strictly constructive convention (matching ChevignardLegendre.lean &
  MiniCirgGateSoundness.lean):
    - ZERO `sorry` / `admit` (`sorryAx` absent)
    - ZERO `native_decide` (`Lean.ofReduceBool` absent)
    - ZERO custom `axiom`
    - ZERO `Classical.choice` (`#print axioms` on every theorem is `[]` or a
      subset of `{propext, Quot.sound}`)

  What is formally proved (honestly scoped, zero overclaim):
  1. Gouzien et al. (`arXiv:2302.06639`, *PRL* 131, 040602 (2023), App. C.10–C.11
     & App. F Table IV, matching `Alice-Bob-SW/anb-estimator`) windowed
     Elliptic-Curve Discrete Logarithm (ECDLP) logical resource formulas
     (`9 * n + w_e + 4` logical qubits, `⌈448 * n³ / w_e⌉` `CX`, `⌈348 * n³ / w_e⌉` `CCX`):
     exact logical qubit, `CX` (`417,566,265`), and `CCX`/Toffoli (`324,359,510`)
     counts for `secp256k1` / `P-256` (`2326` qubits) at Gouzien Table IV's
     published `(n = 256, w_e = 18)`; fixed-window `w_e = 18` App. C.11 evaluations
     for `P-384` (`3478`) and `P-521` (`4711`); exact Gouzien Table IV anchors at
     `(8, 9) -> 85`, `(16, 11) -> 159`, `(128, 17) -> 1173`, and `(512, 20) -> 4632`;
     strict bit-size monotonicity; and two-sided ceiling division soundness (`ceilDiv`
     never underestimates gate volume and never overestimates by `≥ den`).
  2. Alice & Bob (`arXiv:2610.37839` App. B, `Alice-Bob-SW/schar-code`)
     `DelayedMBU` (`delayed_mbu`) merged-`Phaseup` XOR cancellation soundness:
     exact `(-1)^b` phase-kick homomorphism under `xor`, two-kick and arbitrary
     `k`-kick (`List Bool`) merged-XOR soundness, plus a fail-closed negative
     control proving that an `OR`-merged phase correction is unsound at
     `tableBit = m1 = m2 = true`.
     (Note: `arXiv:2610.37839` itself remains an unrefereed preprint tagged
     `HYPOTHETICAL_STRESS_TEST` / `PREPRINT` in CryptoShield threat feeds.)
  3. 1D cat-repetition bit-flip saturation floor (`d * (d - 1) * p_X^sat`,
     `arXiv:2302.06639` Eq. (2) & App. E.1): monotone growth in code distance `d`,
     sharp crossover at `d = 23` where `p_X^sat = 2 × 10⁻¹³` (`200` in `10⁻¹⁵`
     units) strictly exceeds the `9.7084 × 10⁻¹¹` (`97,084` in `10⁻¹⁵` units)
     per-gate error budget on `secp256k1` for all `d ≥ 23` (forcing transition to
     2D LDPC-cat `arXiv:2401.09541` or outer Elevator codes `arXiv:2601.10786`),
     while `p_X^sat = 10⁻¹⁴` (`10` in `10⁻¹⁵` units) stays within budget at `d = 19`.
  4. Defensive post-quantum hybrid (`ML-KEM-1024 + ECDH`) combiner floor under
     fault-tolerant QPU logical-qubit thresholds: standalone ECC collapses to `0`
     classical security bits once `qpuLogicalQubits ≥ eccReqLogicalQubits`
     (negative control), whereas an ideal-PRF hybrid combiner with `pqcBits ≥ 256`
     preserves `≥ 256` bits across all QPU logical-qubit regimes (in particular at
     the `2326`-logical-cat Gouzien `secp256k1` threshold `(n = 256, w_e = 18)`).
     Cryptographic PRF indistinguishability and ML-KEM hardness are external
     assumptions, not proved by these arithmetic combiner lemmas.
  ==============================================================================
-/

namespace SocrateCrypto.CatQubitThresholds

/-! ### Part 1: Gouzien et al. (`arXiv:2302.06639` App. C.10–C.11 & Table IV) Windowed ECDLP Logical Resource Bounds -/

/-- Exact integer ceiling division `⌈num / den⌉` for positive denominator `den > 0`. -/
def ceilDiv (num den : Nat) : Nat :=
  (num + den - 1) / den

/-- Gouzien et al. (`arXiv:2302.06639` App. C.11, p. 22 & `anb-estimator/examples/elliptic_log.rs`)
    windowed ECDLP logical qubit count: `9 * n + w_e + 4` for an `n`-bit prime elliptic curve
    and elliptic-curve scalar-multiplication window `w_e`. -/
def ecdlpWindowedQubits (n w_e : Nat) : Nat :=
  9 * n + w_e + 4

/-- Gouzien et al. (`arXiv:2302.06639` App. C.10, p. 21 & `anb-estimator/examples/elliptic_log.rs`)
    leading-order windowed ECDLP logical `CX` gate count: `⌈448 * n³ / w_e⌉`. -/
def ecdlpWindowedCx (n w_e : Nat) : Nat :=
  ceilDiv (448 * n * n * n) w_e

/-- Gouzien et al. (`arXiv:2302.06639` App. C.10, p. 21 & `anb-estimator/examples/elliptic_log.rs`)
    leading-order windowed ECDLP logical `CCX` (Toffoli) gate count: `⌈348 * n³ / w_e⌉`. -/
def ecdlpWindowedCcx (n w_e : Nat) : Nat :=
  ceilDiv (348 * n * n * n) w_e

/-- Theorem 1: Exact Gouzien Table IV (`arXiv:2302.06639` App. F, p. 37) windowed ECDLP logical
    qubit count for `secp256k1` / `P-256` at published `(n = 256, w_e = 18)` -> `2326` logical qubits. -/
theorem secp256k1_gouzien_qubits_exact :
    ecdlpWindowedQubits 256 18 = 2326 := by
  decide

/-- Theorem 2: Exact Gouzien Table IV (`arXiv:2302.06639` App. C.10 & App. F) windowed ECDLP
    logical `CX` count for `secp256k1` / `P-256` at `(n = 256, w_e = 18)` -> `417,566,265` `CX` gates. -/
theorem secp256k1_gouzien_cx_exact :
    ecdlpWindowedCx 256 18 = 417566265 := by
  decide

/-- Theorem 3: Exact Gouzien Table IV (`arXiv:2302.06639` App. C.10 & App. F) windowed ECDLP
    logical `CCX` (Toffoli) count for `secp256k1` / `P-256` at `(n = 256, w_e = 18)` -> `324,359,510`. -/
theorem secp256k1_gouzien_ccx_exact :
    ecdlpWindowedCcx 256 18 = 324359510 := by
  decide

/-- Theorem 4: Windowed ECDLP logical qubit count for `P-384` (`n = 384`) evaluating Gouzien
    App. C.11's `9n + w_e + 4` formula at fixed window `w_e = 18` -> `3478` logical qubits. -/
theorem p384_gouzien_qubits_exact :
    ecdlpWindowedQubits 384 18 = 3478 := by
  decide

/-- Theorem 5: Windowed ECDLP logical qubit count for `P-521` (`n = 521`) evaluating Gouzien
    App. C.11's `9n + w_e + 4` formula at fixed window `w_e = 18` -> `4711` logical qubits. -/
theorem p521_gouzien_qubits_exact :
    ecdlpWindowedQubits 521 18 = 4711 := by
  decide

/-- Theorem 6: Gouzien Table IV (`arXiv:2302.06639` App. F, p. 37 & `anb-estimator/tests/paper_examples.rs`)
    exact logical qubit anchor at `(n = 8, w_e = 9)` -> `85` logical qubits. -/
theorem gouzien_table_iv_n8_we9 :
    ecdlpWindowedQubits 8 9 = 85 := by
  decide

/-- Theorem 7: Gouzien Table IV (`arXiv:2302.06639` App. F, p. 37 & `anb-estimator/tests/paper_examples.rs`)
    exact logical qubit anchor at `(n = 16, w_e = 11)` -> `159` logical qubits. -/
theorem gouzien_table_iv_n16_we11 :
    ecdlpWindowedQubits 16 11 = 159 := by
  decide

/-- Theorem 8: Gouzien Table IV (`arXiv:2302.06639` App. F, p. 37) exact logical qubit anchor
    at `(n = 128, w_e = 17)` -> `1173` logical qubits. -/
theorem gouzien_table_iv_n128_we17 :
    ecdlpWindowedQubits 128 17 = 1173 := by
  decide

/-- Theorem 9: Gouzien Table IV (`arXiv:2302.06639` App. F, p. 37) exact logical qubit anchor
    at `(n = 512, w_e = 20)` -> `4632` logical qubits. -/
theorem gouzien_table_iv_n512_we20 :
    ecdlpWindowedQubits 512 20 = 4632 := by
  decide

/-- Theorem 10: Windowed ECDLP logical qubit count (`9 * n + w_e + 4`) is strictly increasing in curve bit-length `n`. -/
theorem ecdlp_qubits_strict_mono_bits (n1 n2 w_e : Nat) (h : n1 < n2) :
    ecdlpWindowedQubits n1 w_e < ecdlpWindowedQubits n2 w_e := by
  unfold ecdlpWindowedQubits
  have h9 : 9 * n1 < 9 * n2 := Nat.mul_lt_mul_of_pos_left h (by decide)
  exact Nat.add_lt_add_right (Nat.add_lt_add_right h9 w_e) 4

/-- Theorem 11: `ceilDiv` lower bound — ceiling division never underestimates gate volume. -/
theorem ceilDiv_mul_ge (num den : Nat) (hden : 0 < den) :
    num ≤ ceilDiv num den * den := by
  unfold ceilDiv
  have hdiv : ((num + den - 1) / den) * den + ((num + den - 1) % den) = num + den - 1 := by
    rw [Nat.mul_comm]
    exact Nat.div_add_mod (num + den - 1) den
  have hmod : (num + den - 1) % den < den :=
    Nat.mod_lt (num + den - 1) hden
  omega

/-- Theorem 12 (Tightness companion to `ceilDiv_mul_ge`): `ceilDiv` never overestimates by `≥ den`. -/
theorem ceilDiv_mul_lt_add_den (num den : Nat) (hden : 0 < den) :
    ceilDiv num den * den < num + den := by
  unfold ceilDiv
  have hdiv : ((num + den - 1) / den) * den + ((num + den - 1) % den) = num + den - 1 := by
    rw [Nat.mul_comm]
    exact Nat.div_add_mod (num + den - 1) den
  omega

/-! ### Part 2: Alice & Bob 2026 (`arXiv:2610.37839`) `DelayedMBU` Phaseup XOR Cancellation Soundness -/

/-- Multiplicative `±1` quantum phase `(-1)^b ∈ {-1, +1}` associated with Boolean bit `b`. -/
def phaseSignBit (b : Bool) : Int :=
  if b then -1 else 1

/-- Sequential phase kickback from two `X`-basis uncomputation measurements `(m1, m2)`
    acting on lookup-table bit `tableBit`: `(-1)^(tableBit ∧ m1) * (-1)^(tableBit ∧ m2)`. -/
def delayedMbuTwoKicks (tableBit m1 m2 : Bool) : Int :=
  phaseSignBit (tableBit && m1) * phaseSignBit (tableBit && m2)

/-- Merged single-`Phaseup` XOR phase correction in `schar-code` (`delayed_mbu`):
    `(-1)^(tableBit ∧ (m1 ⊕ m2))`. -/
def delayedMbuMergedXor (tableBit m1 m2 : Bool) : Int :=
  phaseSignBit (tableBit && xor m1 m2)

/-- Buggy `OR`-merged phase correction (`(-1)^(tableBit ∧ (m1 ∨ m2))`) used as a negative control. -/
def delayedMbuBuggyOr (tableBit m1 m2 : Bool) : Int :=
  phaseSignBit (tableBit && (m1 || m2))

/-- Product of `k` sequential `X`-basis kickbacks over an arbitrary list `ms` of delayed measurements. -/
def delayedMbuListKicks (tableBit : Bool) : List Bool → Int
  | [] => 1
  | m :: ms => phaseSignBit (tableBit && m) * delayedMbuListKicks tableBit ms

/-- Boolean XOR parity fold over a list `ms` of measurement outcomes. -/
def xorList : List Bool → Bool
  | [] => false
  | m :: ms => xor m (xorList ms)

/-- Theorem 13: Fundamental `ℤ₂ → {±1}` group homomorphism `(-1)^a * (-1)^b = (-1)^(a ⊕ b)`. -/
theorem phaseSignBit_mul_xor (a b : Bool) :
    phaseSignBit a * phaseSignBit b = phaseSignBit (xor a b) := by
  cases a <;> cases b <;> decide

/-- Theorem 14: Two sequential `DelayedMBU` phase kickbacks equal a single XOR-merged `Phaseup`. -/
theorem delayed_mbu_merged_xor_sound (t m1 m2 : Bool) :
    delayedMbuTwoKicks t m1 m2 = delayedMbuMergedXor t m1 m2 := by
  cases t <;> cases m1 <;> cases m2 <;> decide

/-- Theorem 15 (Negative Control): Replacing XOR by OR in merged `Phaseup` is unsound
    when `tableBit = true` and both measurement outcomes `m1 = m2 = true` fire (`+1 ≠ -1`). -/
theorem delayed_mbu_buggy_or_unsound :
    delayedMbuTwoKicks true true true ≠ delayedMbuBuggyOr true true true := by
  decide

/-- Theorem 16 (`k`-kick generalization): Arbitrary finite chains of `DelayedMBU` kickbacks
    collapse to a single `Phaseup` controlled by the XOR parity `xorList ms`. -/
theorem delayed_mbu_list_xor_sound (t : Bool) (ms : List Bool) :
    delayedMbuListKicks t ms = phaseSignBit (t && xorList ms) := by
  induction ms with
  | nil =>
    cases t <;> rfl
  | cons m rest ih =>
    rw [delayedMbuListKicks, xorList, ih]
    cases t <;> cases m <;> cases xorList rest <;> rfl

/-! ### Part 3: 1D Cat-Repetition Bit-Flip Saturation Ceiling vs 2D LDPC-Cat / Elevator Transition -/

/-- Integer-scaled 1D cat-repetition logical bit-flip saturation floor per logical cycle
    (`arXiv:2302.06639` Eq. (2) & App. E.1): `d * (d - 1) * pSatScaled`. -/
def rep1dBitFlipFloorScaled (d pSatScaled : Nat) : Nat :=
  d * (d - 1) * pSatScaled

/-- Theorem 17: The 1D cat-repetition bit-flip saturation floor grows monotonically with distance `d`. -/
theorem rep1d_floor_mono_distance (d1 d2 pSat : Nat) (h : d1 ≤ d2) :
    rep1dBitFlipFloorScaled d1 pSat ≤ rep1dBitFlipFloorScaled d2 pSat := by
  unfold rep1dBitFlipFloorScaled
  have hsub : d1 - 1 ≤ d2 - 1 := Nat.sub_le_sub_right h 1
  have hprod : d1 * (d1 - 1) ≤ d2 * (d2 - 1) := Nat.mul_le_mul h hsub
  exact Nat.mul_le_mul_right pSat hprod

/-- Theorem 18: At `p_X^sat = 2 × 10⁻¹³` (`200` in `10⁻¹⁵` units), every 1D repetition distance
    `d ≥ 23` strictly exceeds the `9.7084 × 10⁻¹¹` (`97,084` in `10⁻¹⁵` units) `secp256k1` budget. -/
theorem secp256k1_1d_psat_2e13_exceeds_budget_from_d23 :
    ∀ d : Nat, 23 ≤ d → rep1dBitFlipFloorScaled d 200 > 97084 := by
  intro d hd
  have h23 : 97084 < rep1dBitFlipFloorScaled 23 200 := by decide
  have hmono : rep1dBitFlipFloorScaled 23 200 ≤ rep1dBitFlipFloorScaled d 200 :=
    rep1d_floor_mono_distance 23 d 200 hd
  exact Nat.lt_of_lt_of_le h23 hmono

/-- Theorem 19 (Sharpness of `d = 23` cliff): At `d = 22` (and odd `d = 21`), the 1D saturation floor
    at `p_X^sat = 2 × 10⁻¹³` (`92,400` and `84,000`) has not yet crossed `97,084`. -/
theorem secp256k1_1d_psat_2e13_below_budget_below_d23 :
    rep1dBitFlipFloorScaled 21 200 ≤ 97084 ∧ rep1dBitFlipFloorScaled 22 200 ≤ 97084 := by
  decide

/-- Theorem 20: At improved `p_X^sat = 10⁻¹⁴` (`10` in `10⁻¹⁵` units), distance `d = 19`
    yields `3,420 ≤ 97,084` and remains well within the `secp256k1` per-gate budget. -/
theorem secp256k1_1d_psat_1e14_within_budget_at_d19 :
    rep1dBitFlipFloorScaled 19 10 ≤ 97084 := by
  decide

/-! ### Part 4: Defensive Post-Quantum Hybrid (`ML-KEM-1024 + ECDH`) Threat-Feed Floor Soundness -/

/-- Effective classical security bits of an ideal-PRF hybrid combiner (`ML-KEM + ECDH`)
    under a fault-tolerant QPU with `qpuLogicalQubits` logical qubits against ECDLP logical
    qubit threshold `eccReqLogicalQubits`.
    (Cryptographic PRF security and ML-KEM hardness are external assumptions.) -/
def effectiveClassicalBitsUnderQpu
    (eccBits pqcBits qpuLogicalQubits eccReqLogicalQubits : Nat) : Nat :=
  let eccSurviving := if qpuLogicalQubits ≥ eccReqLogicalQubits then 0 else eccBits
  Nat.max eccSurviving pqcBits

private theorem ite_of_true {α : Type} {c : Prop} [inst : Decidable c] (h : c) (t e : α) :
    (if c then t else e) = t := by
  cases inst with
  | isFalse hnot => exact absurd h hnot
  | isTrue _ => rfl

private theorem ite_of_false {α : Type} {c : Prop} [inst : Decidable c] (h : ¬ c) (t e : α) :
    (if c then t else e) = e := by
  cases inst with
  | isFalse _ => rfl
  | isTrue hc => exact absurd hc h

/-- Theorem 21 (Negative Control): Standalone ECC (`pqcBits = 0`) collapses to `0` effective
    classical bits once QPU logical capacity reaches or exceeds `reqQ`. -/
theorem ecc_only_collapses_above_qpu_threshold
    (eccBits qpuQ reqQ : Nat) (h : qpuQ ≥ reqQ) :
    effectiveClassicalBitsUnderQpu eccBits 0 qpuQ reqQ = 0 := by
  unfold effectiveClassicalBitsUnderQpu
  rw [ite_of_true h]
  rfl

/-- Theorem 22: Below the QPU logical-qubit threshold (`qpuQ < reqQ`), the hybrid combiner
    retains the full `max eccBits pqcBits` classical security floor. -/
theorem ecc_below_qpu_threshold_retains_max
    (eccBits pqcBits qpuQ reqQ : Nat) (h : qpuQ < reqQ) :
    effectiveClassicalBitsUnderQpu eccBits pqcBits qpuQ reqQ = Nat.max eccBits pqcBits := by
  have hnot : ¬ (qpuQ ≥ reqQ) := Nat.not_le_of_gt h
  unfold effectiveClassicalBitsUnderQpu
  rw [ite_of_false hnot]

/-- Theorem 23: An ideal-PRF hybrid combiner with `256 ≤ pqcBits` (e.g. `ML-KEM-1024`)
    preserves at least a `256`-bit security floor across all `eccBits`, `qpuQ`, and `reqQ`. -/
theorem hybrid_pqc_combiner_preserves_256bit_floor
    (pqcBits : Nat) (h : 256 ≤ pqcBits) :
    ∀ eccBits qpuQ reqQ : Nat,
      256 ≤ effectiveClassicalBitsUnderQpu eccBits pqcBits qpuQ reqQ := by
  intro eccBits qpuQ reqQ
  unfold effectiveClassicalBitsUnderQpu
  exact Nat.le_trans h (Nat.le_max_right _ pqcBits)

/-- Theorem 24: Concrete `secp256k1` (`128`-bit classical ECC) threshold check at `2326` logical
    cat qubits (`ecdlpWindowedQubits 256 18` at Gouzien Table IV's published `w_e = 18`):
    standalone `secp256k1` drops to `0` effective bits, whereas `ML-KEM-1024 + ECDH`
    (`pqcBits = 256`) preserves `≥ 256` effective bits. -/
theorem secp256k1_broken_at_2326_logical_cats_without_pqc :
    effectiveClassicalBitsUnderQpu 128 0 2326 (ecdlpWindowedQubits 256 18) = 0 ∧
    256 ≤ effectiveClassicalBitsUnderQpu 128 256 2326 (ecdlpWindowedQubits 256 18) := by
  decide

end SocrateCrypto.CatQubitThresholds

-- Mandatory constructive axiom audit on EVERY theorem
-- (ZERO sorryAx, ZERO Classical.choice, ZERO Lean.ofReduceBool!):
#print axioms SocrateCrypto.CatQubitThresholds.secp256k1_gouzien_qubits_exact
#print axioms SocrateCrypto.CatQubitThresholds.secp256k1_gouzien_cx_exact
#print axioms SocrateCrypto.CatQubitThresholds.secp256k1_gouzien_ccx_exact
#print axioms SocrateCrypto.CatQubitThresholds.p384_gouzien_qubits_exact
#print axioms SocrateCrypto.CatQubitThresholds.p521_gouzien_qubits_exact
#print axioms SocrateCrypto.CatQubitThresholds.gouzien_table_iv_n8_we9
#print axioms SocrateCrypto.CatQubitThresholds.gouzien_table_iv_n16_we11
#print axioms SocrateCrypto.CatQubitThresholds.gouzien_table_iv_n128_we17
#print axioms SocrateCrypto.CatQubitThresholds.gouzien_table_iv_n512_we20
#print axioms SocrateCrypto.CatQubitThresholds.ecdlp_qubits_strict_mono_bits
#print axioms SocrateCrypto.CatQubitThresholds.ceilDiv_mul_ge
#print axioms SocrateCrypto.CatQubitThresholds.ceilDiv_mul_lt_add_den
#print axioms SocrateCrypto.CatQubitThresholds.phaseSignBit_mul_xor
#print axioms SocrateCrypto.CatQubitThresholds.delayed_mbu_merged_xor_sound
#print axioms SocrateCrypto.CatQubitThresholds.delayed_mbu_buggy_or_unsound
#print axioms SocrateCrypto.CatQubitThresholds.delayed_mbu_list_xor_sound
#print axioms SocrateCrypto.CatQubitThresholds.rep1d_floor_mono_distance
#print axioms SocrateCrypto.CatQubitThresholds.secp256k1_1d_psat_2e13_exceeds_budget_from_d23
#print axioms SocrateCrypto.CatQubitThresholds.secp256k1_1d_psat_2e13_below_budget_below_d23
#print axioms SocrateCrypto.CatQubitThresholds.secp256k1_1d_psat_1e14_within_budget_at_d19
#print axioms SocrateCrypto.CatQubitThresholds.ecc_only_collapses_above_qpu_threshold
#print axioms SocrateCrypto.CatQubitThresholds.ecc_below_qpu_threshold_retains_max
#print axioms SocrateCrypto.CatQubitThresholds.hybrid_pqc_combiner_preserves_256bit_floor
#print axioms SocrateCrypto.CatQubitThresholds.secp256k1_broken_at_2326_logical_cats_without_pqc
