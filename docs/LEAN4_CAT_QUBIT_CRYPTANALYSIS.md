# Constructive Lean 4 Formalization: Cat-Qubit ECDLP Cryptanalysis Thresholds, `DelayedMBU` Phase Soundness, and Hybrid PQC Floors

**Module:** [`lean/CatQubitCryptanalysisThresholds.lean`](../lean/CatQubitCryptanalysisThresholds.lean) (`namespace SocrateCrypto.CatQubitThresholds`)  
**Regression suite:** [`tests/test_cat_qubit_cryptanalysis_lean.py`](../tests/test_cat_qubit_cryptanalysis_lean.py)  
**Related CryptoShield design note:** [`research/wave1/docs/design_2026_12_14_alice_bob_cat_qubits.md`](../research/wave1/docs/design_2026_12_14_alice_bob_cat_qubits.md)

---

## 1. Purpose and Epistemic Scope

This document specifies what is — and what is **not** — formally verified in [`lean/CatQubitCryptanalysisThresholds.lean`](../lean/CatQubitCryptanalysisThresholds.lean), connecting biased-noise cat-qubit resource models from the quantum-computing literature to CryptoShield's fail-closed post-quantum threat-feed policy.

### Constructive Kernel Discipline

Matching [`lean/ChevignardLegendre.lean`](../lean/ChevignardLegendre.lean) and [`lean/MiniCirgGateSoundness.lean`](../lean/MiniCirgGateSoundness.lean), every proof in `SocrateCrypto.CatQubitThresholds` is **strictly constructive**:

- `sorry` / `admit` (`sorryAx`): **absent**
- `native_decide` (`Lean.ofReduceBool` / `Lean.trustCompiler`): **absent**
- Custom `axiom` declarations: **absent**
- **`Classical.choice`**: **strictly absent** — `#print axioms` on every theorem in the module is either empty (`does not depend on any axioms`, 21/24 theorems) or a subset of `{propext, Quot.sound}` (3/24 theorems).
- Toolchain compatibility: verified warning-free under both `leanprover/lean4:v4.36.0` (pinned in [`lean-toolchain`](../lean-toolchain)) and `leanprover/lean4:v4.34.1`.

### Source Provenance and Epistemic Boundaries

| Source | Bibliographic Status | Role in Formalization | CryptoShield Feed / Policy Status |
|---|---|---|---|
| **Gouzien, Ruiz, Le Régent, Guillaud & Sangouard** (`arXiv:2302.06639`, *Phys. Rev. Lett.* **131**, 040602, 2023, App. C.10–C.11, App. F Table IV & Eq. (2), App. E.1; companion repo `Alice-Bob-SW/anb-estimator`) | Peer-reviewed (*PRL* 2023) | Windowed ECDLP logical qubit (`9n + w_e + 4`), `CX` (`⌈448n³ / w_e⌉`), and `CCX` (`⌈348n³ / w_e⌉`) formulas (`Part 1`) and 1D repetition-cat logical bit-flip saturation floor `d(d-1)p_X^sat` (`Part 3`). | Published peer-reviewed physical/algorithmic baseline (`Tier L` model; `Tier A` constructive Lean 4 proof of arithmetic consequences). |
| **Ruiz, Guillaud, Leverrier, Mirrahimi & Vuillot** (`arXiv:2401.09541`, *Nature Comms.* **16**, 1040, 2025) | Peer-reviewed (*Nature Comms.* 2025) | Cellular 2D LDPC-cat code family motivating the architectural transition once 1D repetition bit-flip saturation exceeds the per-gate ECDLP error budget (`Part 3`). | Peer-reviewed QEC construction (`Tier L`). |
| **Pappalardo et al.** (`arXiv:2610.37839` v2 / `IACR ePrint 2026/2665`, companion repo `Alice-Bob-SW/schar-code`, App. B & Sec. D.3.1) | **Unrefereed preprint** (Nov 2026) | Boolean phase-kickback algebra for `delayed_mbu` merged-`Phaseup` XOR uncomputation (`Part 2`). Note: `schar-code/README.md` states that classical circuit simulation omits phase checking of `delayed_mbu`. | Tagged `HYPOTHETICAL_STRESS_TEST` / `PREPRINT` in CryptoShield proposals; assumes $T_X \approx 100\text{ yr}$ ($p_X \approx 0$), ~8 orders of magnitude beyond active controlled cat-qubit experiments. |
| **Shanahan & Ruiz** (`arXiv:2601.10786` v2, 2026) | **Unrefereed preprint** (Sept 2026) | Outer Elevator code concatenation for finite bit-flip lifetimes ($T_X \sim 1.3\text{ h}$). | Memory-only simulation (`Tier L` preprint); full logical gate set remains undesigned (`Tier C`). |
| **NIST FIPS 203 (`ML-KEM-1024`) + Hybrid KDF Combiners** | Official standard (Aug 2024) | External post-quantum security floor input (`pqcBits ≥ 256`) in `effectiveClassicalBitsUnderQpu` (`Part 4`). | `OFFICIAL_POLICY`; ideal-PRF combiner security and Module-LWE hardness are external cryptographic assumptions, not proved by arithmetic `Nat.max` lemmas. |

> **Analogy & physical-model hygiene:** A two-component 1D cat qubit ($\{|+\alpha\rangle, |-\alpha\rangle\}$) is distinct from a 2D GKP symplectic lattice code, and the physical cat-qubit noise trade-off between phase-flips ($p_Z \propto (\kappa_1/\kappa_2)|\alpha|^{1.72}$) and bit-flips ($p_X \propto e^{-2|\alpha|^2} + p_X^{\mathrm{sat}}$) possesses no algebraic $\alpha \leftrightarrow 1/\alpha$ involution. Nothing in this module claims an imminent cryptanalytic break of `secp256k1`, `P-256`, `P-384`, or `P-521` on existing hardware.

---

## 2. Mathematical Definitions Formalized

### 2.1 Gouzien et al. (`arXiv:2302.06639` App. C.10–C.11 & App. F Table IV) Windowed ECDLP Logical Counts

For positive denominator $\text{den} > 0$, ceiling integer division is defined constructively on `Nat` by:

$$\mathrm{ceilDiv}(\mathrm{num}, \mathrm{den}) := \left\lfloor \frac{\mathrm{num} + \mathrm{den} - 1}{\mathrm{den}} \right\rfloor.$$

For an $n$-bit prime elliptic curve with elliptic-curve scalar-multiplication window $w_e$ (`arXiv:2302.06639` App. C.10 p. 21 & App. C.11 p. 22, matching `Alice-Bob-SW/anb-estimator/examples/elliptic_log.rs`; note that the Montgomery integer-multiplication window $w_m$ does not enter the leading-order expressions):

$$\mathrm{ecdlpWindowedQubits}(n, w_e) := 9n + w_e + 4,$$

$$\mathrm{ecdlpWindowedCx}(n, w_e) := \mathrm{ceilDiv}\!\left(448\,n^3,\; w_e\right), \qquad \mathrm{ecdlpWindowedCcx}(n, w_e) := \mathrm{ceilDiv}\!\left(348\,n^3,\; w_e\right).$$

Evaluating at Gouzien et al.'s published Table IV parameters (`arXiv:2302.06639` App. F, p. 37 & `anb-estimator/tests/paper_examples.rs`) and fixed-window NIST prime-curve sizes:
- **Gouzien Table IV exact anchors:**
  - `(n = 8, w_e = 9)`: **85** logical qubits (`25,487` `CX`, `19,798` `CCX`);
  - `(n = 16, w_e = 11)`: **159** logical qubits (`166,819` `CX`, `129,583` `CCX`);
  - `(n = 32, w_e = 13)`: **305** logical qubits (`1,129,236` `CX`, `877,175` `CCX`);
  - `(n = 64, w_e = 15)`: **595** logical qubits (`7,829,368` `CX`, `6,081,741` `CCX`);
  - `(n = 128, w_e = 17)`: **1,173** logical qubits (`55,266,124` `CX`, `42,929,936` `CCX`);
  - **`(n = 256, w_e = 18)` (`secp256k1` / `P-256`)**: **2,326** logical qubits, **417,566,265** `CX` gates, **324,359,510** `CCX` (Toffoli) gates;
  - `(n = 512, w_e = 20)`: **4,632** logical qubits (`3,006,477,108` `CX`, `2,335,388,468` `CCX`).
- **Fixed-window `w_e = 18` App. C.11 evaluations for higher-bit NIST prime curves:**
  - `n = 384, w_e = 18` (`P-384`): **3,478** logical qubits;
  - `n = 521, w_e = 18` (`P-521`): **4,711** logical qubits.

### 2.2 `DelayedMBU` Merged-`Phaseup` XOR Soundness & Negative Control (`arXiv:2610.37839` App. B)

In delayed measurement-based uncomputation (`delayed_mbu`), dirty lookup targets carrying table bit $t \in \{0, 1\}$ are measured in the $X$ basis with outcomes $m_1, m_2 \in \{0, 1\}$, injecting multiplicative kickback phases $(-1)^{t \wedge m_1}$ and $(-1)^{t \wedge m_2}$ where $\mathrm{phaseSignBit}(b) := -1$ if $b$ is `true` and $+1$ if $b$ is `false`:

$$\mathrm{delayedMbuTwoKicks}(t, m_1, m_2) := (-1)^{t \wedge m_1} \cdot (-1)^{t \wedge m_2} = (-1)^{t \wedge (m_1 \oplus m_2)} =: \mathrm{delayedMbuMergedXor}(t, m_1, m_2).$$

By induction (`delayed_mbu_list_xor_sound`), any sequence $m_1, \dots, m_k$ of delayed $M_X$ kickbacks on address-dependent table bit $t$ collapses into a single `Phaseup` controlled by the XOR parity $m_1 \oplus \dots \oplus m_k$. Conversely, a buggy `OR`-merged phase fix $\mathrm{delayedMbuBuggyOr}(t, m_1, m_2) := (-1)^{t \wedge (m_1 \vee m_2)}$ fails on $(t, m_1, m_2) = (\mathrm{true}, \mathrm{true}, \mathrm{true})$ where $(-1)^1(-1)^1 = +1 \neq -1$ (**Negative Control**).

### 2.3 1D Cat-Repetition Bit-Flip Saturation Cliff vs 2D LDPC-Cat / Elevator Transition

In a distance-$d$ 1D phase-flip repetition-cat code (`arXiv:2302.06639` Eq. (2) & App. E.1), each QEC round executes $2(d-1)$ `CX` syndrome gates over $d$ rounds per logical cycle. In the presence of an irreducible physical bit-flip saturation floor $p_X^{\mathrm{sat}}/2$ per `CX` contribution ($p_{\mathrm{CX}} = \frac{1}{2}e^{-2|\alpha|^2} + \frac{1}{2}p_X^{\mathrm{sat}}$, or equivalently $d(d-1)p_{\mathrm{eff}}^{\mathrm{sat}}$), the bit-flip logical error floor per cycle grows quadratically with code distance:

$$\mathrm{rep1dBitFlipFloorScaled}(d, p_{\mathrm{sat}}) := d(d - 1)\,p_{\mathrm{sat}}$$

in integer $10^{-15}$ probability units:
- At $p_{\mathrm{sat}} = 200$ ($2 \times 10^{-13}$): for $d = 21 \implies 84{,}000 \le 97{,}084$ and $d = 22 \implies 92{,}400 \le 97{,}084$, whereas for **every $d \ge 23$**, $d(d-1)\cdot 200 \ge 101{,}200 > 97{,}084$ ($9.7084 \times 10^{-11}$ `secp256k1` per-gate budget). Increasing 1D repetition distance past $d = 23$ *degrades* total logical reliability rather than improving it, proving why higher bit-flip floors require 2D LDPC-cat codes (`arXiv:2401.09541`) or outer Elevator code concatenation (`arXiv:2601.10786`).
- At $p_{\mathrm{sat}} = 10$ ($10^{-14}$): $d = 19$ yields $19 \times 18 \times 10 = 3{,}420 \le 97{,}084$.

### 2.4 Defensive Hybrid (`ML-KEM-1024 + ECDH`) Threat-Feed Security Floor

Under an ideal-PRF hybrid key-encapsulation combiner, effective classical security bits against a fault-tolerant QPU with `qpuLogicalQubits` logical qubits and ECDLP threshold `eccReqLogicalQubits` are modeled by:

$$\mathrm{effectiveClassicalBitsUnderQpu}(\mathrm{eccBits}, \mathrm{pqcBits}, Q_{\mathrm{QPU}}, Q_{\mathrm{req}}) := \max\!\left(\begin{cases} 0 & \text{if } Q_{\mathrm{QPU}} \ge Q_{\mathrm{req}}, \\ \mathrm{eccBits} & \text{if } Q_{\mathrm{QPU}} < Q_{\mathrm{req}}, \end{cases}\; \mathrm{pqcBits}\right).$$

Standalone `secp256k1` (`eccBits = 128, pqcBits = 0`) collapses to `0` at $Q_{\mathrm{QPU}} = 2326 = \mathrm{ecdlpWindowedQubits}(256, 18)$ (**Negative Control**), whereas hybrid `ML-KEM-1024 + ECDH` (`pqcBits ≥ 256`) maintains at least `256` effective bits for every $(Q_{\mathrm{QPU}}, Q_{\mathrm{req}})$.

---

## 3. Inventory of Constructive Theorems and Kernel Axiom Audit

All 24 theorems reside in `namespace SocrateCrypto.CatQubitThresholds`:

| # | Theorem Name | Formal Statement | `#print axioms` Output |
|---|---|---|---|
| 1 | `secp256k1_gouzien_qubits_exact` | `ecdlpWindowedQubits 256 18 = 2326` | `[]` *(no axioms)* |
| 2 | `secp256k1_gouzien_cx_exact` | `ecdlpWindowedCx 256 18 = 417566265` | `[]` *(no axioms)* |
| 3 | `secp256k1_gouzien_ccx_exact` | `ecdlpWindowedCcx 256 18 = 324359510` | `[]` *(no axioms)* |
| 4 | `p384_gouzien_qubits_exact` | `ecdlpWindowedQubits 384 18 = 3478` | `[]` *(no axioms)* |
| 5 | `p521_gouzien_qubits_exact` | `ecdlpWindowedQubits 521 18 = 4711` | `[]` *(no axioms)* |
| 6 | `gouzien_table_iv_n8_we9` | `ecdlpWindowedQubits 8 9 = 85` | `[]` *(no axioms)* |
| 7 | `gouzien_table_iv_n16_we11` | `ecdlpWindowedQubits 16 11 = 159` | `[]` *(no axioms)* |
| 8 | `gouzien_table_iv_n128_we17` | `ecdlpWindowedQubits 128 17 = 1173` | `[]` *(no axioms)* |
| 9 | `gouzien_table_iv_n512_we20` | `ecdlpWindowedQubits 512 20 = 4632` | `[]` *(no axioms)* |
| 10 | `ecdlp_qubits_strict_mono_bits` | `n1 < n2 → ecdlpWindowedQubits n1 w_e < ecdlpWindowedQubits n2 w_e` | `[]` *(no axioms)* |
| 11 | `ceilDiv_mul_ge` | `0 < den → num ≤ ceilDiv num den * den` | `[propext, Quot.sound]` |
| 12 | `ceilDiv_mul_lt_add_den` | `0 < den → ceilDiv num den * den < num + den` | `[propext, Quot.sound]` |
| 13 | `phaseSignBit_mul_xor` | `phaseSignBit a * phaseSignBit b = phaseSignBit (xor a b)` | `[]` *(no axioms)* |
| 14 | `delayed_mbu_merged_xor_sound` | `delayedMbuTwoKicks t m1 m2 = delayedMbuMergedXor t m1 m2` | `[]` *(no axioms)* |
| 15 | `delayed_mbu_buggy_or_unsound` | `delayedMbuTwoKicks true true true ≠ delayedMbuBuggyOr true true true` *(Neg. Control)* | `[]` *(no axioms)* |
| 16 | `delayed_mbu_list_xor_sound` | `delayedMbuListKicks t ms = phaseSignBit (t && xorList ms)` | `[]` *(no axioms)* |
| 17 | `rep1d_floor_mono_distance` | `d1 ≤ d2 → rep1dBitFlipFloorScaled d1 pSat ≤ rep1dBitFlipFloorScaled d2 pSat` | `[]` *(no axioms)* |
| 18 | `secp256k1_1d_psat_2e13_exceeds_budget_from_d23` | `∀ d, 23 ≤ d → rep1dBitFlipFloorScaled d 200 > 97084` | `[]` *(no axioms)* |
| 19 | `secp256k1_1d_psat_2e13_below_budget_below_d23` | `rep1dBitFlipFloorScaled 21 200 ≤ 97084 ∧ rep1dBitFlipFloorScaled 22 200 ≤ 97084` | `[]` *(no axioms)* |
| 20 | `secp256k1_1d_psat_1e14_within_budget_at_d19` | `rep1dBitFlipFloorScaled 19 10 ≤ 97084` | `[]` *(no axioms)* |
| 21 | `ecc_only_collapses_above_qpu_threshold` | `qpuQ ≥ reqQ → effectiveClassicalBitsUnderQpu eccBits 0 qpuQ reqQ = 0` *(Neg. Control)* | `[]` *(no axioms)* |
| 22 | `ecc_below_qpu_threshold_retains_max` | `qpuQ < reqQ → effectiveClassicalBitsUnderQpu eccBits pqcBits qpuQ reqQ = Nat.max eccBits pqcBits` | `[]` *(no axioms)* |
| 23 | `hybrid_pqc_combiner_preserves_256bit_floor` | `256 ≤ pqcBits → ∀ eccBits qpuQ reqQ, 256 ≤ effectiveClassicalBitsUnderQpu eccBits pqcBits qpuQ reqQ` | `[propext]` |
| 24 | `secp256k1_broken_at_2326_logical_cats_without_pqc` | `effectiveClassicalBitsUnderQpu 128 0 2326 (ecdlpWindowedQubits 256 18) = 0 ∧ 256 ≤ effectiveClassicalBitsUnderQpu 128 256 2326 (ecdlpWindowedQubits 256 18)` | `[]` *(no axioms)* |

---

## 4. Reproducible Verification

Run the Lean 4 kernel directly and execute the independent Python cross-verification suite from the repository root:

```bash
~/.elan/bin/lean lean/CatQubitCryptanalysisThresholds.lean
pytest tests/test_cat_qubit_cryptanalysis_lean.py -v
```
