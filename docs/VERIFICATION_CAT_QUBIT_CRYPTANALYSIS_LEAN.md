# Independent `T1-Verifier` Audit Report — `lean/CatQubitCryptanalysisThresholds.lean`

- **Repository:** `xaviercallens/SocrateAI-Scientific-CryptoShield` (branch `feat/lean4-cat-qubit-cryptanalysis-thresholds`)
- **Audit Role:** Independent `T1-Verifier` — Pass 1 & Pass 2 (`AGENTS.md` Rule 2: `Producteur ≠ Vérificateur`, isolated subagent executions, strict read-only boundary on all producer files)
- **Date:** 2026-12-17 UTC
- **Audited Producer Files — Pass 2 Remediated Revision (`0` bytes modified by verifier):**
  1. [`lean/CatQubitCryptanalysisThresholds.lean`](../lean/CatQubitCryptanalysisThresholds.lean) (`341` lines, `24` public theorems, `namespace SocrateCrypto.CatQubitThresholds`, SHA-256 `a66cb936c2d769b4da4a1df85998217764f881eb06383bc8f07a35b8fea3fc21`; *Pass 1: `307` lines, `20` public theorems*)
  2. [`docs/LEAN4_CAT_QUBIT_CRYPTANALYSIS.md`](LEAN4_CAT_QUBIT_CRYPTANALYSIS.md) (`133` lines, SHA-256 `bd8210caccebfd8c820b7fb1627dbffad400bfabf03cf7085c84bb1d90010091`; *Pass 1: `121` lines*)
  3. [`tests/test_cat_qubit_cryptanalysis_lean.py`](../tests/test_cat_qubit_cryptanalysis_lean.py) (`340` lines, SHA-256 `639bef618984e8dba5885c77d8f6675bf6ea20329e90c684e17065608c88c39a`; *Pass 1: `297` lines*)
- **Pass-2 Final Verdict (Current):** **`PASS (proposed tier A — awaiting H-TIER)`** *(All 5 independent verification gates **PASS** on Pass-2 re-audit; Pass-1 blocking finding **`FINDING-CAT-LEAN-01`** and documentation note **`OBS-CAT-LEAN-01`** are verified **RESOLVED** across all `7 / 7` published rows of Gouzien et al. `arXiv:2302.06639` App. C.10–C.11 & App. F Table IV; see [§4 Pass-2 Independent Re-Verification](#4-pass-2-independent-t1-verifier-re-audit--final-verdict))*
- **Pass-1 Historical Verdict (Preserved Record, §§1–3 below):** **`FAIL`** *(Kernel replay, strict constructive `0 Classical.choice` discipline, counterfactual anti-vacuity mutations, Parts 2–4 statement fidelity, and lexical/git hygiene all **PASS**; **BLOCKED in Pass 1 on `FINDING-CAT-LEAN-01` (Part 1 specification & literature-citation discrepancy against Gouzien et al. `arXiv:2302.06639` App. C.10–C.11, Table IV, and `Alice-Bob-SW/anb-estimator`)** — remediated prior to Pass 2)*

---

## 1. Executive Summary of the 5-Point Independent Verification

| Audit Gate | Independent Check Executed | Result | Verdict |
|---|---|---|---|
| **1. Kernel Replay & Constructive Axiom Gate** | Replayed `lean/CatQubitCryptanalysisThresholds.lean` on `leanprover/lean4:v4.36.0` and `v4.34.1` (`rc = 0`, `0` warnings) + standalone `Lean.collectAxioms` `Environment` walk over all `52` module constants (`47` public + `5` `_private` constants across `12` `def`s, `2` `private theorem`s, `20` public `theorem`s) | `0` `sorry`/`sorryAx`, `0` `admit`, `0` `native_decide`/`Lean.ofReduceBool`/`Lean.trustCompiler`, `0` custom `axiom`/`opaque`/`unsafe`, **`0` `Classical.choice`** (`17/20` public + `2/2` private theorems `[]`; `1/20` `[propext]`; `2/20` `[propext, Quot.sound]`) | **PASS** |
| **2a. Anti-Vacuity & Counterfactual Kernel Mutations** | Line-by-line inspection of all `34` source declarations (`0` `Prop := True` wind-eggs) + `5` counterfactual mutations (`M1`–`M5`) compiled in `/tmp` | **`5 / 5` mutated proofs rejected** by the Lean 4.36.0 kernel (`rc = 1`) | **PASS** |
| **2b. Statement Fidelity & Primary-Source Provenance (`AGENTS.md` Tier L, Rules 2 & 4)** | Direct primary-source cross-check against `arXiv:2302.06639` TeX source (`article_chat_log.tex` App. C.10–C.11, E.1, F Table IV), `ElieGouzien/elliptic_log_cat`, `Alice-Bob-SW/anb-estimator`, and `SocrateAI-Scientific-QuantumComputing` (`DelayedMBU.lean`, `anb_compat.rs`) | Parts 2, 3, and 4 **PASS**; **Part 1 FAILS (`FINDING-CAT-LEAN-01`)**: `ecdlpWindowedQubits` (`9n + 2w_e + 10` at `w_e = 6`) and `ecdlpWindowedCx`/`Ccx` (`/ (w_e + 2w_m)` at `(6, 6)`) do **not** match Gouzien App. C.10–C.11 (`9n + w_e + 4` and `/ w_e` at `w_e = 18`) and disagree with all `7/7` rows of Gouzien Table IV at published `(n, w_e, w_m)` | **FAIL** (`FINDING-CAT-LEAN-01`) |
| **3. Independent Python Cross-Check & `pytest` Suite** | Standalone `/tmp` Python script (`0` producer imports; exact `fractions.Fraction` + 50-digit `Decimal` + `510` `k`-kick Boolean configurations + `210` hybrid combiner grid points) + `pytest tests/test_cat_qubit_cryptanalysis_lean.py -v` | All internal arithmetic claims (`2326`, `417,566,265`, `324,359,510`, `3478`, `4711`, `97,084` budget floor, `d = 22 → 23` cliff `92,400 ≤ 97,084 < 101,200`, `DelayedMBU`, hybrid `≥ 256` floor) verified; `pytest` `6/6 passed in 0.93s`; Table IV parametric comparison confirms `FINDING-CAT-LEAN-01` | **PASS** *(internal math)* / **FAIL** *(Table IV parametric check)* |
| **4. Lexical & Git Boundary Hygiene** | `git status --short` boundary inspection + case-insensitive lexical scan for all prohibited overclaiming expressions across all 3 produced files | `0` tracked files modified in `CryptoShield`; `0` prohibited overclaiming phrases detected | **PASS** |

---

## 2. Detailed Findings by Verification Gate

### 2.1 Gate 1 — Independent Lean 4 Kernel Replay & `Environment` Axiom Inspection (`PASS`)

1. **Dual-toolchain kernel replay:**
   - `/home/antigravity/.elan/bin/lean lean/CatQubitCryptanalysisThresholds.lean` (`Lean 4.36.0`, commit `611c117bfaf7`, matching [`lean-toolchain`](../lean-toolchain)): **exit code `0`**, empty `stderr`, `0` warnings.
   - `elan run leanprover/lean4:v4.34.1 lean lean/CatQubitCryptanalysisThresholds.lean`: **exit code `0`**, identical `#print axioms` output (`0` warnings), confirming the multi-toolchain claim in [`docs/LEAN4_CAT_QUBIT_CRYPTANALYSIS.md`](LEAN4_CAT_QUBIT_CRYPTANALYSIS.md) line 21.
2. **Comment-stripped source hygiene & independent `Lean.collectAxioms` environment walk:**
   - Stripping all `/- ... -/` block comments and `-- ...` line comments yields `34` declarations (`12` `def`s, `2` `private theorem`s `ite_of_true` and `ite_of_false`, and `20` public `theorem`s) and **`0` occurrences** of `sorry`, `admit`, `native_decide`, `axiom`, `opaque`, `unsafe`, `partial`, `implemented_by`, or `extern`.
   - Rather than relying on the producer's `#print axioms` lines at the bottom of the file, an independent `/tmp` Lean 4 metaprogram stripped lines `285–307` and invoked `Lean.collectAxioms` directly across every constant in `env.constants` under `SocrateCrypto.CatQubitThresholds` (including mangled `_private.*` constants and equation/splitter lemmas):
     - **`47` public constants + `5` `_private` constants inspected (`52` total):**
     - **`17 / 20` public theorems and `2 / 2` private theorems (`ite_of_true`, `ite_of_false`) depend on `[]` (no kernel axioms at all).**
     - **`1 / 20` public theorem** (`hybrid_pqc_combiner_preserves_256bit_floor`) depends solely on `[propext]`.
     - **`2 / 20` public theorems** (`ceilDiv_mul_ge`, `ceilDiv_mul_lt_add_den`, which invoke `omega`) depend solely on `[propext, Quot.sound]`.
     - **`Classical.choice`, `sorryAx`, `Lean.ofReduceBool`, and `Lean.trustCompiler` are strictly absent (`0` occurrences across all `52` kernel constants).**

### 2.2 Gate 2a — Anti-Vacuity Audit & Counterfactual Kernel Mutations (`PASS`)

Every definition and theorem statement in [`lean/CatQubitCryptanalysisThresholds.lean`](../lean/CatQubitCryptanalysisThresholds.lean) was inspected line by line:
- **Zero vacuous or trivial propositions (`0` wind-eggs):** Every theorem proves a concrete arithmetic equality, strict inequality, universal monotonicity/threshold implication, inductive list-fold equivalence, or explicit `≠` / `= 0` negative control.
- **`Nat` truncation edge cases:** `ceilDiv (num den : Nat) := (num + den - 1) / den` evaluates cleanly at `num = 0` for all `den > 0` (`(den - 1) / den = 0 = ⌈0 / den⌉`), and both soundness theorems (`ceilDiv_mul_ge` and `ceilDiv_mul_lt_add_den`) explicitly require `(hden : 0 < den)`. In `rep1dBitFlipFloorScaled d pSat := d * (d - 1) * pSat`, `Nat` subtraction at `d = 0` or `d = 1` yields `0`, matching `d * (d - 1) = 0`.
- **Counterfactual mutation testing (`5 / 5` rejected by Lean 4.36.0 kernel):**

| Mutation ID | Counterfactual Perturbation in `/tmp` Copy | Kernel Exit Code | Kernel Rejection Diagnostic |
|---|---|---:|---|
| **`M1`** | Mutate `2326 → 2325` in `secp256k1_gouzien_qubits_exact` | `1` (Rejected) | `Tactic 'decide' proved that the proposition ... is false` |
| **`M2`** | Mutate `xor m1 m2 → (m1 \|\| m2)` in `delayedMbuMergedXor` | `1` (Rejected) | `Tactic 'decide' proved that the proposition ... is false` (in `delayed_mbu_merged_xor_sound`) |
| **`M3`** | Lower `d = 23` saturation cliff to `22 ≤ d` in `secp256k1_1d_psat_2e13_exceeds_budget_from_d23` | `1` (Rejected) | Proof fails at `d = 22` (`92,400 ≤ 97,084`) |
| **`M4`** | Strengthen `≤` to strict `<` in `ceilDiv_mul_ge` | `1` (Rejected) | `omega could not prove the goal` (fails when `den ∣ num`) |
| **`M5`** | Inflate hybrid floor `256 → 257` in `secp256k1_broken_at_2326_logical_cats_without_pqc` | `1` (Rejected) | `Tactic 'decide' proved that the proposition ... is false` |

### 2.3 Gate 2b — Blocking Specification & Citation Discrepancy (`FINDING-CAT-LEAN-01` — `FAIL`)

> **Blocking Finding `FINDING-CAT-LEAN-01` (Part 1 — Mis-specified Parametric Formulas & Window Parameters Attributed to Gouzien et al. `arXiv:2302.06639` App. C.10–C.11, Table IV, and `Alice-Bob-SW/anb-estimator`):**
>
> In [`lean/CatQubitCryptanalysisThresholds.lean`](../lean/CatQubitCryptanalysisThresholds.lean) lines `58–102` and [`docs/LEAN4_CAT_QUBIT_CRYPTANALYSIS.md`](LEAN4_CAT_QUBIT_CRYPTANALYSIS.md) lines `47–55`, the producer defines and attributes to **Gouzien et al. (`arXiv:2302.06639`, *Phys. Rev. Lett.* 131, 040602 (2023), App. C.10–C.11 & `Alice-Bob-SW/anb-estimator` Table IV)** the parametric formulas:
> - `ecdlpWindowedQubits (n w_e : Nat) : Nat := 9 * n + 2 * w_e + 10` (instantiated at `w_e = 6` in Theorems 1, 4, 5, and 20);
> - `ecdlpWindowedCx (n w_e w_m : Nat) : Nat := ceilDiv (448 * n * n * n) (w_e + 2 * w_m)` (instantiated at `w_e = 6, w_m = 6` in Theorem 2);
> - `ecdlpWindowedCcx (n w_e w_m : Nat) : Nat := ceilDiv (348 * n * n * n) (w_e + 2 * w_m)` (instantiated at `w_e = 6, w_m = 6` in Theorem 3).
>
> **Direct verification against the primary sources proves that these parametric formulas and `(w_e, w_m) = (6, 6)` parameters do NOT appear in `arXiv:2302.06639` or `Alice-Bob-SW/anb-estimator`:**
> 1. **`arXiv:2302.06639` Appendix C.11 (`article_chat_log.tex` line 1610, p. 22) & `ElieGouzien/elliptic_log_cat/error_correction.py` line 1155:**
>    The published windowed ECDLP logical qubit formula is:
>    $$\mathrm{qubits}(n, w_e) = 9n + w_e + 4$$
>    (not $9n + 2w_e + 10$).
> 2. **`arXiv:2302.06639` Main Text & Appendix C.10 (`article_chat_log.tex` lines 316 & 1588, p. 21) & `Alice-Bob-SW/anb-estimator/examples/elliptic_log.rs` lines 16–19:**
>    The published leading-order windowed ECDLP gate-count formulas divide by the elliptic-curve multiplication window **$w_e$ alone** (the Montgomery integer-multiplication window $w_m$ does not enter the leading-order denominator):
>    $$\mathrm{CX}(n, w_e) = \left\lceil \frac{448\,n^3}{w_e} \right\rceil, \qquad \mathrm{CCX}(n, w_e) = \left\lceil \frac{348\,n^3}{w_e} \right\rceil$$
>    (not $\lceil 448 n^3 / (w_e + 2w_m) \rceil$ or $\lceil 348 n^3 / (w_e + 2w_m) \rceil$).
> 3. **`arXiv:2302.06639` Appendix F, Table IV (`article_chat_log.tex` lines 2272–2279, p. 37) & `Alice-Bob-SW/anb-estimator/tests/paper_examples.rs` lines 30–49:**
>    For $n = 256$, Gouzien et al.'s published window parameters in Table IV are **`w_e = 18, w_m = 6`** (not `w_e = 6, w_m = 6`). Moreover, the sister repository module `SocrateAI-Scientific-QuantumComputing/solvers/cat_minimax/src/anb_compat.rs` (lines `30–35`) already implements the exact upstream formula `9 * bit_size + window_size + 4` and `(448 * bit_size^3).div_ceil(window_size)` at `window_size = 18`.
> 4. **Why the 256-bit constants coincided at `(6, 6)` while failing across all `7 / 7` rows of Gouzien Table IV:**
>    Because $2(6) + 10 = 22 = 18 + 4$ and $6 + 2(6) = 18$, back-fitting `(w_e, w_m) = (6, 6)` reproduced the single 256-bit triple `(2326, 417566265, 324359510)`, but **diverges on every row of Table IV when evaluated at Gouzien et al.'s actual `(n, w_e, w_m)` parameters** — including `(n = 256, w_e = 18, w_m = 6)` itself:

| Gouzien Table IV Row `(n, w_e, w_m)` (`arXiv:2302.06639` p. 37) | Published Table IV Logical Qubits | True App. C.11 `9n + w_e + 4` | Producer `ecdlpWindowedQubits n w_e` (`9n + 2w_e + 10`) | True App. C.10 `CX` (`⌈448n³ / w_e⌉`) | Producer `ecdlpWindowedCx n w_e w_m` (`⌈448n³ / (w_e + 2w_m)⌉`) |
|---|---:|---:|---:|---:|---:|
| `(8, 9, 2)` *(tested in `anb-estimator`)* | **`85`** | `85` | `100` *(+15 error)* | `25,487` | `17,645` *(-30.8% error)* |
| `(16, 11, 4)` *(tested in `anb-estimator`)* | **`159`** | `159` | `176` *(+17 error)* | `166,819` | `96,580` *(-42.1% error)* |
| `(32, 13, 4)` | **`305`** | `305` | `324` *(+19 error)* | `1,129,236` | `699,051` *(-38.1% error)* |
| `(64, 15, 4)` | **`595`** | `595` | `616` *(+21 error)* | `7,829,368` | `5,106,110` *(-34.8% error)* |
| `(128, 17, 5)` | **`1,173`** | `1,173` | `1,196` *(+23 error)* | `55,266,124` | `34,797,189` *(-37.0% error)* |
| **`(256, 18, 6)`** *(tested in `anb-estimator`)* | **`2,326`** | **`2,326`** | **`2,350`** *(+24 error)* | **`417,566,265`** | **`250,539,759`** *(-40.0% error)* |
| `(512, 20, 7)` | **`4,632`** | `4,632` | `4,658` *(+26 error)* | `3,006,477,108` | `1,768,515,946` *(-41.2% error)* |

Under `AGENTS.md` **Tier L** (*exact section/equation verification, never cited from memory*), **Rule 2** (*independent verifier does not copy producer assumptions*), **Rule 4** (*no invented constants or back-fitted formulas*), and **Section 5** (*immediate halt on divergence between independent implementations `anb_compat.rs` vs `CatQubitCryptanalysisThresholds.lean`*), this specification discrepancy blocks promotion until corrected by the producer.

### 2.4 Statement Fidelity of Parts 2, 3, and 4 (`PASS`, with 1 Minor Non-Blocking Doc Note)

- **Part 2 (`DelayedMBU` Phaseup XOR Cancellation, Theorems 9–12):** Faithfully formalizes the multiplicative $(-1)^{t \wedge m} \in \{-1, +1\}$ phase-kickback algebra of delayed $X$-basis uncomputation (`arXiv:2610.37839` App. B / `Alice-Bob-SW/schar-code`), including arbitrary-length list induction (`delayed_mbu_list_xor_sound`) and the `(true, true, true)` OR-merge negative control (`delayed_mbu_buggy_or_unsound`), while explicitly preserving CryptoShield's `HYPOTHETICAL_STRESS_TEST` / `PREPRINT` epistemic boundary on `arXiv:2610.37839`.
- **Part 3 (1D Cat-Repetition Bit-Flip Saturation Cliff, Theorems 13–16):** `rep1dBitFlipFloorScaled d pSatScaled := d * (d - 1) * pSatScaled` accurately represents the per-logical-cycle ($d$ QEC rounds $\times 2(d-1)$ `CX` $\times \frac{1}{2} p_X^{\mathrm{sat}}$) bit-flip saturation floor matching `anb-estimator` and `qiskit_alice_bob_provider.processor.logical_cat`.
  - *Minor non-blocking documentation note (`OBS-CAT-LEAN-01`):* In `arXiv:2302.06639`, the main-text per-QEC-round logical error formula `\ref{eq:epsL_RepCode}` is **Eq. (2)** (`article_chat_log.tex` line 353, after the Weierstrass curve Eq. (1) at line 273), and the $d$-round logical error scaling appears in **Appendix E.1** (`\subsection{Repetition code performance}`, lines 1924–1942), rather than "Eqs. 3–4". Updating the equation pointer to "Eq. (2) & App. E.1" during the `FINDING-CAT-LEAN-01` revision is recommended.
- **Part 4 (Hybrid `ML-KEM-1024 + ECDH` Combiner Floor, Theorems 17–20):** `effectiveClassicalBitsUnderQpu` accurately models the ideal-PRF combiner floor (`Nat.max`), explicitly states that PRF security and Module-LWE hardness are external cryptographic assumptions, and verifies both the standalone-ECC collapse negative control (`ecc_only_collapses_above_qpu_threshold`) and the `≥ 256`-bit hybrid invariance (`hybrid_pqc_combiner_preserves_256bit_floor`).

### 2.5 Gate 3 — Independent Python Numerical & Algebraic Cross-Check & `pytest` Execution

1. **Standalone `T1-Verifier` Python cross-check (`0` imports from producer code):**
   - Verified the exact rational per-operation error budget on `secp256k1` (`w_e = 18`):
     $$\frac{0.333 \times 0.5}{\mathrm{CX} + 4\,\mathrm{CCX}} = \frac{333}{2000 \times 1{,}715{,}004{,}305} = 97{,}084.30440354\dots \times 10^{-15},$$
     confirming the integer-scaled threshold `97,084` (in `10⁻¹⁵` probability units).
   - Verified the sharp 1D saturation cliff at $p_X^{\mathrm{sat}} = 2 \times 10^{-13}$ (`200` in `10⁻¹⁵` units):
     - $d = 21 \implies 21 \times 20 \times 200 = 84{,}000 \le 97{,}084$;
     - $d = 22 \implies 22 \times 21 \times 200 = 92{,}400 \le 97{,}084$;
     - $d = 23 \implies 23 \times 22 \times 200 = 101{,}200 > 97{,}084$ (and strictly exceeding `97,084` for all $d \ge 23$);
     - $p_X^{\mathrm{sat}} = 10^{-14}$ (`10` in `10⁻¹⁵` units) at $d = 19 \implies 19 \times 18 \times 10 = 3{,}420 \le 97{,}084$.
   - Exhaustively verified all `510` Boolean list configurations (`0 ≤ k ≤ 7`, `t ∈ {False, True}`) for `DelayedMBU` XOR cancellation (`delayed_mbu_list_xor_sound`), the `(True, True, True)` buggy-OR negative control (`+1 ≠ -1`), and `210` `(eccBits, pqcBits, qpuQ, reqQ)` hybrid combiner grid configurations.
2. **Producer regression suite replay:**
   - `pytest tests/test_cat_qubit_cryptanalysis_lean.py -v`: **`6 / 6` tests passed in `0.93s`**.

### 2.6 Gate 4 — Lexical & Git Boundary Hygiene (`PASS`)

- **Git workspace boundary:** `git status --short` prior to writing this audit report showed exclusively the 3 new untracked files (`?? docs/LEAN4_CAT_QUBIT_CRYPTANALYSIS.md`, `?? lean/CatQubitCryptanalysisThresholds.lean`, `?? tests/test_cat_qubit_cryptanalysis_lean.py`), with **`0` existing tracked files modified** in `SocrateAI-Scientific-CryptoShield`.
- **Lexical hygiene:** Case-insensitive regex scanning across all 3 produced files (and this verification report) confirmed **`0` occurrences** of any prohibited overclaiming expression defined in `AGENTS.md` §2.

---

## 3. Required Remediation for Re-Audit (`FINDING-CAT-LEAN-01`)

To resolve `FINDING-CAT-LEAN-01` and qualify for `PASS (proposed tier A — awaiting H-TIER)` on re-audit, the producer (`T1-Lean-Prover`) must update the 3 produced files so that Part 1 matches `arXiv:2302.06639` App. C.10–C.11, App. F Table IV, `Alice-Bob-SW/anb-estimator`, and `anb_compat.rs`:

1. **Align definitions in `lean/CatQubitCryptanalysisThresholds.lean` with Gouzien App. C.10–C.11:**
   ```lean
   /-- Gouzien et al. (`arXiv:2302.06639` App. C.11, p. 22) windowed ECDLP logical qubit count:
       `9 * n + w_e + 4` for an `n`-bit prime elliptic curve and EC scalar-multiplication window `w_e`. -/
   def ecdlpWindowedQubits (n w_e : Nat) : Nat :=
     9 * n + w_e + 4

   /-- Gouzien et al. (`arXiv:2302.06639` App. C.10, p. 21) leading-order windowed ECDLP logical `CX` count:
       `⌈448 * n³ / w_e⌉`. -/
   def ecdlpWindowedCx (n w_e : Nat) : Nat :=
     ceilDiv (448 * n * n * n) w_e

   /-- Gouzien et al. (`arXiv:2302.06639` App. C.10, p. 21) leading-order windowed ECDLP logical `CCX` count:
       `⌈348 * n³ / w_e⌉`. -/
   def ecdlpWindowedCcx (n w_e : Nat) : Nat :=
     ceilDiv (348 * n * n * n) w_e
   ```
2. **Instantiate Theorems 1–5 & 20 at the published `w_e = 18` parameter (and optionally lock Table IV anchors `(8, 9) → 85` and `(16, 11) → 159` as in `anb-estimator/tests/paper_examples.rs`):**
   - `ecdlpWindowedQubits 256 18 = 2326`, `ecdlpWindowedCx 256 18 = 417566265`, `ecdlpWindowedCcx 256 18 = 324359510`;
   - For `P-384` (`ecdlpWindowedQubits 384 18 = 3478`) and `P-521` (`ecdlpWindowedQubits 521 18 = 4711`), state explicitly in docstrings/prose that `w_e = 18` evaluates the App. C.11 qubit formula at fixed window `w_e = 18` (and/or include Gouzien Table IV's `n = 512, w_e = 20 → 4632` published anchor);
   - Update `ecdlp_qubits_strict_mono_bits` proof (`9 * n1 + w_e + 4 < 9 * n2 + w_e + 4`) and `secp256k1_broken_at_2326_logical_cats_without_pqc` (`ecdlpWindowedQubits 256 18`), preserving `0` `sorry`, `0` `native_decide`, and `0` `Classical.choice`.
3. **Synchronize [`docs/LEAN4_CAT_QUBIT_CRYPTANALYSIS.md`](LEAN4_CAT_QUBIT_CRYPTANALYSIS.md) (§2.1, §3, plus `OBS-CAT-LEAN-01` Eq. (2) & App. E.1 pointer) and [`tests/test_cat_qubit_cryptanalysis_lean.py`](../tests/test_cat_qubit_cryptanalysis_lean.py) (including Table IV regression checks `(8, 9) → 85`, `(16, 11) → 159`, `(256, 18) → 2326`).**

---

## 4. Pass-2 Independent `T1-Verifier` Re-Audit & Final Verdict

- **Pass-2 Audit Timestamp:** `2026-12-17T07:21Z` (fresh isolated `T1-Verifier` subagent execution, `AGENTS.md` Rule 2)
- **Pass-2 Verdict:** **`PASS (proposed tier A — awaiting H-TIER)`**
- **Pass-1 Finding Resolution Status:**
  - **`FINDING-CAT-LEAN-01` (Blocking in Pass 1):** **RESOLVED** — all three parametric definitions (`ecdlpWindowedQubits`, `ecdlpWindowedCx`, `ecdlpWindowedCcx`), all `24` public theorems, documentation (§2.1 & §3), and `pytest` regression checks now match Gouzien et al. (`arXiv:2302.06639` App. C.10–C.11 & App. F Table IV) and `Alice-Bob-SW/anb-estimator` (`anb_compat.rs`) across all `7 / 7` published Table IV rows.
  - **`OBS-CAT-LEAN-01` (Non-Blocking Doc Note in Pass 1):** **RESOLVED** — equation and appendix pointers updated from `"Eqs. 3–4"` to `"Eq. (2) & App. E.1"` in both [`lean/CatQubitCryptanalysisThresholds.lean`](../lean/CatQubitCryptanalysisThresholds.lean) (lines `37`, `219`) and [`docs/LEAN4_CAT_QUBIT_CRYPTANALYSIS.md`](LEAN4_CAT_QUBIT_CRYPTANALYSIS.md) (lines `27`, `74`).

### 4.1 Pass-2 Executive Summary Across All Verification Gates

| Pass-2 Gate | Independent Check Executed | Pass-2 Result | Verdict |
|---|---|---|---|
| **1. Kernel Replay & Constructive `Lean.collectAxioms` Walk** | Replayed `lean/CatQubitCryptanalysisThresholds.lean` on `/home/antigravity/.elan/bin/lean` (`v4.36.0`, commit `611c117bfaf7`) and `v4.34.1` (`rc = 0`, empty `stderr`, `0` warnings) + standalone `Lean.collectAxioms` metaprogram (producer `#print axioms` lines `317–340` stripped) over all `51` module constants (`49` public + `2` `_private` constants across `12` `def`s, `2` `private theorem`s, `24` public `theorem`s) | `0` `sorry`/`sorryAx`, `0` `admit`, `0` `native_decide`/`Lean.ofReduceBool`/`Lean.trustCompiler`, `0` custom `axiom`/`opaque`/`unsafe`, **`0` `Classical.choice`** (`21/24` public + `2/2` private theorems `[]`; `1/24` `[propext]`; `2/24` `[propext, Quot.sound]`) | **PASS** |
| **2a. Counterfactual Kernel Mutations (`/tmp`)** | Compiled `3` fresh counterfactual mutations in `/tmp` (`85 → 86` in `gouzien_table_iv_n8_we9`, `2326 → 2325` in `secp256k1_gouzien_qubits_exact`, `xor m1 m2 → (m1 \|\| m2)` in `delayedMbuMergedXor`) and unlinked all `/tmp` files | **`3 / 3` counterfactual mutations rejected** by the Lean 4.36.0 kernel (`rc = 1`) | **PASS** |
| **2b. Primary-Source Fidelity (`FINDING-CAT-LEAN-01` & `OBS-CAT-LEAN-01`)** | Cross-checked against freshly fetched `arXiv:2302.06639` e-print TeX (`article_chat_log.tex` lines `316`, `1588`, `1610`, `1883–1942`, `2273–2279`) and `anb_compat.rs` lines `30–35`; evaluated producer's Lean definitions via `by decide` in Lean 4.36.0 AND standalone Python across all `7 / 7` Table IV rows | Exact match on all `7 / 7` Table IV rows `(8,9)→85`, `(16,11)→159`, `(32,13)→305`, `(64,15)→595`, `(128,17)→1173`, `(256,18)→2326`, `(512,20)→4632` (plus exact `CX` and `CCX` on all `7` rows); fixed-window `w_e = 18` clearly stated for `P-384` (`3478`) & `P-521` (`4711`); `OBS-CAT-LEAN-01` resolved | **PASS** |
| **3. Independent Python Cross-Check & `pytest` / `unittest` Replay** | Standalone verifier Python script (`0` producer imports; exact `Fraction`/`Decimal` + `1,022` `DelayedMBU` Boolean chains `0 ≤ k ≤ 8`) + `qc_venv/bin/python -m pytest tests/test_cat_qubit_cryptanalysis_lean.py -v` + stdlib `python3 -m unittest` | `pytest` **`6 / 6` passed in `1.56s`**; stdlib `unittest` **`6 / 6` OK in `0.89s`**; all internal & literature numbers agree bit-for-bit | **PASS** |
| **4. Producer Read-Only SHA-256, `/tmp` Cleanup & Lexical/Git Hygiene** | Pre/post SHA-256 check on all 3 producer files, `/tmp` directory check, `git status --short`, and case-insensitive regex scan across all 4 files (`CatQubitCryptanalysisThresholds.lean`, `LEAN4_CAT_QUBIT_CRYPTANALYSIS.md`, `test_cat_qubit_cryptanalysis_lean.py`, and this report) | `0` bytes modified on all 3 producer files; `0` tracked repo files modified; `0` leftover `/tmp` files; `0` prohibited phrases across all 4 files | **PASS** |

### 4.2 Detailed Pass-2 Verification Evidence

#### 1. Kernel Replay & Constructive Axiom Verification across All `24` Public Theorems
- Direct replay of `/home/antigravity/.elan/bin/lean lean/CatQubitCryptanalysisThresholds.lean` (`Lean 4.36.0`, commit `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`) and `elan run leanprover/lean4:v4.34.1 lean lean/CatQubitCryptanalysisThresholds.lean` succeeded with **exit code `0`**, empty `stderr`, and `0` warnings.
- Static comment-stripped scan of `lean/CatQubitCryptanalysisThresholds.lean` confirmed `12` `def`s, `2` `private theorem`s (`ite_of_true`, `ite_of_false`), `24` public `theorem`s (`38` declarations total, up from `34` in Pass 1 due to the `4` added Table IV anchor theorems `gouzien_table_iv_n8_we9`, `gouzien_table_iv_n16_we11`, `gouzien_table_iv_n128_we17`, `gouzien_table_iv_n512_we20`), and `0` occurrences of `sorry`, `admit`, `native_decide`, `axiom`, `opaque`, `unsafe`, `partial`, `extern`, or `implemented_by`.
- Independent `Lean.collectAxioms` `Environment` walk (after stripping lines `315–341` so producer `#print axioms` statements could not mask anything) inspected all `51` module constants (`49` public constants + `2` `_private` theorem constants):
  - **`21 / 24` public theorems** (Theorems `1–10`, `13–22`, `24`), **`2 / 2` private theorems** (`ite_of_true`, `ite_of_false`), and **`4 / 4` compiler-generated equational lemmas** (`delayedMbuListKicks.eq_1/2`, `xorList.eq_1/2`) do not depend on any axioms (`[]`).
  - **`1 / 24` public theorem** (`hybrid_pqc_combiner_preserves_256bit_floor`, Theorem `23`) depends solely on `[propext]`.
  - **`2 / 24` public theorems** (`ceilDiv_mul_ge` and `ceilDiv_mul_lt_add_den`, Theorems `11–12`) depend solely on `[propext, Quot.sound]`.
  - **`Classical.choice`, `sorryAx`, `Lean.ofReduceBool`, and `Lean.trustCompiler` have `0` occurrences across all `51` constants.**

#### 2. Resolution of `FINDING-CAT-LEAN-01` & `OBS-CAT-LEAN-01` Against `arXiv:2302.06639` Primary TeX Source
- In [`lean/CatQubitCryptanalysisThresholds.lean`](../lean/CatQubitCryptanalysisThresholds.lean) lines `65–76`, the definitions now read:
  - `def ecdlpWindowedQubits (n w_e : Nat) : Nat := 9 * n + w_e + 4` (matching `arXiv:2302.06639` App. C.11 `article_chat_log.tex` line `1610` and `anb_compat.rs` line `31`);
  - `def ecdlpWindowedCx (n w_e : Nat) : Nat := ceilDiv (448 * n * n * n) w_e` (matching `arXiv:2302.06639` main text line `316` & App. C.10 line `1588`, and `anb_compat.rs` line `32`);
  - `def ecdlpWindowedCcx (n w_e : Nat) : Nat := ceilDiv (348 * n * n * n) w_e` (matching `arXiv:2302.06639` main text line `316` & App. C.10 line `1588`, and `anb_compat.rs` line `33`).
- Both an independent Python cross-check (`fractions.Fraction` + `math.ceil`) and an independent Lean 4.36.0 kernel harness (`example : ... := by decide` against the producer's `SocrateCrypto.CatQubitThresholds` definitions) verified exact agreement across **all `7 / 7` published rows** of Gouzien Table IV (`article_chat_log.tex` lines `2273–2279`):

| Gouzien Table IV Row `(n, w_e, w_m)` (`arXiv:2302.06639` App. F, `article_chat_log.tex` ll. `2273–2279`) | Published Table IV Logical Qubits | Pass-2 `ecdlpWindowedQubits n w_e` (`9n + w_e + 4`) | Pass-2 `ecdlpWindowedCx n w_e` (`⌈448n³ / w_e⌉`) | Pass-2 `ecdlpWindowedCcx n w_e` (`⌈348n³ / w_e⌉`) | Locked in Producer Artifacts |
|---|---:|---:|---:|---:|---|
| `(8, 9, 2)` | **`85`** | **`85`** | `25,487` | `19,798` | Lean Thm 6 (`gouzien_table_iv_n8_we9`), doc §2.1, `pytest` |
| `(16, 11, 4)` | **`159`** | **`159`** | `166,819` | `129,583` | Lean Thm 7 (`gouzien_table_iv_n16_we11`), doc §2.1, `pytest` |
| `(32, 13, 4)` | **`305`** | **`305`** | `1,129,236` | `877,175` | Doc §2.1, `pytest` (`GOUZIEN_TABLE_IV_ROWS`), verifier Lean `decide` |
| `(64, 15, 4)` | **`595`** | **`595`** | `7,829,368` | `6,081,741` | Doc §2.1, `pytest` (`GOUZIEN_TABLE_IV_ROWS`), verifier Lean `decide` |
| `(128, 17, 5)` | **`1,173`** | **`1,173`** | `55,266,124` | `42,929,936` | Lean Thm 8 (`gouzien_table_iv_n128_we17`), doc §2.1, `pytest` |
| **`(256, 18, 6)`** | **`2,326`** | **`2,326`** | **`417,566,265`** | **`324,359,510`** | Lean Thms 1–3 & 24, doc §2.1, `pytest` |
| `(512, 20, 7)` | **`4,632`** | **`4,632`** | `3,006,477,108` | `2,335,388,468` | Lean Thm 9 (`gouzien_table_iv_n512_we20`), doc §2.1, `pytest` |

  *(Note on row 3 `(n = 32, w_e = 13)`: `arXiv:2302.06639` `article_chat_log.tex` line `2275` publishes `305` logical qubits, matching $9 \times 32 + 13 + 4 = 288 + 17 = 305$, [`docs/LEAN4_CAT_QUBIT_CRYPTANALYSIS.md`](LEAN4_CAT_QUBIT_CRYPTANALYSIS.md) line `55`, and [`tests/test_cat_qubit_cryptanalysis_lean.py`](../tests/test_cat_qubit_cryptanalysis_lean.py) line `67`.)*
- For `P-384` (`ecdlpWindowedQubits 384 18 = 3478`, Theorem 4) and `P-521` (`ecdlpWindowedQubits 521 18 = 4711`, Theorem 5), both [`lean/CatQubitCryptanalysisThresholds.lean`](../lean/CatQubitCryptanalysisThresholds.lean) (lines `23–24`, `96–106`) and [`docs/LEAN4_CAT_QUBIT_CRYPTANALYSIS.md`](LEAN4_CAT_QUBIT_CRYPTANALYSIS.md) (lines `60–62`) explicitly state that these evaluate Gouzien App. C.11's `9n + w_e + 4` formula at fixed window `w_e = 18`.
- **`OBS-CAT-LEAN-01` resolution:** Both [`lean/CatQubitCryptanalysisThresholds.lean`](../lean/CatQubitCryptanalysisThresholds.lean) (lines `37`, `219`) and [`docs/LEAN4_CAT_QUBIT_CRYPTANALYSIS.md`](LEAN4_CAT_QUBIT_CRYPTANALYSIS.md) (lines `27`, `74`) now cite `arXiv:2302.06639` `Eq. (2) & App. E.1` (replacing `"Eqs. 3–4"`, which had no counterpart in the paper; in `article_chat_log.tex` this formula carries `\label{eq:epsL_RepCode}` at line `353` and `\label{appendix:code:memory}` in Appendix E lines `1883–1942`).

#### 3. Pass-2 Counterfactual Mutations in `/tmp` (`3 / 3` Rejected by Lean 4.36.0 Kernel)

| Pass-2 Mutation ID | Counterfactual Perturbation Compiled in `/tmp` | Kernel Exit Code | Kernel Rejection Diagnostic |
|---|---|---:|---|
| **`M1-Pass2`** | Mutate `85 → 86` in `gouzien_table_iv_n8_we9` (`ecdlpWindowedQubits 8 9 = 86`) | `1` (Rejected) | `line 112:2: error: Tactic 'decide' proved that the proposition ... is false` |
| **`M2-Pass2`** | Mutate `2326 → 2325` in `secp256k1_gouzien_qubits_exact` (`ecdlpWindowedQubits 256 18 = 2325`) | `1` (Rejected) | `line 82:2: error: Tactic 'decide' proved that the proposition ... is false` |
| **`M3-Pass2`** | Mutate `xor m1 m2 → (m1 \|\| m2)` in `delayedMbuMergedXor` | `1` (Rejected) | `line 197:40: error: Tactic 'decide' proved that the proposition ... is false` (in `delayed_mbu_merged_xor_sound`) |

All temporary `/tmp/pass2_*.lean` files were immediately unlinked via `Path.unlink()` upon completion.

#### 4. Regression Suite Replay, Git Boundary & Lexical Hygiene
- **`pytest` replay (`qc_venv`):** `/home/antigravity/.gemini/jetski/brain/v1/default/jetski_remote_agents_3p_devbox/699a246b-0081-4e91-a444-5e940da4e0c4/scratch/qc_venv/bin/python -m pytest tests/test_cat_qubit_cryptanalysis_lean.py -v` → **`6 / 6` passed in `1.56s`**.
- **Stdlib `unittest` replay:** `python3 -m unittest tests/test_cat_qubit_cryptanalysis_lean.py -v` → **`6 / 6` OK in `0.891s`**.
- **Producer file immutability & git workspace boundary:** Pre- and post-audit `sha256sum` checks match identically across all 3 producer files (`0` bytes modified by verifier); `git status --short` shows `0` tracked files modified (`??` only on the 4 untracked Lean/doc/test/verification files), and no `git commit` or `git push` was executed.
- **Lexical hygiene across all 4 files:** Case-insensitive regex scanning across `lean/CatQubitCryptanalysisThresholds.lean`, `docs/LEAN4_CAT_QUBIT_CRYPTANALYSIS.md`, `tests/test_cat_qubit_cryptanalysis_lean.py`, and `docs/VERIFICATION_CAT_QUBIT_CRYPTANALYSIS_LEAN.md` confirmed **`0` occurrences** of prohibited expressions (`AGENTS.md` §2).

### 4.3 Final Pass-2 Gate Disposition

**`PASS (proposed tier A — awaiting H-TIER)`** — Constructive Lean 4 proofs (`24` public theorems depending solely on subsets of `{propext, Quot.sound}`, with `0` `sorryAx`, `0` `Lean.ofReduceBool`, `0` custom `axiom`, and `0` `Classical.choice`), literature provenance (`arXiv:2302.06639` App. C.10–C.11, Eq. (2) / App. E, App. F Table IV; `arXiv:2610.37839` App. B tagged `HYPOTHETICAL_STRESS_TEST` / `PREPRINT`), counterfactual anti-vacuity checks, and independent Python regression tests all pass independent `T1-Verifier` re-audit. Promotion to final Tier A awaits human review (`H-TIER`).

