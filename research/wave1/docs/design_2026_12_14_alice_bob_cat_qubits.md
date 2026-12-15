# Design & Epistemic Assessment — Integrating Alice & Bob Cat-Qubit Resource Estimates (`arXiv:2610.37839` / `ePrint 2026/2665`)

**Date:** 2026-12-14  
**Status:** Design & unsigned threat-feed proposal only (sealed `feeds/cryptoshield_threat_feed_v1.json` untouched pending offline ECDSA-P384 signing with `socrateai-feed-p384-2026`).  
**Cross-stream reference:** `xaviercallens/SocrateAI-Scientific-QuantumComputing` (QC Stream 2 — W1/W4).

---

## 1. Summary of Primary Sources (Verified 2026-12-14)

1. **Pappalardo et al. (Alice & Bob, Inria, Univ. Paris-Saclay, Univ. Edinburgh)**, *Shor's algorithm compiled on cat qubits: 22 593 qubits for RSA-2048 in 3.14 days*, `arXiv:2610.37839` v2 (19 Nov 2026) / `IACR ePrint 2026/2665`, companion code `Alice-Bob-SW/schar-code`:
   - **Baseline hardware assumptions (optimistic, unrefereed preprint):**
     - Error-correction cycle time: $1\,\mu\text{s}$; decoder reaction time: $10\,\mu\text{s}$ (no real-time decoder designed in the paper).
     - Circuit-level phase-flip error probability: $p_Z = 5 \times 10^{-4}$ per operation.
     - Circuit-level bit-flip error probability: $p_X \approx 0$ (authors equate this to a physical bit-flip lifetime $T_X \approx 100\text{ years}$ per cat qubit).
   - **Reported footprints under baseline assumptions:**
     - **RSA-2048 (LDPC-cat, balanced, full physical compilation):** **22,593 cat qubits** in **3.14 days** (space-efficient: 21,188 qubits / 8.08 days; time-efficient: 610,530 qubits / 1.25 hours; repetition-cat without LDPC: 49,649 qubits / 2.67 days).
     - **ECDLP-256 (`secp256k1`, derived upper bound from RSA subroutines):** **29,588 cat qubits** in **61.8 minutes** (space-efficient: 28,183 qubits / 146 minutes).
     - **FFDLP-512 (intermediate benchmark):** **6,656 cat qubits** in **21.2 minutes**.
   - **Relaxed bit-flip regime (outer Elevator code concatenation, `arXiv:2601.10786`):**
     - Relaxing bit-flip lifetime to $T_X \approx 1.3\text{ hours}$ raises the RSA-2048 estimate to **~45,000 cat qubits** ($\ge 3.14\text{ days}$).
     - **Explicit author caveat:** Elevator codes have been simulated only as a quantum memory; no complete logical gate set or LDPC-Elevator layout has been designed yet, and the 44,850 figure is scaled from the $+99\%$ repetition-cat estimate.
2. **Companion chemistry benchmark (context only):** Kroell et al., `arXiv:2610.37840` (announced 14 Dec 2026) reports **6,808 cat qubits** (23.6 h) for FeMoco-54 at $p_X \approx 0$, rising to **~12,100 qubits** at $p_X = 10^{-11}$ with Elevator codes — confirming the same $\sim 1.8\text{–}2.0\times$ sensitivity cliff to finite bit-flip floors.

---

## 2. Epistemic Classification Under the CryptoShield Contract

Per [`AGENTS.md`](../../../AGENTS.md) and [`src/socrate_crypto/threat_feed.py`](../../../src/socrate_crypto/threat_feed.py), this advisory MUST be tagged **`HYPOTHETICAL_STRESS_TEST`** (matching existing preprint-watch entry `CS-AI-2026-011` for `IACR ePrint 2026/1916`), **never** `VERIFIED_MATH` or `PEER_REVIEWED`, for four concrete reasons:

1. **Unrefereed preprint:** `arXiv:2610.37839` / `ePrint 2026/2665` has not completed peer review.
2. **Hardware-assumption gap (~8 orders of magnitude on controlled $T_X$):** longest published bit-flip lifetimes under active quantum control are 15–22 s (preliminary Helium 2 *idle* measurements reach 44 min–4.2 h without full two-qubit gate control), vs $T_X \approx 100\text{ yr}$ assumed for the 22,593-qubit headline figure. Largest cat-qubit error-correction demonstrator reported under PROQCIMA Phase 1 (Oct 2026) has 12 qubits and is not yet below threshold.
3. **Unverified phase correctness in `schar-code` (`delayed_mbu`):** the companion Qualtran repository explicitly notes that classical simulation does not verify phase correctness of the merged `Phaseup` placeholders (formal Lean 4 verification is planned in `SocrateAI-Scientific-QuantumComputing` QC2-W4).
4. **No change to active classical cryptanalysis or regulatory deadlines:** RSA-2048 and `secp256k1` remain unbroken on existing machines; this watch reinforces the long-term HNDL / PQC migration direction (`RFC 10024`, `NSA PP-26-4956`, `NIST IR 8547`, `BIP-360`) without claiming an imminent CRQC break.

---

## 3. Proposed Feed Entry (`CS-AI-2026-013`)

A complete, schema-validated unsigned draft feed is staged at:
- [`feeds/proposals/2026-12-14_alice_bob_cat_qubits_feed_v1_draft.json`](../../../feeds/proposals/2026-12-14_alice_bob_cat_qubits_feed_v1_draft.json)

Key fields:
- **`id`:** `CS-AI-2026-013`
- **`sequence_number`:** `2026121401` (strictly greater than current `2026120902`)
- **`category`:** `AI_MATH_DISCOVERY`
- **`epistemic_tier`:** `HYPOTHETICAL_STRESS_TEST`
- **`severity`:** `HIGH`
- **`plan_b_workstream`:** `B5` (covers both `RSA-2048` and `secp256k1` on-chain exposure, correlating with `B1` TLS/WebPKI HNDL guidance)
- **`affected_standards`:** `["RSA-2048", "secp256k1"]` (verified canonical names in `standard_matcher.py`)

---

## 4. Future Design Hook for `quantum_models.py` (Not Implemented Here)

In a follow-up implementation PR (after human sign-off), `src/socrate_crypto/quantum_models.py` can add an **explicitly isolated architectural-sensitivity scenario** (`cat_qubit_biased_noise_preprint_watch`) alongside the existing surface-code anchors (`Gidney 2025 arXiv:2505.15917` <1M qubits RSA-2048; `Google QAI arXiv:2603.28846` ~480k qubits `secp256k1`):
- Always report **both** operating points side-by-side: optimistic ($T_X \approx 100\text{ yr}$ → 22,593 RSA-2048 / 29,588 `secp256k1`) and relaxed Elevator ($T_X \approx 1.3\text{ h}$ → ~45,000 RSA-2048).
- Keep the default CryptoShield risk score anchored exclusively to `PEER_REVIEWED` / `OFFICIAL_POLICY` tiers so unrefereed hardware projections never distort fail-closed production policies.

---

## 5. Offline Signing & Promotion Procedure (Owner Action Required)

Because `feeds/cryptoshield_threat_feed_v1.json` is verified fail-closed against `PINNED_FEED_PUBKEY_PEM` (`socrateai-feed-p384-2026`), promotion of the draft requires the owner's offline ECDSA P-384 signing key:

```bash
# 1. Inspect and validate draft schema + canonical SHA-256 locally
PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed \
  --feed feeds/proposals/2026-12-14_alice_bob_cat_qubits_feed_v1_draft.json \
  --verify

# 2. Sign offline with the pinned ECDSA-P384 private key (`socrateai-feed-p384-2026`)
#    using `socrate_crypto.threat_feed.seal_threat_feed(draft, private_key_pem=...)`,
#    promote to feeds/cryptoshield_threat_feed_v1.json, then verify fail-closed:
PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed --verify --require-signed
```
