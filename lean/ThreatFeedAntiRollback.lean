/-!
# Constructive Lean 4.36.0 Proof: Threat-Intel Feed Anti-Rollback, Anti-Replay & Domain Separation

Proves fail-closed monotonic sequence enforcement, anti-rollback / anti-replay rejection,
stale-epoch rejection, invalid-signature rejection, domain-separated envelope non-collision,
and multi-update chain monotonicity for `socrate_crypto.threat_feed`.

Strictly constructive: ZERO `sorryAx`, ZERO `Classical.choice`, ZERO custom axioms.
-/

namespace ThreatFeedAntiRollback

/-- Trusted pinned state of the local CryptoShield threat-intelligence feed. -/
structure FeedState where
  seq   : Nat
  epoch : Nat
deriving DecidableEq, Repr

/-- Incoming signed threat-feed update envelope. -/
structure FeedEnvelope where
  domainTag : Nat
  seq       : Nat
  epoch     : Nat
  sigValid  : Bool
  digestOk  : Bool
deriving DecidableEq, Repr

/-- Fail-closed predicate governing acceptance of a feed update. -/
def acceptUpdate (st : FeedState) (env : FeedEnvelope) : Bool :=
  env.sigValid && env.digestOk && decide (st.seq < env.seq) && decide (st.epoch <= env.epoch)

/-- State transition function: updates `(seq, epoch)` iff `acceptUpdate` holds. -/
def applyUpdate (st : FeedState) (env : FeedEnvelope) : FeedState :=
  if acceptUpdate st env then
    { seq := env.seq, epoch := env.epoch }
  else
    st

/-- Apply a chronological list of threat-feed envelopes left-to-right. -/
def applyChain : FeedState -> List FeedEnvelope -> FeedState
  | st, [] => st
  | st, e :: es => applyChain (applyUpdate st e) es

/-- 1. Any invalid cryptographic signature is strictly rejected (fail-closed). -/
theorem invalid_sig_rejected (st : FeedState) (env : FeedEnvelope)
    (h : env.sigValid = false) :
    acceptUpdate st env = false := by
  simp [acceptUpdate, h]

/-- 2. Any digest mismatch is strictly rejected (fail-closed). -/
theorem digest_mismatch_rejected (st : FeedState) (env : FeedEnvelope)
    (h : env.digestOk = false) :
    acceptUpdate st env = false := by
  simp [acceptUpdate, h]

/-- 3. Rollback or replay (`env.seq <= st.seq`) is strictly rejected. -/
theorem rollback_or_replay_rejected (st : FeedState) (env : FeedEnvelope)
    (h : env.seq <= st.seq) :
    acceptUpdate st env = false := by
  have hnot : ¬ (st.seq < env.seq) := Nat.not_lt.mpr h
  simp [acceptUpdate, hnot]

/-- 4. Stale epoch downgrade (`env.epoch < st.epoch`) is strictly rejected. -/
theorem stale_epoch_rejected (st : FeedState) (env : FeedEnvelope)
    (h : env.epoch < st.epoch) :
    acceptUpdate st env = false := by
  have hnot : ¬ (st.epoch <= env.epoch) := Nat.not_le.mpr h
  simp [acceptUpdate, hnot]

/-- 5. Every accepted update strictly advances the sequence counter. -/
theorem accepted_strictly_advances_seq (st : FeedState) (env : FeedEnvelope)
    (h : acceptUpdate st env = true) :
    st.seq < env.seq := by
  simp only [acceptUpdate, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.1.2

/-- 6. Every accepted update preserves monotonic non-decreasing epoch. -/
theorem accepted_epoch_monotone (st : FeedState) (env : FeedEnvelope)
    (h : acceptUpdate st env = true) :
    st.epoch <= env.epoch := by
  simp only [acceptUpdate, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.2

/-- 7. Single-step transition is always sequence- and epoch-monotone. -/
theorem applyUpdate_monotone (st : FeedState) (env : FeedEnvelope) :
    st.seq <= (applyUpdate st env).seq ∧ st.epoch <= (applyUpdate st env).epoch := by
  unfold applyUpdate
  cases h : acceptUpdate st env
  · exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  · exact ⟨Nat.le_of_lt (accepted_strictly_advances_seq st env h),
           accepted_epoch_monotone st env h⟩

/-- 8. Multi-step feed chain induction: arbitrary update streams can never roll back state. -/
theorem applyChain_monotone (es : List FeedEnvelope) (st : FeedState) :
    st.seq <= (applyChain st es).seq ∧ st.epoch <= (applyChain st es).epoch := by
  induction es generalizing st with
  | nil =>
      exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  | cons e rest ih =>
      have hstep := applyUpdate_monotone st e
      have hrest := ih (applyUpdate st e)
      exact ⟨Nat.le_trans hstep.1 hrest.1, Nat.le_trans hstep.2 hrest.2⟩

/-- 9. Distinct domain tags produce distinct canonical `(domainTag, seq, epoch)` binding tuples. -/
theorem domain_separation_injective (d1 d2 s1 s2 e1 e2 : Nat)
    (hne : d1 ≠ d2) :
    (d1, s1, e1) ≠ (d2, s2, e2) := by
  intro heq
  injection heq with hd _
  exact hne hd

#print axioms invalid_sig_rejected
#print axioms digest_mismatch_rejected
#print axioms rollback_or_replay_rejected
#print axioms stale_epoch_rejected
#print axioms accepted_strictly_advances_seq
#print axioms accepted_epoch_monotone
#print axioms applyUpdate_monotone
#print axioms applyChain_monotone
#print axioms domain_separation_injective

end ThreatFeedAntiRollback
