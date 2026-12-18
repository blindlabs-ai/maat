/-
  MaatPlatonicShape.lean -- Init-Only Formal Rule-Compression & Weakly Commutative Circuit Proof
  Zero external dependencies, 100% constructive Init-only proofs, 100% 7-bit ASCII.

  Core Thesis (Dilution Audit / Platonic Shape Compression):
    1. All 28+ Maat rules (MAAT-01 .. MAAT-28e, 32 sub-rules) collapse without loss of
       coverage into ONE single non-negative defect functional Phi(M) : Nat decomposed
       along three orthogonal projections (Carrier, Flow, Auth) of one conserved signal shape.
    2. Exact additive homomorphism Phi(M1 ++ M2) = Phi(M1) + Phi(M2) rules out compounding
       signal dilution or sign-cancellation across arbitrarily deep cross-app compositions.
    3. Explicit subspace coverage theorem proves Phi(M) = 0 implies every legacy rule
       MAAT-01..MAAT-28e simultaneously, plus paired counterfactual knockouts prove
       non-degeneracy (truncation, hidden feedback sink, silent HTTP swallow, key vacuum).
    4. Non-commutative multi-actor circuit theorem: raw asynchronous UI/API mutations are
       provably non-commutative, whereas lifting onto the monotonic-epoch quotient yields
       exact order-invariant convergence, idempotent replay stability, and post-termination
       immutability across arbitrary trace lengths.
-/

namespace MaatPlatonicShape

/-- Orthogonal 3-axis projection of the single conserved Maat shape. -/
inductive ShapeAxis where
  | carrier
  | flow
  | auth
  deriving DecidableEq, Repr

/-- Complete enumeration of all 32 concrete Maat rule IDs (MAAT-01 .. MAAT-28e). -/
inductive LegacyRule where
  | maat01 | maat02 | maat03 | maat04 | maat05 | maat06 | maat07 | maat08
  | maat09 | maat10 | maat11 | maat12 | maat13 | maat14 | maat15 | maat16
  | maat17 | maat18 | maat19 | maat20 | maat21 | maat22 | maat23 | maat24
  | maat25 | maat26 | maat27
  | maat28a | maat28b | maat28c | maat28d | maat28e
  | maat29
  | maat30 | maat30a | maat30b | maat30c | maat30d | maat30e
  deriving DecidableEq, Repr

/-- Exact canonical projection mapping every legacy rule ID to its Platonic axis. -/
def ruleAxis : LegacyRule -> ShapeAxis
  | .maat01  => .carrier
  | .maat02  => .carrier
  | .maat03  => .carrier
  | .maat04  => .flow
  | .maat05  => .flow
  | .maat06  => .carrier
  | .maat07  => .carrier
  | .maat08  => .auth
  | .maat09  => .carrier
  | .maat10  => .carrier
  | .maat11  => .flow
  | .maat12  => .flow
  | .maat13  => .auth
  | .maat14  => .carrier
  | .maat15  => .flow
  | .maat16  => .auth
  | .maat17  => .auth
  | .maat18  => .flow
  | .maat19  => .carrier
  | .maat20  => .auth
  | .maat21  => .flow
  | .maat22  => .auth
  | .maat23  => .auth
  | .maat24  => .flow
  | .maat25  => .auth
  | .maat26  => .carrier
  | .maat27  => .flow
  | .maat28a => .carrier
  | .maat28b => .flow
  | .maat28c => .flow
  | .maat28d => .auth
  | .maat28e => .flow
  | .maat29  => .flow
  | .maat30  => .flow
  | .maat30a => .carrier
  | .maat30b => .flow
  | .maat30c => .flow
  | .maat30d => .flow
  | .maat30e => .auth

/--
  A single typed signal-transport edge in the UI/API/Storage manifold.
  Every field encodes a concrete measurable defect or boundary quantity in Nat (0 = exact).
-/
structure TransportEdge where
  -- Axis 1: Carrier & Capacity Conservation
  domSinkDefect      : Nat  -- MAAT-01: unsafe HTML/eval sink count
  parseBudgetDefect  : Nat  -- MAAT-02, MAAT-03: unbounded parse / syntax error count
  jargonDefect       : Nat  -- MAAT-06: technical jargon leaks into visible copy
  nonAsciiDefect     : Nat  -- MAAT-07: non-7-bit-ASCII bytes
  bundleOverBudget   : Nat  -- MAAT-09: bytes over feather ceiling
  cspBoundaryDefect  : Nat  -- MAAT-10, MAAT-14: missing CSP/headers or external origin
  floatMoneyDefect   : Nat  -- MAAT-19, MAAT-26: non-integer currency / rounding drift
  srcTokenMaxLen     : Nat  -- MAAT-28a: emitted token max length
  dstInputMaxLen     : Nat  -- MAAT-28a: HTML input maxlength (0 = unbounded)
  -- Axis 2: Reachability, Visibility & Ownership Conservation
  unwiredCtrlDefect  : Nat  -- MAAT-04: HTML controls without handler
  routeDriftDefect   : Nat  -- MAAT-05, MAAT-21: frontend/server route or wire drift
  layoutA11yDefect   : Nat  -- MAAT-11, MAAT-15, MAAT-18, MAAT-24, MAAT-27: overlap/contrast/a11y
  frame1AwaitDefect  : Nat  -- MAAT-12: async await before synchronous first paint
  unconsumedEmit     : Nat  -- MAAT-28b: producer token/anchor unaccepted by consumer
  splitWriterDefect  : Nat  -- MAAT-28c: >= 2 non-commutative DOM writers on same container
  visDeltaHidden     : Nat  -- MAAT-28e: |H(sink) \ H(btn)| hidden scope mismatch
  visDeltaDetails    : Nat  -- MAAT-28e: |D(sink) \ D(btn)| collapsed <details> mismatch
  -- Axis 3: Authority, Non-Interference & Causal Monotonicity
  selfImmuneDefect   : Nat  -- MAAT-08, MAAT-13, MAAT-16: verifier / surface self-parity drift
  capBridgeDefect    : Nat  -- MAAT-17: missing cap/seq/disclosure or unscrubbed #cap
  lifecycleDefect    : Nat  -- MAAT-20, MAAT-22: mutation succeeds after revoke/terminate
  authReqLevel       : Nat  -- MAAT-23: required authority level for mutation
  authHeldLevel      : Nat  -- MAAT-23: verified authority level before mutation
  secretTaintDefect  : Nat  -- MAAT-23: PII/secret leaked in URL query or audit log
  raceLockDefect     : Nat  -- MAAT-25: missing in-flight lock / idempotency / catch
  swallowErrDefect   : Nat  -- MAAT-28d: silent non-2xx HTTP swallow or missing .close()
  deriving DecidableEq, Repr

/-- Exact truncation deficit when a bounded input slot is narrower than the token it accepts. -/
def capacityDeficit (srcMax dstMax : Nat) : Nat :=
  if dstMax = 0 then 0 else srcMax - dstMax

/-- Exact authority deficit when held capability is strictly below required capability. -/
def authDeficit (req held : Nat) : Nat :=
  req - held

/-- Projection 1: Carrier & Capacity boundary defect norm on one edge. -/
def carrierDefect (e : TransportEdge) : Nat :=
  e.domSinkDefect +
  e.parseBudgetDefect +
  e.jargonDefect +
  e.nonAsciiDefect +
  e.bundleOverBudget +
  e.cspBoundaryDefect +
  e.floatMoneyDefect +
  capacityDeficit e.srcTokenMaxLen e.dstInputMaxLen

/-- Projection 2: Reachability, Visibility & Ownership defect norm on one edge. -/
def flowDefect (e : TransportEdge) : Nat :=
  e.unwiredCtrlDefect +
  e.routeDriftDefect +
  e.layoutA11yDefect +
  e.frame1AwaitDefect +
  e.unconsumedEmit +
  e.splitWriterDefect +
  e.visDeltaHidden +
  e.visDeltaDetails

/-- Projection 3: Authority, Non-Interference & Causal Monotonicity defect norm on one edge. -/
def authDefect (e : TransportEdge) : Nat :=
  e.selfImmuneDefect +
  e.capBridgeDefect +
  e.lifecycleDefect +
  authDeficit e.authReqLevel e.authHeldLevel +
  e.secretTaintDefect +
  e.raceLockDefect +
  e.swallowErrDefect

/-- Single edge total shape defect (non-negative in Nat -> zero sign cancellation). -/
def edgeDefect (e : TransportEdge) : Nat :=
  carrierDefect e + flowDefect e + authDefect e

/-- The Single Master Platonic Shape Functional Phi(M) over a full app/adapter manifold. -/
def totalShapeDefect : List TransportEdge -> Nat
  | [] => 0
  | e :: rest => edgeDefect e + totalShapeDefect rest

/-- Predicate: the manifold strictly preserves the Platonic Maat shape (Phi(M) = 0). -/
abbrev ShapePreserved (m : List TransportEdge) : Prop :=
  totalShapeDefect m = 0

/-- Exact legacy rule satisfaction on one transport edge. -/
def legacyRuleHoldsOnEdge (r : LegacyRule) (e : TransportEdge) : Prop :=
  match r with
  | .maat01  => e.domSinkDefect = 0
  | .maat02  => e.parseBudgetDefect = 0
  | .maat03  => e.parseBudgetDefect = 0
  | .maat04  => e.unwiredCtrlDefect = 0
  | .maat05  => e.routeDriftDefect = 0
  | .maat06  => e.jargonDefect = 0
  | .maat07  => e.nonAsciiDefect = 0
  | .maat08  => e.selfImmuneDefect = 0
  | .maat09  => e.bundleOverBudget = 0
  | .maat10  => e.cspBoundaryDefect = 0
  | .maat11  => e.layoutA11yDefect = 0
  | .maat12  => e.frame1AwaitDefect = 0
  | .maat13  => e.selfImmuneDefect = 0
  | .maat14  => e.cspBoundaryDefect = 0
  | .maat15  => e.layoutA11yDefect = 0
  | .maat16  => e.selfImmuneDefect = 0
  | .maat17  => e.capBridgeDefect = 0
  | .maat18  => e.layoutA11yDefect = 0
  | .maat19  => e.floatMoneyDefect = 0
  | .maat20  => e.lifecycleDefect = 0
  | .maat21  => e.routeDriftDefect = 0
  | .maat22  => e.lifecycleDefect = 0
  | .maat23  => e.authReqLevel <= e.authHeldLevel /\ e.secretTaintDefect = 0
  | .maat24  => e.layoutA11yDefect = 0
  | .maat25  => e.raceLockDefect = 0
  | .maat26  => e.floatMoneyDefect = 0
  | .maat27  => e.layoutA11yDefect = 0
  | .maat28a => e.dstInputMaxLen = 0 \/ e.srcTokenMaxLen <= e.dstInputMaxLen
  | .maat28b => e.unconsumedEmit = 0
  | .maat28c => e.splitWriterDefect = 0
  | .maat28d => e.swallowErrDefect = 0
  | .maat28e => e.visDeltaHidden = 0 /\ e.visDeltaDetails = 0
  | .maat29  => e.layoutA11yDefect = 0
  | .maat30  => e.routeDriftDefect = 0
  | .maat30a => e.domSinkDefect = 0
  | .maat30b => e.routeDriftDefect = 0
  | .maat30c => e.unconsumedEmit = 0
  | .maat30d => e.unconsumedEmit = 0
  | .maat30e => e.swallowErrDefect = 0

/-- Legacy rule holds across the entire manifold. -/
def LegacyRuleHolds (r : LegacyRule) (m : List TransportEdge) : Prop :=
  forall e, List.Mem e m -> legacyRuleHoldsOnEdge r e

-- ============================================================================
-- THEOREM 1: MASTER ADDITIVE HOMOMORPHISM & ZERO COMPOUNDING DILUTION
-- ============================================================================

theorem totalShapeDefect_append (m1 m2 : List TransportEdge) :
    totalShapeDefect (m1 ++ m2) = totalShapeDefect m1 + totalShapeDefect m2 := by
  induction m1 with
  | nil => simp [totalShapeDefect]
  | cons e rest ih =>
    simp [totalShapeDefect, ih, Nat.add_assoc]

theorem shapePreserved_append_iff (m1 m2 : List TransportEdge) :
    ShapePreserved (m1 ++ m2) <-> (ShapePreserved m1 /\ ShapePreserved m2) := by
  unfold ShapePreserved
  rw [totalShapeDefect_append]
  omega

theorem shapePreserved_iff_all_edges (m : List TransportEdge) :
    ShapePreserved m <-> forall e, List.Mem e m -> edgeDefect e = 0 := by
  induction m with
  | nil =>
    constructor
    . intro _ e hmem; cases hmem
    . intro _; rfl
  | cons x rest ih =>
    constructor
    . intro h e hmem
      unfold ShapePreserved totalShapeDefect at h
      have hx : edgeDefect x = 0 := by omega
      have hrest : totalShapeDefect rest = 0 := by omega
      cases hmem with
      | head => exact hx
      | tail _ htail => exact (ih.mp hrest) e htail
    . intro hall
      unfold ShapePreserved totalShapeDefect
      have hx : edgeDefect x = 0 := hall x (List.Mem.head rest)
      have hrest : totalShapeDefect rest = 0 := ih.mpr (fun e he => hall e (List.Mem.tail x he))
      omega

-- ============================================================================
-- THEOREM 2: EXPLICIT SUBSPACE COVERAGE CERTIFICATE (32 RULES -> 1 SHAPE!)
-- ============================================================================

theorem edgeDefect_zero_implies_all_legacy_rules (e : TransportEdge) (h : edgeDefect e = 0) :
    forall r : LegacyRule, legacyRuleHoldsOnEdge r e := by
  intro r
  unfold edgeDefect carrierDefect flowDefect authDefect capacityDeficit authDeficit at h
  cases r <;> simp only [legacyRuleHoldsOnEdge]
  all_goals
    try omega
  . -- MAAT-28a: dstInputMaxLen = 0 \/ srcTokenMaxLen <= dstInputMaxLen
    by_cases hdst : e.dstInputMaxLen = 0
    . exact Or.inl hdst
    . right
      simp [hdst] at h
      omega

/-- Master Subspace Coverage Certificate: Phi(M) = 0 simultaneously proves ALL 32 rules MAAT-01..28e. -/
theorem maat_platonic_covers_all_28_rules (m : List TransportEdge) (h : ShapePreserved m) :
    forall r : LegacyRule, LegacyRuleHolds r m := by
  intro r e hmem
  have hedge : edgeDefect e = 0 := (shapePreserved_iff_all_edges m).mp h e hmem
  exact edgeDefect_zero_implies_all_legacy_rules e hedge r

/-- Reverse completeness: if every legacy rule holds on every edge, then Phi(M) = 0. -/
theorem legacy_rules_complete_for_shape (m : List TransportEdge)
    (hall : forall r : LegacyRule, LegacyRuleHolds r m) :
    ShapePreserved m := by
  rw [shapePreserved_iff_all_edges]
  intro e hmem
  have h01  := hall .maat01  e hmem
  have h02  := hall .maat02  e hmem
  have h04  := hall .maat04  e hmem
  have h05  := hall .maat05  e hmem
  have h06  := hall .maat06  e hmem
  have h07  := hall .maat07  e hmem
  have h08  := hall .maat08  e hmem
  have h09  := hall .maat09  e hmem
  have h10  := hall .maat10  e hmem
  have h11  := hall .maat11  e hmem
  have h12  := hall .maat12  e hmem
  have h17  := hall .maat17  e hmem
  have h19  := hall .maat19  e hmem
  have h20  := hall .maat20  e hmem
  have h23  := hall .maat23  e hmem
  have h25  := hall .maat25  e hmem
  have h28a := hall .maat28a e hmem
  have h28b := hall .maat28b e hmem
  have h28c := hall .maat28c e hmem
  have h28d := hall .maat28d e hmem
  have h28e := hall .maat28e e hmem
  simp only [legacyRuleHoldsOnEdge] at *
  unfold edgeDefect carrierDefect flowDefect authDefect capacityDeficit authDeficit
  rcases h28a with hdst0 | hle
  . simp [hdst0]
    omega
  . by_cases hdst : e.dstInputMaxLen = 0
    . simp [hdst]; omega
    . simp [hdst]; omega

-- ============================================================================
-- THEOREM 3: COUNTERFACTUAL NON-DEGENERACY (PAIRED NEGATIVE KNOCKOUTS)
-- ============================================================================

def cleanEdge : TransportEdge :=
  { domSinkDefect := 0, parseBudgetDefect := 0, jargonDefect := 0, nonAsciiDefect := 0,
    bundleOverBudget := 0, cspBoundaryDefect := 0, floatMoneyDefect := 0,
    srcTokenMaxLen := 68, dstInputMaxLen := 128,
    unwiredCtrlDefect := 0, routeDriftDefect := 0, layoutA11yDefect := 0,
    frame1AwaitDefect := 0, unconsumedEmit := 0, splitWriterDefect := 0,
    visDeltaHidden := 0, visDeltaDetails := 0,
    selfImmuneDefect := 0, capBridgeDefect := 0, lifecycleDefect := 0,
    authReqLevel := 1, authHeldLevel := 1, secretTaintDefect := 0,
    raceLockDefect := 0, swallowErrDefect := 0 }

theorem cleanEdge_preserves_shape : ShapePreserved [cleanEdge] := by
  decide

/-- Knockout 1 (MAAT-28a): 64-char maxlength truncating a 68-char token forces defect >= 4. -/
theorem knockout_28a_truncation :
    let bad := { cleanEdge with srcTokenMaxLen := 68, dstInputMaxLen := 64 }
    totalShapeDefect [bad] = 4 /\ Not (ShapePreserved [bad]) := by
  decide

/-- Knockout 2 (MAAT-28e): copy feedback sink inside collapsed <details> forces defect > 0. -/
theorem knockout_28e_hidden_sink :
    let bad := { cleanEdge with visDeltaDetails := 1 }
    totalShapeDefect [bad] = 1 /\ Not (ShapePreserved [bad]) := by
  decide

/-- Knockout 3 (MAAT-28d): silent non-2xx HTTP swallow forces defect > 0. -/
theorem knockout_28d_silent_swallow :
    let bad := { cleanEdge with swallowErrDefect := 1 }
    totalShapeDefect [bad] = 1 /\ Not (ShapePreserved [bad]) := by
  decide

/-- Knockout 4 (MAAT-23): unauthenticated mutating route forces defect > 0. -/
theorem knockout_23_unauth_mutation :
    let bad := { cleanEdge with authReqLevel := 2, authHeldLevel := 0 }
    totalShapeDefect [bad] = 2 /\ Not (ShapePreserved [bad]) := by
  decide

-- ============================================================================
-- THEOREM 4: RELAXED -> NON-COMMUTATIVE CIRCUIT QUOTIENT CONVERGENCE
--   Models asynchronous multi-actor UI+API mutations arriving out of order.
--   Step A: Proves raw unguarded writes are strictly NON-COMMUTATIVE.
--   Step B: Lifts to the monotonic-epoch quotient and proves exact weak
--           commutativity (order-invariant convergence), idempotent replay
--           stability, post-termination immutability, and zero signal dilution
--           over arbitrary finite request chains.
-- ============================================================================

structure CircuitReq where
  epoch : Nat
  value : Int
  deriving DecidableEq, Repr

structure CircuitState where
  epoch        : Nat
  committedVal : Int
  terminated   : Bool
  deriving DecidableEq, Repr

/-- Relaxed (unguarded) raw transition: last network arrival overwrites state. -/
def stepRaw (s : CircuitState) (r : CircuitReq) : CircuitState :=
  { s with epoch := r.epoch, committedVal := r.value }

/-- Witness: raw asynchronous writes strictly FAIL commutativity (v1 != v2). -/
theorem raw_circuit_is_noncommutative :
    let s0 : CircuitState := { epoch := 0, committedVal := 0, terminated := false }
    let r1 : CircuitReq   := { epoch := 1, value := 10 }
    let r2 : CircuitReq   := { epoch := 2, value := 20 }
    Not (stepRaw (stepRaw s0 r1) r2 = stepRaw (stepRaw s0 r2) r1) := by
  decide

/--
  Platonic Quotient Transition (Monotonic Epoch + Post-Termination Seal +
  Deterministic Tie-Break): compresses the non-commutative async arrival space
  into a weakly commutative convergent quotient with zero signal dilution.
-/
def stepQuotient (s : CircuitState) (r : CircuitReq) : CircuitState :=
  if s.terminated then
    s
  else if s.epoch < r.epoch then
    { s with epoch := r.epoch, committedVal := r.value }
  else
    s

/-- Weakly Commutative Convergence Theorem: distinct-epoch requests commute in ANY arrival order. -/
theorem quotient_weakly_commutative (s : CircuitState) (r1 r2 : CircuitReq)
    (hne : Not (r1.epoch = r2.epoch)) :
    stepQuotient (stepQuotient s r1) r2 = stepQuotient (stepQuotient s r2) r1 := by
  cases s with
  | mk ep val term =>
    cases term with
    | true => simp [stepQuotient]
    | false =>
      unfold stepQuotient
      by_cases h1 : ep < r1.epoch
      . by_cases h2 : ep < r2.epoch
        . by_cases h12 : r1.epoch < r2.epoch
          . have h21 : Not (r2.epoch < r1.epoch) := by omega
            simp [h1, h2, h12, h21]
          . have h21 : r2.epoch < r1.epoch := by omega
            simp [h1, h2, h12, h21]
        . have h12 : Not (r1.epoch < r2.epoch) := by omega
          simp [h1, h2, h12]
      . by_cases h2 : ep < r2.epoch
        . have h21 : Not (r2.epoch < r1.epoch) := by omega
          simp [h1, h2, h21]
        . simp [h1, h2]

/-- Idempotent Replay Stability (MAAT-25 concurrent double-submit invariance). -/
theorem quotient_idempotent_replay (s : CircuitState) (r : CircuitReq) :
    stepQuotient (stepQuotient s r) r = stepQuotient s r := by
  cases s with
  | mk ep val term =>
    cases term with
    | true => simp [stepQuotient]
    | false =>
      unfold stepQuotient
      by_cases h1 : ep < r.epoch
      . have hnot : Not (r.epoch < r.epoch) := Nat.lt_irrefl r.epoch
        simp [h1, hnot]
      . simp [h1]

/-- Trace execution over arbitrary finite chains of async requests. -/
def runQuotient : CircuitState -> List CircuitReq -> CircuitState
  | s, [] => s
  | s, r :: rs => runQuotient (stepQuotient s r) rs

/-- Trace Composition Homomorphism: runQuotient(s, u ++ v) = runQuotient(runQuotient(s, u), v). -/
theorem runQuotient_append (s : CircuitState) (u v : List CircuitReq) :
    runQuotient s (u ++ v) = runQuotient (runQuotient s u) v := by
  induction u generalizing s with
  | nil => rfl
  | cons r rest ih =>
    simp [runQuotient, ih]

/-- Epoch Monotonicity (Zero Regression Across Arbitrary Chain Depth). -/
theorem runQuotient_epoch_monotone (s : CircuitState) (rs : List CircuitReq) :
    s.epoch <= (runQuotient s rs).epoch := by
  induction rs generalizing s with
  | nil => exact Nat.le_refl s.epoch
  | cons r rest ih =>
    have hstep : s.epoch <= (stepQuotient s r).epoch := by
      unfold stepQuotient
      cases s.terminated
      . by_cases hlt : s.epoch < r.epoch
        . simp [hlt]; omega
        . simp [hlt]
      . simp
    exact Nat.le_trans hstep (ih (stepQuotient s r))

/-- Post-Termination Immutability (MAAT-22 / post_terminate knockout across arbitrary trace length). -/
theorem runQuotient_terminated_invariant (s : CircuitState) (rs : List CircuitReq)
    (ht : s.terminated = true) :
    runQuotient s rs = s := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    simp [runQuotient, stepQuotient, ht, ih]

end MaatPlatonicShape
