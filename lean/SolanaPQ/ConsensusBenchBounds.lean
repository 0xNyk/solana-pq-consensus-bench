/-
  Net-New Lean 4.36.0 Formal Proofs for SIMD-0772, Aerie Aggregate Certificates,
  Bounded VAT Reassembly, and Quantumglow Ax Key-Reuse Forgery.

  Zero Mathlib, zero sorry, zero custom axioms.
  Designed as a drop-in companion to 0xNyk/solana-pq-formal-proofs/SolanaPQ/PQFinalitySafety.lean.
-/

namespace SolanaPQ.ConsensusBenchBounds

/-! ## 1. 3-Chunk QUIC Datagram Packet-Loss Quorum-Liveness Bound -/

/--
  In SIMD-0772, each validator's 2,420-byte ML-DSA-44 vote is split across 3
  unreliable QUIC datagrams (1,156 B + 1,156 B + 336 B). A validator's vote
  survives iff all 3 chunks arrive. Let `survivingStake` be the stake of online
  honest validators whose 3 chunks all arrive, and `droppedStake` be the stake
  of online honest validators who lose at least 1 of 3 chunks.

  Theorem 1 (3-Chunk Loss Quorum-Liveness Threshold):
  If online honest stake is `H = surviving + dropped` and `total` is total
  admitted stake, then:
  (a) A 60% quorum (`5 * surviving >= 3 * total`) is GUARANTEED whenever
      `5 * dropped <= 5 * H - 3 * total`.
  (b) Conversely, if chunk drops exceed `5 * H - 3 * total` (i.e.
      `5 * dropped > 5 * H - 3 * total` and `dropped <= H`), then single-slot
      PQ finality STALLS (`5 * surviving < 3 * total`).
-/
theorem three_chunk_loss_quorum_liveness_guarantee
    (total H surviving dropped : Nat)
    (h_split : surviving + dropped = H)
    (h_budget : 3 * total + 5 * dropped <= 5 * H) :
    5 * surviving >= 3 * total := by
  omega

theorem three_chunk_loss_quorum_stall_bound
    (total H surviving dropped : Nat)
    (h_split : surviving + dropped = H)
    (h_exceed : 5 * H < 3 * total + 5 * dropped) :
    5 * surviving < 3 * total := by
  omega

/--
  Integer probability scaling lemma for 3-chunk survival:
  For any per-datagram delivery rate `q <= P` (representing `q / P = 1 - p`),
  3-chunk vote delivery `q^3 <= q * P^2` (strictly worse than single-packet
  delivery `q / P` whenever `0 < q < P`).
-/
theorem three_chunk_survival_le_single_packet
    (q P : Nat) (h_le : q <= P) :
    q * q * q <= q * P * P := by
  have h1 : q * q <= P * P := Nat.mul_le_mul h_le h_le
  have h2 : q * (q * q) <= q * (P * P) := Nat.mul_le_mul_left q h1
  simpa [Nat.mul_assoc] using h2

/-! ## 2. Quorum overlap and epoch-chain checks for an abstract certificate (t-nelson #8)

No Aerie certificate or lattice proof system is modeled here. A certificate is a list of
voters, and its soundness is assumed. -/

/--
  The stake view of one epoch, used for an abstract aggregate certificate that replaces
  raw SIMD-0772 vote sets. We assume, and do not prove, a sound verifier that accepts a
  certificate `(bitmask, proof)` for `(epoch, slot, blockId)` only when every
  validator set in `bitmask` holds a valid signature over `(slot, blockId)`
  under its epoch-registered key, and `bitmask` meets the 60% dual-epoch stake
  quorum in `E` and `E + 1`.
-/
structure EpochStakeView (V : Type) where
  admitted : List V
  weight : V -> Nat
  byzantine : V -> Bool

def listStake {V : Type} (w : V -> Nat) : List V -> Nat
  | [] => 0
  | v :: vs => w v + listStake w vs

def filteredStake {V : Type} (w : V -> Nat) (p : V -> Bool) : List V -> Nat
  | [] => 0
  | v :: vs => (if p v then w v else 0) + filteredStake w p vs

theorem filteredStake_inter_ge {V : Type} (w : V -> Nat) (xs : List V) (p q : V -> Bool) :
    filteredStake w p xs + filteredStake w q xs <=
      listStake w xs + filteredStake w (fun v => p v && q v) xs := by
  induction xs with
  | nil => simp [filteredStake, listStake]
  | cons v vs ih =>
    cases hp : p v <;> cases hq : q v <;> simp [filteredStake, listStake, hp, hq] <;> omega

theorem exists_honest_of_filtered_gt {V : Type} (w : V -> Nat) (byz p : V -> Bool) (xs : List V)
    (h_gt : filteredStake w byz xs < filteredStake w p xs) :
    Exists (fun v => v ∈ xs ∧ p v = true ∧ byz v = false) := by
  induction xs with
  | nil => simp [filteredStake] at h_gt
  | cons v vs ih =>
    cases hp : p v <;> cases hb : byz v
    · simp [filteredStake, hp, hb] at h_gt
      rcases ih h_gt with ⟨u, hu_mem, hu_p, hu_b⟩
      exact ⟨u, List.mem_cons_of_mem v hu_mem, hu_p, hu_b⟩
    · simp [filteredStake, hp, hb] at h_gt
      have h_sub : filteredStake w byz vs < filteredStake w p vs := by omega
      rcases ih h_sub with ⟨u, hu_mem, hu_p, hu_b⟩
      exact ⟨u, List.mem_cons_of_mem v hu_mem, hu_p, hu_b⟩
    · exact ⟨v, List.mem_cons_self, hp, hb⟩
    · simp [filteredStake, hp, hb] at h_gt
      have h_sub : filteredStake w byz vs < filteredStake w p vs := by omega
      rcases ih h_sub with ⟨u, hu_mem, hu_p, hu_b⟩
      exact ⟨u, List.mem_cons_of_mem v hu_mem, hu_p, hu_b⟩

/--
  Theorem 2a (Quorum Intersection & Honest Witness):
  If two sets of validators `m1` and `m2` each hold `>= 60%` of the admitted stake
  in one epoch view `r` with strictly `< 20%` Byzantine stake, an honest admitted
  validator is in both. Nothing here models a certificate: that an Aerie certificate
  proves its signer set is assumed, not shown.
-/
theorem aerie_certificate_honest_intersection
    {V : Type} (r : EpochStakeView V) (m1 m2 : V -> Bool)
    (h_q1 : 5 * filteredStake r.weight m1 r.admitted >= 3 * listStake r.weight r.admitted)
    (h_q2 : 5 * filteredStake r.weight m2 r.admitted >= 3 * listStake r.weight r.admitted)
    (h_byz : 5 * filteredStake r.weight r.byzantine r.admitted < listStake r.weight r.admitted) :
    Exists (fun v => v ∈ r.admitted ∧ m1 v = true ∧ m2 v = true ∧ r.byzantine v = false) := by
  have h_ie := filteredStake_inter_ge r.weight r.admitted m1 m2
  have h_inter_gt :
      filteredStake r.weight r.byzantine r.admitted <
        filteredStake r.weight (fun v => m1 v && m2 v) r.admitted := by
    omega
  rcases exists_honest_of_filtered_gt r.weight r.byzantine (fun v => m1 v && m2 v) r.admitted h_inter_gt
    with ⟨v, hv_mem, hv_both, hv_honest⟩
  cases hm1 : m1 v <;> cases hm2 : m2 v <;> simp [hm1, hm2] at hv_both
  exact ⟨v, hv_mem, hm1, hm2, hv_honest⟩

/--
  Theorem 2b (O(epochs) New-Node Bootstrap Size Bound, answering t-nelson #8):
  If each epoch's Aerie certificate has size at most `certMax` bytes, then
  bootstrapping a new node across `K` contiguous epochs requires at most
  `K * certMax` bytes (independent of raw per-vote ML-DSA-44 signature size).
-/
theorem aerie_bootstrap_linear_bound
    (certs : List Nat) (certMax : Nat)
    (h_each : ∀ c, c ∈ certs -> c <= certMax) :
    certs.foldl (· + ·) 0 <= certs.length * certMax := by
  have h_gen : ∀ (xs : List Nat) (acc : Nat),
      (∀ c, c ∈ xs -> c <= certMax) ->
      xs.foldl (· + ·) acc <= acc + xs.length * certMax := by
    intro xs
    induction xs with
    | nil => intro acc _; simp
    | cons x xs ih =>
      intro acc hxs
      simp only [List.foldl_cons, List.length_cons]
      have hx : x <= certMax := hxs x List.mem_cons_self
      have htail : ∀ c, c ∈ xs -> c <= certMax := fun c hc => hxs c (List.mem_cons_of_mem x hc)
      have hrec := ih (acc + x) htail
      have hmul : (xs.length + 1) * certMax = xs.length * certMax + certMax :=
        Nat.succ_mul xs.length certMax
      omega
  simpa using h_gen certs 0 h_each

/-! ## 3. VAT-Filtered Reassembly-Table Bounded-Memory Invariant O(|VAT| * W) -/

/--
  Abstract state of a VAT-pre-filtered SIMD-0772 chunk reassembly table.
  - `vat`: list of admitted validator IDs for the active epoch.
  - `cap`: maximum simultaneous incomplete reassembly entries per validator (`W`).
  - `count`: current number of incomplete entries stored for each validator.
  - `bounded`: the limit itself, which is a condition of the model. Entries for accounts
    outside `vat` are not modeled and not counted by `totalEntries`.
-/
structure BoundedReassemblyState (V : Type) where
  vat : List V
  cap : Nat
  count : V -> Nat
  bounded : ∀ v, v ∈ vat -> count v <= cap

def totalEntries {V : Type} (s : BoundedReassemblyState V) : Nat :=
  s.vat.foldl (fun acc v => acc + s.count v) 0

/--
  Theorem 3 (VAT-Filtered Bounded-Memory Invariant):
  If each validator in `vat` holds at most `W` incomplete entries, the total number
  of entries held by those validators never exceeds `|VAT| * W`, and total allocated signature-buffer bytes never
  exceed `|VAT| * W * entryBytes`.
-/
theorem bounded_reassembly_entries_le
    {V : Type} (s : BoundedReassemblyState V) :
    totalEntries s <= s.vat.length * s.cap := by
  unfold totalEntries
  have h_gen : ∀ (xs : List V) (acc : Nat),
      (∀ v, v ∈ xs -> s.count v <= s.cap) ->
      xs.foldl (fun a v => a + s.count v) acc <= acc + xs.length * s.cap := by
    intro xs
    induction xs with
    | nil => intro acc _; simp
    | cons v vs ih =>
      intro acc hxs
      simp only [List.foldl_cons, List.length_cons]
      have hv : s.count v <= s.cap := hxs v List.mem_cons_self
      have htail : ∀ u, u ∈ vs -> s.count u <= s.cap :=
        fun u hu => hxs u (List.mem_cons_of_mem v hu)
      have hrec := ih (acc + s.count v) htail
      have hmul : (vs.length + 1) * s.cap = vs.length * s.cap + s.cap :=
        Nat.succ_mul vs.length s.cap
      omega
  simpa using h_gen s.vat 0 s.bounded

theorem bounded_reassembly_bytes_le
    {V : Type} (s : BoundedReassemblyState V) (entryBytes : Nat) :
    totalEntries s * entryBytes <= s.vat.length * s.cap * entryBytes := by
  exact Nat.mul_le_mul_right entryBytes (bounded_reassembly_entries_le s)

/-! ## 4. Quantumglow Ax W-OTS+ One-Time Key-Reuse Chain-Dominance Forgery -/

/--
  Abstract hash-chain evaluation: `chain f x k` applies one-way function `f`
  `k` times starting from `x`.
-/
def chain {H : Type} (f : H -> H) (x : H) : Nat -> H
  | 0 => x
  | k + 1 => f (chain f x k)

theorem chain_add {H : Type} (f : H -> H) (x : H) (a b : Nat) :
    chain f (chain f x a) b = chain f x (a + b) := by
  induction b with
  | zero => rfl
  | succ b ih => simp [chain, ih]

/--
  Theorem 4 (Ax W-OTS+ Failover Key-Reuse Chain-Dominance Forgery):
  Suppose a validator reuses the same one-time Ax key (secret seed `sk i`,
  chain tip `chain f (sk i) maxStep`) to sign two conflicting messages with
  digit vectors `d1` and `d2`, leaking `sig1 i = chain f (sk i) (d1 i)` and
  `sig2 i = chain f (sk i) (d2 i)`.
  For ANY third message with digit vector `d3` that dominates the leaked floor
  (`∀ i, min (d1 i) (d2 i) <= d3 i` and `d3 i <= maxStep`), an attacker WITHOUT
  `sk` can deterministically compute a forged signature `forged i` by hashing
  forward from the leaked node, and `forged i` verifies to the exact public
  chain tip `chain f (sk i) maxStep`.
-/
theorem ax_wots_key_reuse_chain_dominance_forgery
    {H : Type} (f : H -> H) (sk : Nat -> H) (maxStep : Nat)
    (d1 d2 d3 : Nat -> Nat)
    (h_dom : ∀ i, Nat.min (d1 i) (d2 i) <= d3 i)
    (h_le : ∀ i, d3 i <= maxStep) :
    ∀ i,
      let leakedNode :=
        if d1 i <= d2 i then chain f (sk i) (d1 i) else chain f (sk i) (d2 i)
      let leakedStep := Nat.min (d1 i) (d2 i)
      let forgedNode := chain f leakedNode (d3 i - leakedStep)
      chain f forgedNode (maxStep - d3 i) = chain f (sk i) maxStep := by
  intro i
  dsimp only
  have h_d3_ge : Nat.min (d1 i) (d2 i) <= d3 i := h_dom i
  have h_d3_le : d3 i <= maxStep := h_le i
  by_cases hcmp : d1 i <= d2 i
  · have hmin : Nat.min (d1 i) (d2 i) = d1 i := Nat.min_eq_left hcmp
    simp only [hcmp, ↓reduceIte, hmin]
    rw [chain_add, chain_add]
    have hsum : d1 i + (d3 i - d1 i + (maxStep - d3 i)) = maxStep := by omega
    rw [hsum]
  · have hle2 : d2 i <= d1 i := by omega
    have hmin : Nat.min (d1 i) (d2 i) = d2 i := Nat.min_eq_right hle2
    simp only [hcmp, ↓reduceIte, hmin]
    rw [chain_add, chain_add]
    have hsum : d2 i + (d3 i - d2 i + (maxStep - d3 i)) = maxStep := by omega
    rw [hsum]

end SolanaPQ.ConsensusBenchBounds

#print axioms SolanaPQ.ConsensusBenchBounds.three_chunk_loss_quorum_liveness_guarantee
#print axioms SolanaPQ.ConsensusBenchBounds.three_chunk_loss_quorum_stall_bound
#print axioms SolanaPQ.ConsensusBenchBounds.three_chunk_survival_le_single_packet
#print axioms SolanaPQ.ConsensusBenchBounds.aerie_certificate_honest_intersection
#print axioms SolanaPQ.ConsensusBenchBounds.aerie_bootstrap_linear_bound
#print axioms SolanaPQ.ConsensusBenchBounds.bounded_reassembly_entries_le
#print axioms SolanaPQ.ConsensusBenchBounds.bounded_reassembly_bytes_le
#print axioms SolanaPQ.ConsensusBenchBounds.ax_wots_key_reuse_chain_dominance_forgery
