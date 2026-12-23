/-
  Data invariants for split_point in crates/rfc9162/src/lib.rs.
-/

def splitPoint (width : Nat) : Nat :=
  if width ≤ 2 then 1 else 2 ^ (width - 1).log2

theorem splitPoint_below (w : Nat) (hw : 2 ≤ w) : splitPoint w < w := by
  unfold splitPoint
  split
  · next h2 =>
    have hw2 : w = 2 := Nat.le_antisymm h2 hw
    subst hw2
    decide
  · next h2 =>
    have hpos : w - 1 ≠ 0 := by omega
    have hle : 2 ^ (w - 1).log2 ≤ w - 1 := Nat.log2_self_le hpos
    have hlt : w - 1 < w := by omega
    exact Nat.lt_of_le_of_lt hle hlt

theorem splitPoint_covers (w : Nat) (hw : 2 ≤ w) : w ≤ splitPoint w * 2 := by
  unfold splitPoint
  split
  · next h2 =>
    have hw2 : w = 2 := Nat.le_antisymm h2 hw
    subst hw2
    decide
  · next h2 =>
    have hlt : w - 1 < 2 ^ ((w - 1).log2 + 1) := Nat.lt_log2_self
    have hw1 : w = (w - 1) + 1 := by omega
    have hle : w ≤ 2 ^ ((w - 1).log2 + 1) := by
      rw [hw1]
      exact Nat.succ_le_of_lt hlt
    simpa [Nat.pow_succ, Nat.mul_comm] using hle

theorem splitPoint_pow (w : Nat) (_hw : 2 ≤ w) : ∃ k, splitPoint w = 2 ^ k := by
  unfold splitPoint
  split
  · next _h2 =>
    exact ⟨0, rfl⟩
  · exact ⟨(w - 1).log2, rfl⟩

theorem splitPoint_largest (w k : Nat) (hw : 2 ≤ w) (hk : 2 ^ k < w) :
    2 ^ k ≤ splitPoint w := by
  unfold splitPoint
  split
  · next h2 =>
    have hw2 : w = 2 := Nat.le_antisymm h2 hw
    subst hw2
    cases k with
    | zero => decide
    | succ k => omega
  · next h2 =>
    have hpos : w - 1 ≠ 0 := by omega
    have hw1 : w = (w - 1) + 1 := by omega
    have hle : 2 ^ k ≤ w - 1 := by
      rw [hw1] at hk
      exact Nat.le_of_lt_succ hk
    have hklog : k ≤ (w - 1).log2 := (Nat.le_log2 hpos).mpr hle
    exact Nat.pow_le_pow_right (by decide) hklog

theorem at_the_high_bit : splitPoint (2 ^ 63) = 2 ^ 62 := by
  decide

theorem above_the_high_bit : splitPoint (2 ^ 63 + 1) = 2 ^ 63 := by
  decide

theorem at_the_top_of_the_word : splitPoint (2 ^ 64 - 1) = 2 ^ 63 := by
  decide

theorem doubled_high_bit_does_not_fit_in_the_word :
    2 ^ 64 - 1 < splitPoint (2 ^ 63 + 1) * 2 := by
  decide

def wrapDouble (width : Nat) : Nat :=
  let rec go (fuel split : Nat) : Nat :=
    match fuel with
    | 0 => split
    | fuel + 1 =>
      let prod := (split * 2) % 2 ^ 64
      if prod < width then go fuel prod else split
  go 80 1

theorem wrapped_loop_is_not_the_wide_split :
    wrapDouble (2 ^ 63 + 1) = 0 ∧ splitPoint (2 ^ 63 + 1) = 2 ^ 63 := by
  decide
