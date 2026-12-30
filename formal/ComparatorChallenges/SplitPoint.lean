/-
  Data invariants for split_point in crates/rfc9162/src/lib.rs.
-/

def splitPoint (width : Nat) : Nat :=
  if width ≤ 2 then 1 else 2 ^ (width - 1).log2

theorem splitPoint_below (w : Nat) (hw : 2 ≤ w) : splitPoint w < w := by
  sorry

theorem splitPoint_covers (w : Nat) (hw : 2 ≤ w) : w ≤ splitPoint w * 2 := by
  sorry

theorem splitPoint_pow (w : Nat) (_hw : 2 ≤ w) : ∃ k, splitPoint w = 2 ^ k := by
  sorry

theorem splitPoint_largest (w k : Nat) (hw : 2 ≤ w) (hk : 2 ^ k < w) :
    2 ^ k ≤ splitPoint w := by
  sorry

theorem at_the_high_bit : splitPoint (2 ^ 63) = 2 ^ 62 := by
  sorry

theorem above_the_high_bit : splitPoint (2 ^ 63 + 1) = 2 ^ 63 := by
  sorry

theorem at_the_top_of_the_word : splitPoint (2 ^ 64 - 1) = 2 ^ 63 := by
  sorry

theorem doubled_high_bit_does_not_fit_in_the_word :
    2 ^ 64 - 1 < splitPoint (2 ^ 63 + 1) * 2 := by
  sorry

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
  sorry
