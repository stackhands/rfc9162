def splitPoint (width : Nat) : Nat :=
  if width ≤ 2 then 1
  else if 2 ^ 63 < width then 0
  else 2 ^ (width - 1).log2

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
