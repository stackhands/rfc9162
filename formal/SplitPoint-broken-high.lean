def splitPoint (width : Nat) : Nat :=
  if width ≤ 2 then 1
  else if width = 2 ^ 63 then 2 ^ 63
  else 2 ^ (width - 1).log2

theorem at_the_high_bit : splitPoint (2 ^ 63) = 2 ^ 62 := by
  decide
