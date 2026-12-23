def splitPoint (width : Nat) : Nat :=
  if width ≤ 2 then 1 else 3

theorem splitPoint_pow : splitPoint 5 = 2 ^ 2 := by
  decide
