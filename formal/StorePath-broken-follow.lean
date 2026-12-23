def createsOutside (_followSwap held swapped : Bool) : Bool :=
  !held && swapped

theorem swap_creates_no_outside :
    createsOutside false false true = false := by
  decide
