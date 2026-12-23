def createsOutside (followSwap _held swapped : Bool) : Bool :=
  followSwap && swapped

theorem held_descriptor_creates_no_outside :
    createsOutside true true true = false := by
  decide
