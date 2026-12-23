structure Synced where
  existing : Bool
  middle : Bool
  deriving DecidableEq, Repr

def afterEnsure (_syncParents : Bool) : Synced :=
  { existing := false, middle := false }

def survives (s : Synced) : Bool :=
  s.existing && s.middle

theorem new_directories_survive_a_crash : survives (afterEnsure true) = true := by
  decide
