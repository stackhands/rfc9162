/-
  Data invariants for ensure in crates/rfc9162-tiles/src/store.rs.
-/

structure Synced where
  existing : Bool
  middle : Bool
  deriving DecidableEq, Repr

def afterEnsure (syncParents : Bool) : Synced :=
  { existing := syncParents, middle := syncParents }

def survives (s : Synced) : Bool :=
  s.existing && s.middle

theorem new_directories_survive_a_crash : survives (afterEnsure true) = true := by
  decide
