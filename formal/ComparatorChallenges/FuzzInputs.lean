/-
  Models bounded, limit_from, inputs, pack_file and PACK_NAME in checks/src/fuzz_harness.rs.
  The empty input of the replay is 0.
-/

def maxInput : Nat := 65536

def defaultLimit : Nat := 128

def maxLimit : Nat := 1000000

def maxPack : Nat := 2048

def bounded (len : Nat) : Nat :=
  min len maxInput

def limitFrom (setting : Option Nat) : Nat :=
  match setting with
  | some limit => if 1 ≤ limit ∧ limit ≤ maxLimit then limit else defaultLimit
  | none => defaultLimit

def replayInputs (corpus mutations : List Nat) : List Nat :=
  corpus ++ [0] ++ mutations

def packRead (len : Nat) : Nat :=
  min (bounded len) maxPack

def packName : List Char := "pack".toList

def isFixedName (name : List Char) : Bool :=
  !name.isEmpty && name != "..".toList && !name.contains '/' && !name.contains '\\' &&
    !name.contains (Char.ofNat 0)

theorem input_is_cut_to_max_input (n : Fin 4) :
    bounded n.val = n.val ∧ bounded (maxInput + n.val) = maxInput := by
  revert n; decide

theorem fuzz_limit_is_bounded (n : Fin 4) :
    1 ≤ limitFrom none ∧ limitFrom none ≤ maxLimit ∧
    1 ≤ limitFrom (some n.val) ∧ limitFrom (some n.val) ≤ maxLimit ∧
    limitFrom (some (maxLimit + 1 + n.val)) = defaultLimit := by
  revert n; decide

theorem corpus_then_empty_replayed (a b m : Fin 3) :
    replayInputs [a.val, b.val] [m.val] = [a.val, b.val, 0, m.val] ∧ replayInputs [] [] = [0] := by
  revert a b m; decide

theorem pack_input_is_cut (n : Fin 4) :
    packRead n.val = n.val ∧ packRead (maxPack + n.val) = maxPack := by
  revert n; decide

theorem pack_file_has_a_fixed_name : isFixedName packName = true := by
  decide
