/-
  Models last_entries in crates/rfc9162-log/src/sidecar.rs.
  A count that does not fit in usize keeps every entry, and min does the same.
-/

def pathEntries : List Nat := [10, 20, 30, 40, 50]

def newestCount : Nat := 2

def selectLast (entries : List Nat) (n : Nat) : List Nat :=
  entries.drop (entries.length - min n entries.length)

def omitted (entries selected : List Nat) : List Nat :=
  entries.filter fun age => !selected.contains age

def olderThanSelected (old : Nat) (selected : List Nat) : Bool :=
  selected.all fun kept => Nat.blt old kept

theorem selection_holds_at_most_n_and_omits_only_older :
    ((selectLast pathEntries newestCount).length ≤ newestCount)
      ∧ ((omitted pathEntries (selectLast pathEntries newestCount)).all
          (fun old => olderThanSelected old (selectLast pathEntries newestCount)) = true)
      ∧ ((selectLast pathEntries 0).length ≤ 0)
      ∧ ((omitted pathEntries (selectLast pathEntries 0)).all
          (fun old => olderThanSelected old (selectLast pathEntries 0)) = true)
      ∧ ((selectLast pathEntries 9).length ≤ 9)
      ∧ ((omitted pathEntries (selectLast pathEntries 9)).all
          (fun old => olderThanSelected old (selectLast pathEntries 9)) = true) := by
  decide

theorem selection_holds_at_most_n_any (entries : List Nat) (n : Nat) :
    (selectLast entries n).length ≤ n := by
  unfold selectLast
  rw [List.length_drop]
  omega

theorem selection_is_suffix_any (entries : List Nat) (n : Nat) :
    ∃ k, k ≤ entries.length ∧
      selectLast entries n = entries.drop k ∧
      (selectLast entries n).length = min n entries.length := by
  refine ⟨entries.length - min n entries.length, ?_, ?_, ?_⟩
  · omega
  · unfold selectLast
    rfl
  · unfold selectLast
    rw [List.length_drop]
    omega
