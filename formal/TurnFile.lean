/-
  Data invariants for open_turn_at and look_again in crates/rfc9162-tiles/src/turn.rs.
-/

inductive Opener where
  | look
  | create
  | opened
  | missing
  deriving DecidableEq, Repr

structure TurnFile where
  directory : Bool
  file : Bool
  first : Opener
  second : Opener
  deriving DecidableEq, Repr

def turnFileInit : TurnFile :=
  { directory := true, file := false, first := .look, second := .look }

def afterCreate (s : TurnFile) : Opener :=
  if !s.directory then .missing
  else if !s.file then .opened
  else .look

def turnFileNext (s : TurnFile) : List TurnFile :=
  let found := if s.file then Opener.opened else .create
  let looks :=
    (if s.first = .look then [{ s with first := found }] else []) ++
    (if s.second = .look then [{ s with second := found }] else [])
  let creates :=
    (if s.first = .create then
      [{ s with first := afterCreate s, file := s.directory }] else []) ++
    (if s.second = .create then
      [{ s with second := afterCreate s, file := s.directory }] else [])
  looks ++ creates ++ [{ s with directory := false, file := false }]

def missingMeansGone (s : TurnFile) : Bool :=
  !s.directory || (s.first != .missing && s.second != .missing)

theorem no_opener_begins_missing : missingMeansGone turnFileInit = true := by
  decide

theorem missing_means_gone (s : TurnFile) (kept : missingMeansGone s = true) :
    (turnFileNext s).all missingMeansGone = true := by
  revert kept
  rcases s with ⟨directory, file, first, second⟩
  cases directory <;> cases file <;> cases first <;> cases second <;> decide
