inductive StateDir where
  | old
  | new
  deriving DecidableEq, Repr, BEq

inductive TurnPhase where
  | idle
  | waiting
  | holding
  | interrupted
  | released
  deriving DecidableEq, Repr, BEq

structure TurnState where
  named : StateDir
  replaced : Bool
  waiter : TurnPhase
  waiterDir : StateDir
  newcomer : TurnPhase
  newcomerDir : StateDir
  deriving DecidableEq, Repr, BEq

def turnInit : TurnState :=
  { named := .old, replaced := false, waiter := .idle, waiterDir := .old,
    newcomer := .idle, newcomerDir := .old }

def turnHolders (s : TurnState) : Nat :=
  (if s.waiter = .holding then 1 else 0) + (if s.newcomer = .holding then 1 else 0)

def turnFree (s : TurnState) (d : StateDir) : Bool :=
  !(decide (s.waiter = .holding ∧ s.waiterDir = d)) &&
  !(decide (s.newcomer = .holding ∧ s.newcomerDir = d))

def afterWait (_recheck : Bool) (_held _named : StateDir) : TurnPhase :=
  .holding

def turnNext (recheck : Bool) (s : TurnState) : List TurnState :=
  let openWaiter :=
    if s.waiter = .idle then [{ s with waiter := .waiting, waiterDir := s.named }] else []
  let openNewcomer :=
    if s.newcomer = .idle then [{ s with newcomer := .waiting, newcomerDir := s.named }] else []
  let replace :=
    if !s.replaced && (s.waiter = .waiting || s.newcomer = .waiting) then
      [{ s with named := .new, replaced := true }]
    else []
  let takeWaiter :=
    if s.waiter = .waiting && turnFree s s.waiterDir then
      [{ s with waiter := afterWait recheck s.waiterDir s.named }]
    else []
  let takeNewcomer :=
    if s.newcomer = .waiting && turnFree s s.newcomerDir then
      [{ s with newcomer := afterWait recheck s.newcomerDir s.named }]
    else []
  let releaseWaiter :=
    if s.waiter = .holding then [{ s with waiter := .released }] else []
  let releaseNewcomer :=
    if s.newcomer = .holding then [{ s with newcomer := .released }] else []
  openWaiter ++ openNewcomer ++ replace ++ takeWaiter ++ takeNewcomer ++
    releaseWaiter ++ releaseNewcomer

def turnReach (recheck : Bool) : Nat → List TurnState
  | 0 => [turnInit]
  | n + 1 =>
    let seen := turnReach recheck n
    (seen ++ seen.flatMap (turnNext recheck)).eraseDups

def oneTurn (recheck : Bool) (n : Nat) : Bool :=
  (turnReach recheck n).all fun s => decide (turnHolders s ≤ 1)

theorem replaced_state_keeps_one_turn : oneTurn true 8 = true := by
  decide
