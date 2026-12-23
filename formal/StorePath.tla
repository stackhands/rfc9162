---- MODULE StorePath ----
\* Models PosixStore path open and turn in crates/rfc9162-tiles/src/store.rs.

EXTENDS Naturals

CONSTANTS FollowLink, SkipFile

VARIABLES parent, name, phase, held, swapped, outside, turnPhase,
          namedDir, replacedDir, waiterPc, waiterDir, newcomerPc, newcomerDir

vars == <<parent, name, phase, held, swapped, outside, turnPhase,
         namedDir, replacedDir, waiterPc, waiterDir, newcomerPc, newcomerDir>>

Kind == {"dir", "file", "symlink", "absent"}

Init ==
    /\ parent \in Kind
    /\ name \in Kind
    /\ phase = "closed"
    /\ held = FALSE
    /\ swapped = FALSE
    /\ outside = FALSE
    /\ turnPhase = "closed"
    /\ namedDir = "old"
    /\ replacedDir = FALSE
    /\ waiterPc = "idle"
    /\ waiterDir = "old"
    /\ newcomerPc = "idle"
    /\ newcomerDir = "old"

Open ==
    /\ phase = "closed"
    /\ IF parent = "symlink" /\ ~FollowLink
       THEN phase' = "refused"
       ELSE IF parent # "dir" /\ ~(parent = "symlink" /\ FollowLink)
       THEN phase' = "refused"
       ELSE IF name = "symlink" /\ ~FollowLink
       THEN phase' = "refused"
       ELSE IF (name = "file" /\ ~SkipFile) \/ (name = "symlink" /\ FollowLink)
       THEN phase' = "read"
       ELSE phase' = "refused"
    /\ UNCHANGED <<parent, name, held, swapped, outside, turnPhase,
                  namedDir, replacedDir, waiterPc, waiterDir, newcomerPc, newcomerDir>>

Done ==
    /\ phase \in {"refused", "read"}
    /\ UNCHANGED vars

Next == Open \/ Done
Spec == Init /\ [][Next]_vars

SymlinkIsNotRead ==
    (parent = "symlink" \/ name = "symlink") => phase # "read"

FileIsRead ==
    phase = "closed" \/ parent # "dir" \/ name # "file" \/ phase = "read"

ComponentBound == 1 \in 1..2

SwapInit ==
    /\ parent = "dir"
    /\ name = "file"
    /\ phase = "closed"
    /\ held = FALSE
    /\ swapped = FALSE
    /\ outside = FALSE
    /\ turnPhase = "closed"
    /\ namedDir = "old"
    /\ replacedDir = FALSE
    /\ waiterPc = "idle"
    /\ waiterDir = "old"
    /\ newcomerPc = "idle"
    /\ newcomerDir = "old"

Hold ==
    /\ turnPhase = "closed"
    /\ held' = TRUE
    /\ turnPhase' = "held"
    /\ UNCHANGED <<parent, name, phase, swapped, outside,
                  namedDir, replacedDir, waiterPc, waiterDir, newcomerPc, newcomerDir>>

SwapName ==
    /\ turnPhase \in {"closed", "held"}
    /\ swapped = FALSE
    /\ swapped' = TRUE
    /\ UNCHANGED <<parent, name, phase, held, outside, turnPhase,
                  namedDir, replacedDir, waiterPc, waiterDir, newcomerPc, newcomerDir>>

OpenHeld ==
    /\ turnPhase \in {"closed", "held"}
    /\ outside' = FALSE
    /\ turnPhase' = IF held THEN "opened" ELSE IF swapped THEN "refused" ELSE "opened"
    /\ UNCHANGED <<parent, name, phase, held, swapped,
                  namedDir, replacedDir, waiterPc, waiterDir, newcomerPc, newcomerDir>>

OpenFollow ==
    /\ turnPhase \in {"closed", "held"}
    /\ outside' = swapped
    /\ turnPhase' = "opened"
    /\ UNCHANGED <<parent, name, phase, held, swapped,
                  namedDir, replacedDir, waiterPc, waiterDir, newcomerPc, newcomerDir>>

SwapDone ==
    /\ turnPhase \in {"opened", "refused"}
    /\ UNCHANGED vars

SwapNext == Hold \/ SwapName \/ OpenHeld \/ SwapDone
BrokenSwapNext == Hold \/ SwapName \/ OpenFollow \/ SwapDone
SwapSpec == SwapInit /\ [][SwapNext]_vars
BrokenSwapSpec == SwapInit /\ [][BrokenSwapNext]_vars

NoOutsideFile == outside = FALSE

turnVars == <<parent, name, phase, held, swapped, outside, turnPhase,
             namedDir, replacedDir, waiterPc, waiterDir, newcomerPc, newcomerDir>>

TurnInit ==
    /\ parent = "dir"
    /\ name = "file"
    /\ phase = "closed"
    /\ held = FALSE
    /\ swapped = FALSE
    /\ outside = FALSE
    /\ turnPhase = "closed"
    /\ namedDir = "old"
    /\ replacedDir = FALSE
    /\ waiterPc = "idle"
    /\ waiterDir = "old"
    /\ newcomerPc = "idle"
    /\ newcomerDir = "old"

TurnFree(d) ==
    /\ ~(waiterPc = "holding" /\ waiterDir = d)
    /\ ~(newcomerPc = "holding" /\ newcomerDir = d)

AfterWait(recheck, heldDir) ==
    IF recheck /\ heldDir # namedDir THEN "interrupted" ELSE "holding"

WaiterOpen ==
    /\ waiterPc = "idle"
    /\ waiterDir' = namedDir
    /\ waiterPc' = "waiting"
    /\ UNCHANGED <<parent, name, phase, held, swapped, outside, turnPhase,
                  namedDir, replacedDir, newcomerPc, newcomerDir>>

NewcomerOpen ==
    /\ newcomerPc = "idle"
    /\ newcomerDir' = namedDir
    /\ newcomerPc' = "waiting"
    /\ UNCHANGED <<parent, name, phase, held, swapped, outside, turnPhase,
                  namedDir, replacedDir, waiterPc, waiterDir>>

ReplaceDuringWait ==
    /\ ~replacedDir
    /\ (waiterPc = "waiting" \/ newcomerPc = "waiting")
    /\ namedDir' = "new"
    /\ replacedDir' = TRUE
    /\ UNCHANGED <<parent, name, phase, held, swapped, outside, turnPhase,
                  waiterPc, waiterDir, newcomerPc, newcomerDir>>

WaiterTake(recheck) ==
    /\ waiterPc = "waiting"
    /\ TurnFree(waiterDir)
    /\ waiterPc' = AfterWait(recheck, waiterDir)
    /\ UNCHANGED <<parent, name, phase, held, swapped, outside, turnPhase,
                  namedDir, replacedDir, waiterDir, newcomerPc, newcomerDir>>

NewcomerTake(recheck) ==
    /\ newcomerPc = "waiting"
    /\ TurnFree(newcomerDir)
    /\ newcomerPc' = AfterWait(recheck, newcomerDir)
    /\ UNCHANGED <<parent, name, phase, held, swapped, outside, turnPhase,
                  namedDir, replacedDir, waiterPc, waiterDir, newcomerDir>>

WaiterRelease ==
    /\ waiterPc = "holding"
    /\ waiterPc' = "released"
    /\ UNCHANGED <<parent, name, phase, held, swapped, outside, turnPhase,
                  namedDir, replacedDir, waiterDir, newcomerPc, newcomerDir>>

NewcomerRelease ==
    /\ newcomerPc = "holding"
    /\ newcomerPc' = "released"
    /\ UNCHANGED <<parent, name, phase, held, swapped, outside, turnPhase,
                  namedDir, replacedDir, waiterPc, waiterDir, newcomerDir>>

TurnDone ==
    /\ waiterPc \in {"holding", "interrupted", "released"}
    /\ newcomerPc \in {"holding", "interrupted", "released"}
    /\ UNCHANGED turnVars

TurnNext(recheck) ==
    \/ WaiterOpen
    \/ NewcomerOpen
    \/ ReplaceDuringWait
    \/ WaiterTake(recheck)
    \/ NewcomerTake(recheck)
    \/ WaiterRelease
    \/ NewcomerRelease
    \/ TurnDone

TurnSpec == TurnInit /\ [][TurnNext(TRUE)]_turnVars
BrokenTurnSpec == TurnInit /\ [][TurnNext(FALSE)]_turnVars

OneTurn ==
    (IF waiterPc = "holding" THEN 1 ELSE 0) + (IF newcomerPc = "holding" THEN 1 ELSE 0) <= 1
====
