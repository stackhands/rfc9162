---- MODULE TurnFile ----
\* Models open_turn_at and look_again in crates/rfc9162-tiles/src/turn.rs.
\* Two openers want the file a turn locks, which is not there yet.
\* Exclusive creates a missing file in a call of its own.
\* Without it one call opens or creates, as the kernel of macOS does it.
\* GoneEnds ends an opener whose directory is gone.

EXTENDS Naturals

CONSTANTS Exclusive, GoneEnds

VARIABLES directory, file, opener, looks

vars == <<directory, file, opener, looks>>

Openers == {"first", "second"}

Init ==
    /\ directory = TRUE
    /\ file = FALSE
    /\ opener = [o \in Openers |-> "look"]
    /\ looks = [o \in Openers |-> 0]

Look(o) ==
    /\ opener[o] = "look"
    /\ looks' = [looks EXCEPT ![o] = @ + 1]
    /\ opener' = [opener EXCEPT ![o] = IF file THEN "opened" ELSE "create"]
    /\ UNCHANGED <<directory, file>>

Created(o) ==
    IF ~directory
    THEN IF GoneEnds THEN "missing" ELSE "look"
    ELSE IF ~file
    THEN "opened"
    ELSE IF Exclusive THEN "look" ELSE "missing"

Create(o) ==
    /\ opener[o] = "create"
    /\ opener' = [opener EXCEPT ![o] = Created(o)]
    /\ file' = directory
    /\ UNCHANGED <<directory, looks>>

RemoveDirectory ==
    /\ directory
    /\ directory' = FALSE
    /\ file' = FALSE
    /\ UNCHANGED <<opener, looks>>

Done ==
    /\ \A o \in Openers : opener[o] \in {"opened", "missing"}
    /\ UNCHANGED vars

Next == (\E o \in Openers : Look(o) \/ Create(o)) \/ RemoveDirectory \/ Done
Spec == Init /\ [][Next]_vars

MissingMeansGone ==
    \A o \in Openers : opener[o] = "missing" => ~directory

TwoLooks ==
    \A o \in Openers : looks[o] <= 2
====
