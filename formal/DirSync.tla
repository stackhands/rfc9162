---- MODULE DirSync ----
\* Models ensure in crates/rfc9162-tiles/src/store.rs.

EXTENDS Naturals

CONSTANT SyncParents

VARIABLES phase, existingSynced, middleSynced

vars == <<phase, existingSynced, middleSynced>>

Init ==
    /\ phase = "start"
    /\ existingSynced = FALSE
    /\ middleSynced = FALSE

Create ==
    /\ phase = "start"
    /\ phase' = "created"
    /\ UNCHANGED <<existingSynced, middleSynced>>

SyncMiddle ==
    /\ phase = "created"
    /\ middleSynced' = SyncParents
    /\ phase' = "middle"
    /\ UNCHANGED existingSynced

SyncExisting ==
    /\ phase = "middle"
    /\ existingSynced' = SyncParents
    /\ phase' = "returned"
    /\ UNCHANGED middleSynced

Crash ==
    /\ phase = "returned"
    /\ phase' = "crashed"
    /\ UNCHANGED <<existingSynced, middleSynced>>

Done ==
    /\ phase = "crashed"
    /\ UNCHANGED vars

Next == Create \/ SyncMiddle \/ SyncExisting \/ Crash \/ Done
Spec == Init /\ [][Next]_vars

NewDirectoriesSurvive ==
    phase # "crashed" \/ (existingSynced /\ middleSynced)
====
