---- MODULE StorePath ----
\* Models PosixStore path open in crates/rfc9162-tiles/src/store.rs.

EXTENDS Naturals

CONSTANTS FollowLink, SkipFile

VARIABLES parent, name, phase

vars == <<parent, name, phase>>

Kind == {"dir", "file", "symlink", "absent"}

Init ==
    /\ parent \in Kind
    /\ name \in Kind
    /\ phase = "closed"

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
    /\ UNCHANGED <<parent, name>>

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
====
