---- MODULE TreeUnder ----
\* Models is_below and under_dir in crates/rfc9162-log/src/sidecar.rs.
\* Each path is a sequence of characters.

EXTENDS Naturals, Sequences

CONSTANTS Writes, Reverse, IgnoreSlash, Narrow

VARIABLES phase, store, selected, cursor

vars == <<phase, store, selected, cursor>>

Slash == "/"

Rows == <<
    <<"h", "o">>,
    <<"s", "s", "h">>,
    <<"s", "s", "h", "/", "k">>,
    <<"s", "s", "h", "/", "s">>,
    <<"s", "s", "h", "d", "/", "o">>
>>

Dir == <<"s", "s", "h">>

Below(p) ==
    /\ Len(p) > Len(Dir)
    /\ SubSeq(p, 1, Len(Dir)) = Dir
    /\ (IgnoreSlash \/ p[Len(Dir) + 1] = Slash)
    /\ (~Narrow \/ Len(p) > Len(Dir) + 2)

Init ==
    /\ phase = "scan"
    /\ store = Rows
    /\ selected = <<>>
    /\ cursor = 1

Scan ==
    /\ phase = "scan"
    /\ cursor <= Len(store)
    /\ selected' = IF Below(store[cursor])
                   THEN IF Reverse THEN <<store[cursor]>> \o selected
                   ELSE Append(selected, store[cursor])
                   ELSE selected
    /\ cursor' = cursor + 1
    /\ UNCHANGED <<phase, store>>

Finish ==
    /\ phase = "scan"
    /\ cursor > Len(store)
    /\ phase' = "done"
    /\ store' = IF Writes THEN Append(store, Dir) ELSE store
    /\ UNCHANGED <<selected, cursor>>

Hold ==
    /\ phase = "done"
    /\ UNCHANGED vars

Next == Scan \/ Finish \/ Hold
Spec == Init /\ [][Next]_vars

Position(p) == CHOOSE i \in DOMAIN Rows : Rows[i] = p

WritesNothing == store = Rows

KeepsOrder ==
    \A i, j \in DOMAIN selected :
        i < j => Position(selected[i]) < Position(selected[j])

EveryBelowSelected ==
    phase = "done" =>
        \A i \in DOMAIN Rows :
            (/\ Len(Rows[i]) > Len(Dir)
             /\ SubSeq(Rows[i], 1, Len(Dir)) = Dir
             /\ Rows[i][Len(Dir) + 1] = Slash)
            => (\E j \in DOMAIN selected : selected[j] = Rows[i])

SelectedBelow ==
    \A i \in DOMAIN selected :
        /\ Len(selected[i]) > Len(Dir)
        /\ SubSeq(selected[i], 1, Len(Dir)) = Dir
        /\ selected[i][Len(Dir) + 1] = Slash
====
