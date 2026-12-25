---- MODULE HistoryLast ----
\* Models last_entries in crates/rfc9162-log/src/sidecar.rs.

EXTENDS Naturals, Sequences

CONSTANTS Limit, Writes, KeepOldest

VARIABLES phase, store, selected

vars == <<phase, store, selected>>

Entries == <<1, 2, 3, 4>>

Min(a, b) == IF a < b THEN a ELSE b

Newest(seq, n) ==
    LET keep == Min(n, Len(seq))
    IN IF keep = 0 THEN <<>>
       ELSE SubSeq(seq, Len(seq) - keep + 1, Len(seq))

Oldest(seq, n) ==
    LET keep == Min(n, Len(seq))
    IN IF keep = 0 THEN <<>>
       ELSE SubSeq(seq, 1, keep)

Init ==
    /\ phase = "ready"
    /\ store = Entries
    /\ selected = <<>>

Select ==
    /\ phase = "ready"
    /\ selected' = IF KeepOldest THEN Oldest(store, Limit) ELSE Newest(store, Limit)
    /\ phase' = "selected"
    /\ IF Writes THEN store' = Append(store, 0) ELSE UNCHANGED store

Hold ==
    /\ phase = "selected"
    /\ UNCHANGED vars

Next == Select \/ Hold
Spec == Init /\ [][Next]_vars

WritesNothing == store = Entries
SelectionIsNewest == phase = "selected" => selected = Newest(Entries, Limit)
====
