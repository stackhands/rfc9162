---- MODULE SplitPoint ----
\* Models split_point in crates/rfc9162/src/lib.rs.

EXTENDS Naturals

CONSTANT Mode

VARIABLES width, split, phase

vars == <<width, split, phase>>

Word == 16

LargestBelow(w) ==
    IF w <= 2 THEN 1
    ELSE IF w <= 4 THEN 2
    ELSE IF w <= 8 THEN 4
    ELSE 8

Init ==
    /\ width \in 2..15
    /\ split = 1
    /\ phase = "start"

Shift ==
    /\ Mode = "shift"
    /\ phase = "start"
    /\ split' = LargestBelow(width)
    /\ phase' = "done"
    /\ UNCHANGED width

Short ==
    /\ Mode = "short"
    /\ phase = "start"
    /\ split' = 1
    /\ phase' = "done"
    /\ UNCHANGED width

Double ==
    /\ Mode = "double"
    /\ phase = "start"
    /\ split * 2 < Word
    /\ split * 2 < width
    /\ split' = split * 2
    /\ UNCHANGED <<width, phase>>

Finish ==
    /\ Mode = "double"
    /\ phase = "start"
    /\ split * 2 < Word
    /\ split * 2 >= width
    /\ phase' = "done"
    /\ UNCHANGED <<width, split>>

Overflow ==
    /\ Mode = "double"
    /\ phase = "start"
    /\ split * 2 >= Word
    /\ phase' = "overflow"
    /\ UNCHANGED <<width, split>>

Done ==
    /\ phase \in {"done", "overflow"}
    /\ UNCHANGED vars

Next == Shift \/ Short \/ Double \/ Finish \/ Overflow \/ Done
Spec == Init /\ [][Next]_vars

SplitIsBelow ==
    phase = "done" =>
        /\ split < width
        /\ split * 2 >= width
        /\ split \in {1, 2, 4, 8}

NoOverflow == phase # "overflow"

WidthBound == width \in 2..15
====
