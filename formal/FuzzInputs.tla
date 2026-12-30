---- MODULE FuzzInputs ----
\* Models bounded, limit_from, inputs, replay, pack_file and PACK_NAME in checks/src/fuzz_harness.rs.
\* The bounds are scaled down so that TLC can enumerate every input length.

EXTENDS Naturals, Sequences

CONSTANTS Uncut, Unbounded, SkipEmpty, UncutPack, Climb, BadPhase

VARIABLES phase, setting, limit, fed, ran, packLen, packName

vars == <<phase, setting, limit, fed, ran, packLen, packName>>

MaxInput == 3
DefaultLimit == 1
MaxLimit == 2
MaxPack == 2
Corpus == <<1, 2>>
Empty == 0

LimitFrom(s) ==
    IF Unbounded \/ (1 <= s /\ s <= MaxLimit) THEN s ELSE DefaultLimit

Bounded(len) ==
    IF Uncut \/ len <= MaxInput THEN len ELSE MaxInput

PackRead(len) ==
    IF UncutPack \/ Bounded(len) <= MaxPack THEN Bounded(len) ELSE MaxPack

Inputs ==
    (IF SkipEmpty THEN Corpus ELSE Append(Corpus, Empty)) \o [i \in 1..limit |-> 3]

Init ==
    /\ phase = "start"
    /\ setting \in 0..3
    /\ limit = DefaultLimit
    /\ fed = <<>>
    /\ ran = 0
    /\ packLen = 0
    /\ packName = "pack"

Start ==
    /\ phase = "start"
    /\ phase' = IF BadPhase THEN "idle" ELSE "replay"
    /\ limit' = LimitFrom(setting)
    /\ UNCHANGED <<setting, fed, ran, packLen, packName>>

Feed ==
    /\ phase = "replay"
    /\ ran < Len(Inputs)
    /\ \E len \in 0..4 :
        /\ fed' = Append(fed, [seed |-> Inputs[ran + 1], len |-> Bounded(len)])
        /\ packLen' = PackRead(len)
    /\ ran' = ran + 1
    /\ packName' = IF Climb THEN "../pack" ELSE "pack"
    /\ UNCHANGED <<phase, setting, limit>>

Finish ==
    /\ phase = "replay"
    /\ ran = Len(Inputs)
    /\ phase' = "done"
    /\ UNCHANGED <<setting, limit, fed, ran, packLen, packName>>

Hold ==
    /\ phase \in {"done", "idle"}
    /\ UNCHANGED vars

Next == Start \/ Feed \/ Finish \/ Hold
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"start", "replay", "done"}
    /\ ran = Len(fed)

InputIsCut == \A i \in DOMAIN fed : fed[i].len <= MaxInput

LimitIsBounded == 1 <= limit /\ limit <= MaxLimit

CorpusThenEmpty ==
    /\ \A i \in DOMAIN fed : i <= Len(Corpus) => fed[i].seed = Corpus[i]
    /\ Len(fed) > Len(Corpus) => fed[Len(Corpus) + 1].seed = Empty
    /\ phase = "done" => ran = Len(Corpus) + 1 + limit

PackIsCut == packLen <= MaxPack

PackNameIsFixed == packName = "pack"
====
