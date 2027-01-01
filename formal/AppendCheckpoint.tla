---- MODULE AppendCheckpoint ----
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
  MaxSize,
  BundleWidth,
  StateLast,
  GuardCheckpoint,
  ShrinkCheckpoint,
  QuarantineTorn,
  KeepAppendOnCleanup,
  IndexOnSeal

VARIABLES
  phase,
  state,
  bundles,
  tiles,
  index,
  mem,
  pending,
  ckpt,
  ckptFloor,
  outcome

vars == <<phase, state, bundles, tiles, index, mem, pending, ckpt, ckptFloor, outcome>>

Entries == {1, 2}

Prefix(a, b) == Len(a) <= Len(b) /\ a = SubSeq(b, 1, Len(a))

Sealed(s) == SubSeq(s, 1, Len(s) - (Len(s) % BundleWidth))

IndexOf(s) == IF IndexOnSeal THEN Sealed(s) ELSE s

Logs == UNION {[1..n -> Entries] : n \in 0..MaxSize}

Init ==
  /\ phase = "idle"
  /\ state = << >>
  /\ bundles = << >>
  /\ tiles = << >>
  /\ index = << >>
  /\ mem = << >>
  /\ pending = 0
  /\ ckpt = << >>
  /\ ckptFloor = 0
  /\ outcome = "ok"

TypeOK ==
  /\ phase \in {"idle", "bundles", "tiles", "index", "state", "cleanup", "crashed", "early", "earlytiles", "earlyindex"}
  /\ state \in Logs
  /\ bundles \in Logs
  /\ tiles \in Logs
  /\ index \in Logs
  /\ mem \in Logs
  /\ pending \in Entries \cup {0}
  /\ ckpt \in Logs
  /\ ckptFloor \in 0..MaxSize
  /\ outcome \in {"ok", "refused"}

BeginAppend ==
  /\ phase = "idle"
  /\ Len(state) < MaxSize
  /\ \E e \in Entries :
       /\ pending' = e
       /\ IF StateLast
            THEN /\ phase' = "bundles"
                 /\ state' = state
            ELSE /\ phase' = "early"
                 /\ state' = Append(state, e)
       /\ UNCHANGED <<bundles, tiles, index, mem, ckpt, ckptFloor, outcome>>

WriteBundles ==
  /\ phase = "bundles"
  /\ bundles' = Append(mem, pending)
  /\ phase' = "tiles"
  /\ UNCHANGED <<state, tiles, index, mem, pending, ckpt, ckptFloor, outcome>>

WriteTiles ==
  /\ phase = "tiles"
  /\ tiles' = Append(mem, pending)
  /\ phase' = "index"
  /\ UNCHANGED <<state, bundles, index, mem, pending, ckpt, ckptFloor, outcome>>

WriteIndex ==
  /\ phase = "index"
  /\ index' = IndexOf(Append(mem, pending))
  /\ phase' = "state"
  /\ UNCHANGED <<state, bundles, tiles, mem, pending, ckpt, ckptFloor, outcome>>

WriteState ==
  /\ phase = "state"
  /\ state' = Append(mem, pending)
  /\ mem' = Append(mem, pending)
  /\ phase' = "cleanup"
  /\ UNCHANGED <<bundles, tiles, index, pending, ckpt, ckptFloor, outcome>>

EarlyBundles ==
  /\ phase = "early"
  /\ bundles' = state
  /\ phase' = "earlytiles"
  /\ UNCHANGED <<state, tiles, index, mem, pending, ckpt, ckptFloor, outcome>>

EarlyTiles ==
  /\ phase = "earlytiles"
  /\ tiles' = state
  /\ phase' = "earlyindex"
  /\ UNCHANGED <<state, bundles, index, mem, pending, ckpt, ckptFloor, outcome>>

EarlyIndex ==
  /\ phase = "earlyindex"
  /\ index' = IndexOf(state)
  /\ mem' = state
  /\ phase' = "cleanup"
  /\ UNCHANGED <<state, bundles, tiles, pending, ckpt, ckptFloor, outcome>>

Cleanup ==
  /\ phase = "cleanup"
  /\ phase' = "idle"
  /\ pending' = 0
  /\ UNCHANGED <<state, bundles, tiles, index, mem, ckpt, ckptFloor, outcome>>

CleanupFails ==
  /\ phase = "cleanup"
  /\ phase' = "idle"
  /\ pending' = 0
  /\ IF KeepAppendOnCleanup
       THEN outcome' = "ok"
       ELSE outcome' = "refused"
  /\ UNCHANGED <<state, bundles, tiles, index, mem, ckpt, ckptFloor>>

Crash ==
  /\ phase \in {"bundles", "tiles", "index", "state", "cleanup", "early", "earlytiles", "earlyindex"}
  /\ phase' = "crashed"
  /\ UNCHANGED <<state, bundles, tiles, index, mem, pending, ckpt, ckptFloor, outcome>>

Reopen ==
  /\ phase = "crashed"
  /\ phase' = "idle"
  /\ pending' = 0
  /\ IF QuarantineTorn
       THEN /\ bundles' = state
            /\ tiles' = state
            /\ index' = IndexOf(state)
            /\ mem' = state
       ELSE /\ bundles' = bundles
            /\ tiles' = tiles
            /\ index' = index
            /\ mem' = IF Len(bundles) >= Len(state) THEN bundles ELSE state
  /\ UNCHANGED <<state, ckpt, ckptFloor, outcome>>

Checkpoint ==
  /\ phase = "idle"
  /\ IF GuardCheckpoint
     THEN /\ ckpt' = mem
          /\ ckptFloor' = Len(mem)
          /\ outcome' = "ok"
     ELSE /\ \E bad \in Logs :
            /\ ~Prefix(bad, mem)
            /\ ckpt' = bad
          /\ ckptFloor' = ckptFloor
          /\ outcome' = "ok"
  /\ UNCHANGED <<phase, state, bundles, tiles, index, mem, pending>>

Shrink ==
  /\ ShrinkCheckpoint
  /\ phase = "idle"
  /\ Len(ckpt) > 0
  /\ ckpt' = SubSeq(ckpt, 1, Len(ckpt) - 1)
  /\ UNCHANGED <<phase, state, bundles, tiles, index, mem, pending, ckptFloor, outcome>>

Next ==
  \/ BeginAppend
  \/ WriteBundles
  \/ WriteTiles
  \/ WriteIndex
  \/ WriteState
  \/ EarlyBundles
  \/ EarlyTiles
  \/ EarlyIndex
  \/ Cleanup
  \/ CleanupFails
  \/ Crash
  \/ Reopen
  \/ Checkpoint
  \/ Shrink

Spec == Init /\ [][Next]_vars

\* A writer may stop mid-append, and a crashed process needs a reopening
\* worker. Neither fairness condition forces an idle log to start work.
WriterStep ==
  \/ WriteBundles
  \/ WriteTiles
  \/ WriteIndex
  \/ WriteState
  \/ EarlyBundles
  \/ EarlyTiles
  \/ EarlyIndex
  \/ Cleanup
  \/ CleanupFails

WriterOnly == Spec /\ WF_vars(WriterStep)
RecoveryOnly == Spec /\ WF_vars(Reopen)
ProgressSpec == WriterOnly /\ WF_vars(Reopen)

ReturnsToIdle == (phase # "idle") ~> (phase = "idle" /\ pending = 0)

StateCovered ==
  /\ Prefix(state, bundles)
  /\ Prefix(state, tiles)
  /\ Prefix(Sealed(state), index)
  /\ Prefix(index, Sealed(bundles))

CheckpointExtends ==
  Prefix(ckpt, state)

CheckpointMonotone ==
  Len(ckpt) >= ckptFloor

TornIsolated ==
  phase = "idle" => (bundles = state /\ tiles = state /\ index = Sealed(state) /\ mem = state)

CleanupKeeps ==
  outcome = "ok"
====
