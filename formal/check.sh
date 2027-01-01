#!/usr/bin/env bash
set -eu
cd "$(cd "$(dirname "$0")" && pwd)"
version="$(lean --version)"
printf '%s\n' "$version"
case "$version" in
  *"version 4.34.1,"*) ;;
  *) echo "lean --version did not report Lean version 4.34.1" >&2; exit 1 ;;
esac
lean_ok() {
  lean "$1"
}
lean_broken() {
  local out status
  set +e
  out="$(lean "$1" 2>&1)"
  status=$?
  set -e
  printf '%s\n' "$out"
  if [ "$status" -eq 0 ]; then
    echo "broken Lean file $1 was accepted" >&2
    return 1
  fi
  case "$out" in
    *"is false"*) ;;
    *) echo "broken Lean file $1 did not report is false" >&2; return 1 ;;
  esac
}
lean_ok Merkle.lean
lean_broken broken/LeafNode.lean
lean_broken broken/SplitHalf.lean
lean_broken broken/InclusionSides.lean
lean_broken broken/InclusionLeftover.lean
lean_broken broken/ConsistencyRewrite.lean
lean_broken broken/ConsistencySeed.lean
lean_ok StorePath.lean
lean_broken StorePath-broken-link.lean
lean_broken StorePath-broken-file.lean
lean_broken StorePath-broken-swap.lean
lean_broken StorePath-broken-follow.lean
lean_broken StorePath-broken-turn.lean
lean_ok TurnFile.lean
lean_broken TurnFile-broken-create.lean
lean_ok DirSync.lean
lean_broken DirSync-broken.lean
lean_ok SplitPoint.lean
lean_broken SplitPoint-broken-short.lean
lean_broken SplitPoint-broken-wide.lean
lean_broken SplitPoint-broken-below.lean
lean_broken SplitPoint-broken-three.lean
lean_broken SplitPoint-broken-high.lean
lean_ok HistoryLast.lean
lean_broken HistoryLast-broken.lean
lean_ok TreeUnder.lean
lean_broken TreeUnder-broken.lean
lean_broken TreeUnder-broken-narrow.lean
lean_broken TreeUnder-broken-order.lean
lean_ok FuzzInputs.lean
lean_broken FuzzInputs-broken-input.lean
lean_broken FuzzInputs-broken-limit.lean
lean_broken FuzzInputs-broken-corpus.lean
lean_broken FuzzInputs-broken-pack.lean
lean_broken FuzzInputs-broken-name.lean
cd ..
jar="${TLA2TOOLS:-tla2tools.jar}"
mkdir -p .formal-tlc
tlc=(java -cp "$jar" tlc2.TLC)
# TLC can return one after printing its help. Verify the option list
# before using it. A missing Java runtime or a bad jar is still an error.
help_status=0
usage="$("${tlc[@]}" -help 2>&1)" || help_status=$?
if ((help_status > 1)) || [[ "$usage" != *-workers* || "$usage" != *-nowarning* ]]; then
  printf '%s\n' "$usage" >&2
  exit 1
fi
tlc+=(-workers 1 -nowarning)
if [[ "$usage" == *noGenerateSpecTE* ]]; then
  tlc+=(-noGenerateSpecTE)
fi
tlc_ok() {
  local out status spec
  spec="${3:-AppendCheckpoint.tla}"
  set +e
  out="$("${tlc[@]}" -metadir ".formal-tlc/$2" -config "formal/$1" "formal/$spec" 2>&1)"
  status=$?
  set -e
  printf '%s\n' "$out"
  if [ "$status" -ne 0 ]; then
    echo "Temporal Logic of Actions check $1 failed" >&2
    return 1
  fi
  case "$out" in
    *"Model checking completed. No error has been found."*) ;;
    *) echo "Temporal Logic of Actions check $1 did not finish" >&2; return 1 ;;
  esac
}
tlc_broken() {
  local out status spec
  spec="${4:-AppendCheckpoint.tla}"
  set +e
  out="$("${tlc[@]}" -metadir ".formal-tlc/$3" -config "formal/$1" "formal/$spec" 2>&1)"
  status=$?
  set -e
  printf '%s\n' "$out"
  if [ "$status" -eq 0 ]; then
    echo "broken Temporal Logic of Actions config $1 was accepted" >&2
    return 1
  fi
  case "$out" in
    *"Invariant $2 is violated."*) ;;
    *) echo "broken Temporal Logic of Actions config $1 did not report Invariant $2 is violated." >&2; return 1 ;;
  esac
}
tlc_progress() {
  local status=0
  "${tlc[@]}" -metadir ".formal-tlc/$1" -config "formal/$1.cfg" \
    formal/AppendCheckpoint.tla || status=$?
  printf '%s exit %s (expected %s)\n' "$1" "$status" "$2"
  if (( status != $2 )); then
    return 1
  fi
}
tlc_ok AppendCheckpoint.cfg AppendCheckpoint
tlc_progress AppendCheckpoint-progress 0
tlc_progress AppendCheckpoint-stalled-writer 13
tlc_progress AppendCheckpoint-stalled-reopen 13
tlc_broken AppendCheckpoint-broken-state.cfg StateCovered AppendCheckpoint-broken-state
tlc_broken AppendCheckpoint-broken-checkpoint.cfg CheckpointExtends AppendCheckpoint-broken-checkpoint
tlc_broken AppendCheckpoint-broken-shrink.cfg CheckpointMonotone AppendCheckpoint-broken-shrink
tlc_broken AppendCheckpoint-broken-torn.cfg TornIsolated AppendCheckpoint-broken-torn
tlc_broken AppendCheckpoint-broken-cleanup.cfg CleanupKeeps AppendCheckpoint-broken-cleanup
tlc_broken AppendCheckpoint-broken-index.cfg StateCovered AppendCheckpoint-broken-index
tlc_ok StorePath.cfg StorePath StorePath.tla
tlc_broken StorePath-broken-link.cfg SymlinkIsNotRead StorePath-broken-link StorePath.tla
tlc_broken StorePath-broken-file.cfg FileIsRead StorePath-broken-file StorePath.tla
tlc_ok StorePath-swap.cfg StorePath-swap StorePath.tla
tlc_broken StorePath-broken-swap.cfg NoOutsideFile StorePath-broken-swap StorePath.tla
tlc_ok StorePath-turn.cfg StorePath-turn StorePath.tla
tlc_broken StorePath-broken-turn.cfg OneTurn StorePath-broken-turn StorePath.tla
tlc_ok TurnFile.cfg TurnFile TurnFile.tla
tlc_broken TurnFile-broken-create.cfg MissingMeansGone TurnFile-broken-create TurnFile.tla
tlc_broken TurnFile-broken-gone.cfg TwoLooks TurnFile-broken-gone TurnFile.tla
tlc_ok DirSync.cfg DirSync DirSync.tla
tlc_broken DirSync-broken.cfg NewDirectoriesSurvive DirSync-broken DirSync.tla
tlc_ok SplitPoint.cfg SplitPoint SplitPoint.tla
tlc_broken SplitPoint-overflow.cfg NoOverflow SplitPoint-overflow SplitPoint.tla
tlc_broken SplitPoint-short.cfg SplitIsBelow SplitPoint-short SplitPoint.tla
tlc_ok HistoryLast.cfg HistoryLast HistoryLast.tla
tlc_broken HistoryLast-broken.cfg WritesNothing HistoryLast-broken HistoryLast.tla
tlc_broken HistoryLast-broken-oldest.cfg SelectionIsNewest HistoryLast-broken-oldest HistoryLast.tla
tlc_ok TreeUnder.cfg TreeUnder TreeUnder.tla
tlc_broken TreeUnder-broken.cfg WritesNothing TreeUnder-broken TreeUnder.tla
tlc_broken TreeUnder-broken-order.cfg KeepsOrder TreeUnder-broken-order TreeUnder.tla
tlc_broken TreeUnder-broken-slash.cfg SelectedBelow TreeUnder-broken-slash TreeUnder.tla
tlc_broken TreeUnder-broken-narrow.cfg EveryBelowSelected TreeUnder-broken-narrow TreeUnder.tla
tlc_ok FuzzInputs.cfg FuzzInputs FuzzInputs.tla
tlc_broken FuzzInputs-broken-type.cfg TypeOK FuzzInputs-broken-type FuzzInputs.tla
tlc_broken FuzzInputs-broken-input.cfg InputIsCut FuzzInputs-broken-input FuzzInputs.tla
tlc_broken FuzzInputs-broken-limit.cfg LimitIsBounded FuzzInputs-broken-limit FuzzInputs.tla
tlc_broken FuzzInputs-broken-corpus.cfg CorpusThenEmpty FuzzInputs-broken-corpus FuzzInputs.tla
tlc_broken FuzzInputs-broken-pack.cfg PackIsCut FuzzInputs-broken-pack FuzzInputs.tla
tlc_broken FuzzInputs-broken-name.cfg PackNameIsFixed FuzzInputs-broken-name FuzzInputs.tla
RFC9162_FORMAL=1 cargo test --locked -p rfc9162-checks --test comparator -- --nocapture
