# Formal coverage

The sync commit is rfc9162 develop 4ba6727db24735d1215115963962e7e8d91744b8.

`formal/Merkle.lean` covers `leaf_hash`, `node_hash`, `root`, `inclusion_proof`, `verify_inclusion`, `consistency_proof` and `verify_consistency` in `crates/rfc9162/src/lib.rs`.
A hash is a free term, so equal terms stand for equal SHA-256 inputs.
The Lean 4 checks cover trees of at most 8 leaves.
`leaf_is_not_node` says a leaf hash is never an interior node hash.
`five_root_splits_at_four` says a five-leaf root splits at four.
`inclusion_complete_through_eight` says every leaf of a tree of 1 to 8 leaves has an inclusion path that `verify_inclusion` accepts.
`inclusion_leftover_refused` says an inclusion path with one extra node is refused.
`consistency_complete_through_eight` says every prefix of a tree of 1 to 8 leaves has a consistency path that `verify_consistency` accepts.
`consistency_rewrite_refused` says a rewritten old root is refused.
`consistency_power_seed` says a power-of-two old size is checked from the old root.

Each file in `formal/broken/` mutates one definition and keeps the theorems.
`formal/broken/LeafNode.lean` drops the interior-node domain, and `leaf_is_not_node` fails.
`formal/broken/SplitHalf.lean` splits a tree in half, and `five_root_splits_at_four` fails.
`formal/broken/InclusionSides.lean` drops the carried hash from the left-hand join, and `inclusion_complete_through_eight` fails.
`formal/broken/InclusionLeftover.lean` ignores a leftover inclusion node, and `inclusion_leftover_refused` fails.
`formal/broken/ConsistencyRewrite.lean` ignores the recomputed old root, and `consistency_rewrite_refused` fails.
`formal/broken/ConsistencySeed.lean` takes the seed from the path when the old size is a power of two, and `consistency_power_seed` fails.
Lean 4 must reject each broken file with the output "is false".

Lean 4 leaves the order of steps to the Temporal Logic of Actions model.
`formal/AppendCheckpoint.tla` covers `Writer::append_batch`, `Writer::write_batch`, `Writer::checkpoint` and `Writer::open` in `crates/rfc9162-tiles/src/log.rs`.
The model covers a log of at most 3 entries.
Each entry is 1 or 2.
A bundle seals at 2 entries in the model, and `TILE_WIDTH` is 256 in `crates/rfc9162-tiles/src/layout.rs`.
`append_batch` writes an index row only when a bundle seals, so a partial tail has no index row.
A crash keeps the in-flight entry until open.
Open leaves the index as the sealed prefix of the tree state.
`StateCovered` says the durable tree state is a prefix of the bundles and of the tiles.
`StateCovered` says the sealed prefix of the tree state is a prefix of the index.
`StateCovered` says the index is a prefix of the sealed prefix of the bundles.
`CheckpointExtends` says a published checkpoint is a prefix of the durable tree.
`CheckpointMonotone` says a published checkpoint stays at least as long as its published floor.
`TornIsolated` says an idle writer has bundles, tiles and memory equal to the tree state.
`TornIsolated` says the idle index equals the sealed prefix of the tree state.
`CleanupKeeps` says a cleanup failure leaves the append reported as a success.
The model is one writer from `Writer::open`.
`Writer::open_shared` appends through the same `Writer::write_batch` order.
`Writer::hold` repairs the log after a failed append.
The model records that repair as `Crash` and then `Reopen`.

The safety checks in `formal/AppendCheckpoint.cfg` make no fairness assumption.

`formal/AppendCheckpoint-progress.cfg` asks whether each started append returns
to idle with no pending entry. The model assumes that a continuously enabled
writer advances and a continuously enabled recovery worker reopens a crashed
log. It allows a crash at any write step and does not promise that the pending
entry survives it. The two stalled configurations drop one fairness assumption
at a time. Each must violate the single temporal property (TLC exit 13).

`formal/AppendCheckpoint-broken-state.cfg` writes the tree state before the bundles, and `StateCovered` fails.
`formal/AppendCheckpoint-broken-index.cfg` writes an index row on every append, and `StateCovered` fails.
`formal/AppendCheckpoint-broken-checkpoint.cfg` publishes a checkpoint outside the durable prefix, and `CheckpointExtends` fails.
`formal/AppendCheckpoint-broken-shrink.cfg` publishes a checkpoint and then shortens it, and `CheckpointMonotone` fails.
`formal/AppendCheckpoint-broken-torn.cfg` keeps bundles, tiles and index past the tree state on open, and `TornIsolated` fails.
`formal/AppendCheckpoint-broken-cleanup.cfg` reports a cleanup failure as a refused append, and `CleanupKeeps` fails.
Each broken configuration must report the named invariant as violated.

`pixi run formal` runs `formal/check.sh`, which runs the Lean 4, Temporal Logic of Actions and Comparator checks.
`lean` and `java` come from `PATH`.
`TLA2TOOLS` names `tla2tools.jar`.
One `lean --version` in `formal/` finishes before the other Lean 4 checks and must report version 4.34.1.
Install `elan` so that `lean` is on `PATH`.
`formal/lean-toolchain` pins `leanprover/lean4:v4.34.1`.
`elan` reads that pin from `formal/`.
The first Lean run needs the network to fetch that pin.
Install `java` for the Temporal Logic of Actions model checker.
From the top of the repository, pass that jar to the formal task:

```sh
TLA2TOOLS=/path/to/tla2tools.jar pixi run formal
```

## PosixStore paths

`formal/StorePath.lean` and `formal/StorePath.tla` cover `PosixStore` path open in `crates/rfc9162-tiles/src/store.rs`.
The functions are `get`, `put`, `create_new`, `delete`, `rename`, `list`, `exists` and `turn`.
On Unix each component below the root is opened from its parent directory.
A symbolic link is not followed.
The root path the caller passed may still be a link.
The store bound is one parent component and one final name.
Each component is one of four kinds: directory, regular file, symbolic link or absent.
That is 16 openings.

`symlink_parent_is_not_read` says a symbolic-link parent is not read.
`symlink_name_is_not_read` says a symbolic-link name is not read.
`regular_file_is_read` says a regular file under a directory is read.
`formal/StorePath-broken-link.lean` opens and reads a symbolic link, and `symlink_parent_is_not_read` fails.
`formal/StorePath-broken-file.lean` leaves a regular file unread, and `regular_file_is_read` fails.
Lean 4 must reject each broken file with the output "is false".

`SymlinkIsNotRead` says a symbolic link on the parent or the final name is not read.
`FileIsRead` says a regular file under a directory is read.
`formal/StorePath.cfg` sets `FollowLink` and `SkipFile` false.
`formal/StorePath-broken-link.cfg` sets `FollowLink` true, and `SymlinkIsNotRead` fails.
`formal/StorePath-broken-file.cfg` sets `SkipFile` true, and `FileIsRead` fails.
`createsOutside` is true only when the held descriptor is dropped.
`createsOutside` also needs an open that follows a swapped name.
`swap_creates_no_outside` says a turn with `followSwap` false creates files only inside the store.
`held_descriptor_creates_no_outside` says the held descriptor creates no outside file.
`formal/StorePath-broken-swap.lean` follows the swapped name, and `held_descriptor_creates_no_outside` fails.
`formal/StorePath-broken-follow.lean` creates an outside file when `followSwap` is false, and `swap_creates_no_outside` fails.
`NoOutsideFile` says the turn creates no file outside the store.
`formal/StorePath-swap.cfg` opens the held descriptor, and `NoOutsideFile` holds.
`formal/StorePath-broken-swap.cfg` follows the swapped name, and `NoOutsideFile` fails.
The swap bound is one directory name, one swap, and one open.

`afterWait` in `formal/StorePath.lean` covers the check of `.state` after `FileTurn::take_at` returns in `PosixStore::turn`.
`replaced_state_keeps_one_turn` says at most one writer holds the turn when `.state` is replaced during the wait.
`formal/StorePath-broken-turn.lean` keeps the turn without that check, and `replaced_state_keeps_one_turn` fails.
`AfterWait` in `formal/StorePath.tla` covers the same check.
`OneTurn` says at most one writer holds the turn.
`formal/StorePath-turn.cfg` checks `.state` again after the wait, and `OneTurn` holds.
`formal/StorePath-broken-turn.cfg` keeps the turn without that check, and `OneTurn` fails.
The turn bound is two writers, two directories, and one replacement of `.state` during a wait.
A replacement of `.state` after `turn` returns is outside this bound.
Two writers can then hold the turn, as on develop.
The eight-step check keeps one copy of each reached state.

## The file a turn locks

`formal/TurnFile.lean` and `formal/TurnFile.tla` cover `open_turn_at` and `look_again` in `crates/rfc9162-tiles/src/turn.rs`.
`formal/StorePath.tla` opens that file in one step, so no other opener comes in between.
Here an opener looks for the file, and creates it in a second step when there is none.
Between the two another opener can create the file, and somebody can remove the directory.
`no_opener_begins_missing` and `missing_means_gone` say an opener is told that there is no such file only when the directory is gone.
`missing_means_gone` checks each step from each state, so it holds after any number of steps.
`formal/TurnFile-broken-create.lean` opens or creates in one call as the kernel of macOS does it, and `missing_means_gone` fails.
`MissingMeansGone` says the same as `missing_means_gone`.
`TwoLooks` says an opener looks for the file at most twice.
`formal/TurnFile.cfg` creates the file in a call of its own, and both invariants hold.
`formal/TurnFile-broken-create.cfg` opens or creates in one call, and `MissingMeansGone` fails.
`formal/TurnFile-broken-gone.cfg` looks again when the directory is gone, and `TwoLooks` fails.
The bound is two openers, one file and one removal of the directory.

## New directories

`formal/DirSync.lean` and `formal/DirSync.tla` cover `ensure` in `crates/rfc9162-tiles/src/store.rs`.
`ensure` syncs each new directory and every parent up through the first directory that already existed.
`new_directories_survive_a_crash` says both new directories survive a crash.
`formal/DirSync-broken.lean` leaves those parents unsynced, and `new_directories_survive_a_crash` fails.
`NewDirectoriesSurvive` says a crash keeps both new directories.
`formal/DirSync.cfg` syncs those parents, and `NewDirectoriesSurvive` is kept.
`formal/DirSync-broken.cfg` leaves those parents unsynced, and `NewDirectoriesSurvive` fails.
The directory bound is one existing parent and two new directories below it.

## Split point

`formal/SplitPoint.lean` and `formal/SplitPoint.tla` cover `split_point` in `crates/rfc9162/src/lib.rs`.
`split_point` is the largest power of two strictly below the width.
The Lean 4 bound is every width from 2 through 2^64 - 1.
`splitPoint_below` says the shift stays below the width.
`splitPoint_covers` says twice the shift reaches the width.
`splitPoint_pow` says the shift is a power of two.
`splitPoint_largest` says every power of two below the width is at most the shift.
`formal/SplitPoint-broken-short.lean` forces the shift to 1, and `splitPoint_covers` and `splitPoint_largest` fail.
`formal/SplitPoint-broken-wide.lean` returns 0 above 2^63, and `above_the_high_bit`, `at_the_top_of_the_word`, `doubled_high_bit_does_not_fit_in_the_word` and `wrapped_loop_is_not_the_wide_split` fail.
`formal/SplitPoint-broken-below.lean` returns the width itself, and `splitPoint_below` fails.
`formal/SplitPoint-broken-three.lean` returns 3 above width 2, and `splitPoint_pow` fails.
`formal/SplitPoint-broken-high.lean` returns 2^63 at width 2^63, and `at_the_high_bit` fails.

The Temporal Logic of Actions split model uses a 4-bit word and widths 2 through 15.
A 64-bit word has the same shape at bit 63.
`SplitIsBelow` says a finished split is the largest power of two strictly below the width.
`NoOverflow` says forming `split * 2` never leaves the word.
`formal/SplitPoint.cfg` uses the shift.
`formal/SplitPoint-short.cfg` stops at 1, and `SplitIsBelow` fails.
`formal/SplitPoint-overflow.cfg` doubles, and `NoOverflow` fails.
Each broken configuration must report the named invariant as violated.

## Newest history entries

`formal/HistoryLast.lean` and `formal/HistoryLast.tla` cover `last_entries` in `crates/rfc9162-log/src/sidecar.rs`.
`last_entries` keeps the newest N entries of one path, oldest of those first.
`selection_holds_at_most_n_and_omits_only_older` says the selection holds at most N entries and that every omitted entry is older than every selected entry.
`formal/HistoryLast-broken.lean` keeps the oldest entries instead, and `selection_holds_at_most_n_and_omits_only_older` fails.
Lean 4 must reject that broken file with the output "is false".
`WritesNothing` says the selection leaves the stored entries unchanged.
`formal/HistoryLast.cfg` selects without writing, and `WritesNothing` holds.
`formal/HistoryLast-broken.cfg` appends an entry during the selection, and `WritesNothing` fails.
`selection_holds_at_most_n_any` says the selection holds at most N entries for any list.
`selection_is_suffix_any` says the selection is the suffix of any list whose length is the minimum of N and the list length.
`SelectionIsNewest` says a finished selection is the newest entries.
`formal/HistoryLast-broken-oldest.cfg` keeps the oldest entries, and `SelectionIsNewest` fails.
The history bound is one path and five entries in Lean 4, and four entries in the Temporal Logic of Actions model.

## Paths below a directory

`formal/TreeUnder.lean` and `formal/TreeUnder.tla` cover `is_below` and `under_dir` in `crates/rfc9162-log/src/sidecar.rs`.
`under_dir` keeps the rows of a tree whose paths lie below a directory.
`every_selected_path_lies_below` says every selected path starts with the directory followed by `/`.
`every_path_below_is_selected` says every live path below the directory is selected.
`under_dir_keeps_tree_order` and `nested_directory_selects_its_paths` name the selected rows.
`formal/TreeUnder-broken.lean` drops the slash after the directory, and `every_selected_path_lies_below` and `under_dir_keeps_tree_order` fail.
`formal/TreeUnder-broken-narrow.lean` keeps only a path with a second slash below the directory, and `every_path_below_is_selected`, `under_dir_keeps_tree_order` and `nested_directory_selects_its_paths` fail.
`formal/TreeUnder-broken-order.lean` reverses the selected rows, and `under_dir_keeps_tree_order` fails.
Lean 4 must reject each broken file with the output "is false".
`WritesNothing` says the selection leaves the stored rows unchanged.
`KeepsOrder` says the selected rows keep the order of the full tree.
`SelectedBelow` says every selected row lies below the directory.
`EveryBelowSelected` says a finished selection holds every stored row below the directory.
`formal/TreeUnder.cfg` selects without writing, and all four hold.
`formal/TreeUnder-broken.cfg` appends a row when the scan ends, and `WritesNothing` fails.
`formal/TreeUnder-broken-order.cfg` puts each selected row first, and `KeepsOrder` fails.
`formal/TreeUnder-broken-slash.cfg` drops the slash after the directory, and `SelectedBelow` fails.
`formal/TreeUnder-broken-narrow.cfg` drops a row whose only component below the directory is one character, and `EveryBelowSelected` fails.
The model holds six paths in Lean 4 and five paths in the Temporal Logic of Actions model.

### Overlap with fix/shared-open-race

The branch `fix/shared-open-race` also changes `formal/COVERAGE.md` and `formal/check.sh`.
That branch adds the section "The file a turn locks" before "New directories" and registers `TurnFile` after `StorePath`.
This section follows "Newest history entries", and `TreeUnder` is registered after `HistoryLast`.
The two branches add separate sections and separate checks, so git merges them without a conflict.

## Fuzz inputs

`formal/FuzzInputs.lean` and `formal/FuzzInputs.tla` cover the fuzz replay in `checks/src/fuzz_harness.rs`.
The items are `bounded`, `limit_from`, `inputs`, `replay`, `pack_file` and `PACK_NAME`.
`input_is_cut_to_max_input` says a target reads at most `MAX_INPUT` bytes.
`fuzz_limit_is_bounded` says the replay limit lies between 1 and `MAX_LIMIT`.
A setting outside that range gives `DEFAULT_LIMIT`.
`corpus_then_empty_replayed` says the replay feeds the seeds, then the empty input, then the mutations.
`pack_input_is_cut` says the pack target reads at most `MAX_PACK` bytes.
`pack_file_has_a_fixed_name` says the pack file name is one path component.
`formal/FuzzInputs-broken-input.lean` keeps the whole input, and `input_is_cut_to_max_input` fails.
`formal/FuzzInputs-broken-limit.lean` keeps any setting, and `fuzz_limit_is_bounded` fails.
`formal/FuzzInputs-broken-corpus.lean` drops the empty input, and `corpus_then_empty_replayed` fails.
`formal/FuzzInputs-broken-pack.lean` drops the pack bound, and `pack_input_is_cut` fails.
`formal/FuzzInputs-broken-name.lean` names a file outside the directory, and `pack_file_has_a_fixed_name` fails.
Lean 4 must reject each broken file with the output "is false".
The Temporal Logic of Actions model scales the bounds down.
`formal/FuzzInputs.cfg` is the accepted configuration.
It checks `TypeOK`, `InputIsCut`, `LimitIsBounded`, `CorpusThenEmpty`, `PackIsCut` and `PackNameIsFixed`.
`formal/FuzzInputs-broken-type.cfg` starts in an unknown phase, and `TypeOK` fails.
`formal/FuzzInputs-broken-input.cfg` feeds an uncut input, and `InputIsCut` fails.
`formal/FuzzInputs-broken-limit.cfg` keeps any limit, and `LimitIsBounded` fails.
`formal/FuzzInputs-broken-corpus.cfg` skips the empty input, and `CorpusThenEmpty` fails.
`formal/FuzzInputs-broken-pack.cfg` writes an uncut pack, and `PackIsCut` fails.
`formal/FuzzInputs-broken-name.cfg` opens a pack outside the directory, and `PackNameIsFixed` fails.

## Comparator

`formal/ComparatorChallenges/` has one challenge for each of the eight Lean 4 models.
Each challenge proves the full set of statements in a separate module.
`checks/tests/comparator.rs` checks each model against its challenge.
The fallback drops the module path from generated Lean 4 names before it compares the exported statements.
`formal/ComparatorChallenges/README.md` says how to run that check.
