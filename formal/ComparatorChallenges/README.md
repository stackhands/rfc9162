# Comparator challenges

Each challenge module holds a fixed copy of the definitions, statements and checked proofs for one Lean 4 model.
Edit a solution in `formal/` on its own. Review any change to the statement against the corresponding challenge.
The models are separate modules, because `Merkle.lean` and `SplitPoint.lean` both define `splitPoint`.
[Comparator](https://github.com/leanprover/comparator) checks that both modules state the same theorems.
It also checks that the solution uses only `propext`, `Quot.sound` and `Classical.choice`.

| Challenge | Theorems |
|---|---|
| `Merkle.lean` | `leaf_is_not_node`, `empty_root_is_empty`, `one_leaf_root`, `five_root_splits_at_four`, `inclusion_complete_through_eight`, `inclusion_index_past_end`, `inclusion_leftover_refused`, `inclusion_other_leaf_refused`, `consistency_complete_through_eight`, `consistency_zero_refused`, `consistency_rewrite_refused`, `consistency_power_seed`, `consistency_same_size_needs_same_root` |
| `StorePath.lean` | `symlink_parent_is_not_read`, `symlink_name_is_not_read`, `regular_file_is_read`, `swap_creates_no_outside`, `held_descriptor_creates_no_outside`, `replaced_state_keeps_one_turn` |
| `TurnFile.lean` | `no_opener_begins_missing`, `missing_means_gone` |
| `DirSync.lean` | `new_directories_survive_a_crash` |
| `SplitPoint.lean` | `splitPoint_below`, `splitPoint_covers`, `splitPoint_pow`, `splitPoint_largest`, `at_the_high_bit`, `above_the_high_bit`, `at_the_top_of_the_word`, `doubled_high_bit_does_not_fit_in_the_word`, `wrapped_loop_is_not_the_wide_split` |
| `HistoryLast.lean` | `selection_holds_at_most_n_and_omits_only_older`, `selection_holds_at_most_n_any`, `selection_is_suffix_any` |
| `TreeUnder.lean` | `every_selected_path_lies_below`, `every_path_below_is_selected`, `under_dir_keeps_tree_order`, `nested_directory_selects_its_paths` |
| `FuzzInputs.lean` | `input_is_cut_to_max_input`, `fuzz_limit_is_bounded`, `corpus_then_empty_replayed`, `pack_input_is_cut`, `pack_file_has_a_fixed_name` |

Each `.json` file names the challenge module, the solution module, the theorem names and the permitted axioms.

## Run the check

`formal/check.sh` ends with the Comparator checks.
`pixi run comparator` runs Comparator.
`pixi run comparator-fallback` runs the fallback.
Install `comparator`, `landrun` and `lean4export` on `PATH` to use Comparator.
Lean 4.34.1 is the pinned toolchain, so use the standalone Comparator.
`COMPARATOR` names another Comparator binary.

The same check by hand, from `formal/`:

```sh
lake build
lake env comparator ComparatorChallenges/Merkle.json
```

## Fallback

`checks/tests/comparator.rs` uses its fallback when `comparator` is absent from `PATH`.
The fallback builds both modules with `lake build`.
It then exports each challenged theorem from the challenge module and from the solution module with `formal/ExportStatement.lean`.
The export lists the theorem's type, the declarations that type uses, and the axioms the theorem uses.
The fallback compares the two statements line by line and refuses any axiom outside the permitted list.
Elaborated hygiene names carry the module path, and the comparison drops that path.
The exports are written to `target/tmp/comparator-fallback/`.

`RFC9162_COMPARATOR_MODE=fallback` forces the fallback.
`RFC9162_COMPARATOR_MODE=comparator` requires `comparator` on `PATH`.

The fallback trusts the Lean kernel that built the solution.
Comparator is the stronger check and is used whenever it is installed.
