`pixi run formal` checks the Merkle tree hash and the inclusion and consistency checks with Lean 4.
The same task checks the append and checkpoint order with a Temporal Logic of Actions model.
The model writes an index row only when a bundle seals.
`formal/check.sh` runs the PosixStore checks when `formal/StorePath.lean` or `formal/StorePath.tla` is present.
