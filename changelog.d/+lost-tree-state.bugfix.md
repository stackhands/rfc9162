A log that lost its `.state/treeState`, or has one from before its published checkpoint, is refused, and so is a store with sealed runs and no tree state.
Open took the entries for the rest of an append that was cut short and moved them to `.state/torn-<utc>`, and a writer could go on at an older size or at 0.
