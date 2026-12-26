A `PackStore` whose pack has a second name opens while other writers put temporary files beside it.
A pack that is compacted while a reader reads it is read again, up to the bound of `PackStore::set_read_retry`, and no longer refused as changed while it was opened.
`PosixStore::turn` creates a missing file in a call of its own and looks again when another writer was first, so writers that open a new log directory at the same time each get their turn on macOS as well.
`PosixStore::list` leaves out what another writer removes during the listing, so a `Reader` at an earlier size finds its entries while a writer appends.
A log directory that does not exist is still an error.
Lean 4 and Temporal Logic of Actions cover two writers that look for a turn's file at the same time, and each broken variant fails.
