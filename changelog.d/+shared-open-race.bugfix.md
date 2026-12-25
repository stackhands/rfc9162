Writers that open a new log directory at the same time each get their turn on macOS as well.
`PosixStore::turn` opens the files a turn locks, creates one that is missing in a call of its own, and looks again when another writer was first.
A log directory that does not exist is still an error.
