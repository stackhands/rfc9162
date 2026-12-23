`Writer::open_shared` and `Store::open_concurrent` open a log as one of several writers, in one process or in many, over a `PosixStore`, a `PackStore` or a `MemoryStore`.
Each append, seal and compaction waits for a turn at the log, catches up with what the other writers did and gives the log back; `hold` and `release` put several changes into one turn.
A turn is a kernel lock (`flock`), so it ends with its process: when a writer was killed in the middle of an append, the next one on that machine removes the lock it left, moves aside what the tree state does not cover and goes on.
A lock that a writer left on another machine, or before a restart, is respected until somebody removes it.
`Writer::open` and `Store::open` keep the lock from open to drop as before, and shared writers and an exclusive one exclude each other.
A store of your own takes part by implementing `SharedStore`.
Windows and Solaris have no such lock, and `open_shared` returns an `Unsupported` I/O error there.
`rfc9162-tiles` depends on `rustix` on Unix for the lock; `rfc9162-log` already did.
