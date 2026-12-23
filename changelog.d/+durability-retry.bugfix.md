A reader that meets a missing file, a stale handle, or a file that is not a pack opens the path again until `PackStore::set_read_retry`.
An error that stays is returned with that error as its cause.
