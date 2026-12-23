A writer whose append, seal or compaction failed with an I/O error reads the log again before its next change.
Such a change can be in the log all the same; the writer went on from the tree it had before, gave the same indexes out again and replaced entries that a reader may have seen.
