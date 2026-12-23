`PosixStore::turn` keeps the `.state` descriptor and opens `turn` and `turn.next` from it.
After the wait, `turn` checks `.state` again and ends the turn when `.state` names another directory.
A swap of `.state` for a symbolic link creates no file outside the store.
