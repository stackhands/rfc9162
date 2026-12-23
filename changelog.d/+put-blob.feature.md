`Store::put_blob` stores bytes that are too long for an entry in the data store under `blob/<sha256>`, once per content, and `Store::blob` returns them only when they still have that hash.
An entry that carries the hash binds them to the tree.
`Sidecar` keeps its file bytes through the same two functions, in the place where it kept them before.
`Sidecar::blob` answers a name that is not a SHA-256 in hexadecimal with `None` and does not look for a file of that name.
