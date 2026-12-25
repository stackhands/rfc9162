`rfc9162-sidecar tree --under DIRPATH` prints the live paths below DIRPATH.
A live path lies below DIRPATH when it starts with DIRPATH followed by `/`.
The lines stay sorted by path and keep the path, the index, the blob and the size.
A DIRPATH that breaks the sidecar path rule is status 2 before the pack is opened.
The command stays read-only.
`tree` without `--under` prints the same lines it printed before.
