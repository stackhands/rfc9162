`PosixStore` opens each component below the store root from its parent directory.
The open refuses a symbolic link.
A link under the root is a directory entry in the store.
The root path the caller passed may still be a link.
The turn refuses a symbolic link at `.state`.
`ensure` syncs each new directory and every parent up through the first directory that already existed.
On Unix, `PosixStore::open` refuses a symbolic link at `.tmp`.
