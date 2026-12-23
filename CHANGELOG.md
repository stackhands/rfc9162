# Changelog

Versions follow semver at 0.x: a minor bump is a feature, a patch is a fix.
The crates carry the one workspace version and are released together.

<!-- towncrier release notes start -->

## 0.16.0 (2026-12-23)

### Fixes

- A directory created for a tile or a pack is synced with every parent up to the first directory that already existed.
  A crash can no longer drop that directory and the files created inside it.
- A pack cut inside its magic, whose bytes are a prefix of a known magic, is taken over by a writer.
  A reader leaves that file, and any other short file stays an error.
- A pack this version creates is format v3, and the digest of each record covers that record's offset in the file.
  A pack stored inside a record is not read as the outer pack.
  Packs written as v1 or v2 still open, and compaction of those packs still writes v2.
  Releases before 0.16.0 refuse a v3 pack, so programs that share one move to 0.16.0 together.
- A reader that meets a missing file, a stale handle, or a file that is not a pack opens the path again until `PackStore::set_read_retry`.
  An error that stays is returned with that error as its cause.
- A writer that waits for the log looks at the lock before creating it, and backs off with a jitter.
  Waiting no longer writes a temporary file on every attempt.
- Writers that open one pack through two names take one lock.
  A symbolic link and a path with `..` are resolved, hard links in one directory share the lock, and a hard link in another directory is refused.
- `Writer::open` and `Writer::open_shared` refuse a store that has entries or tiles and no tree state.
  `TreeState::recover` rebuilds that state from the entries and the tiles.

### Documentation

- The Bloom filter, the Ed25519 signature, the merge-tree store and the tile write order name the works they follow.

### Miscellaneous

- `pixi run formal` checks the Merkle tree hash and the inclusion and consistency checks with Lean 4.
  The same task checks the append and checkpoint order with a Temporal Logic of Actions model.
  The model writes an index row only when a bundle seals.
  `formal/check.sh` runs the PosixStore checks when `formal/StorePath.lean` or `formal/StorePath.tla` is present.


## 0.15.0 (2026-12-23)

### Features

- `Reader::entries` walks a range of entries and reads each bundle once.
  The replay of the run manifests, a seal, a lookup in the unsealed tail and the repair of a run file use it, where they read and decoded a whole bundle for every entry.
- `Store::put_blob` stores bytes that are too long for an entry in the data store under `blob/<sha256>`, once per content, and `Store::blob` returns them only when they still have that hash.
  An entry that carries the hash binds them to the tree.
  `Sidecar` keeps its file bytes through the same two functions, in the place where it kept them before.
  `Sidecar::blob` answers a name that is not a SHA-256 in hexadecimal with `None` and does not look for a file of that name.
- `Writer::open_shared` and `Store::open_concurrent` open a log as one of several writers, in one process or in many, over a `PosixStore`, a `PackStore` or a `MemoryStore`.
  Each append, seal and compaction waits for a turn at the log, catches up with what the other writers did and gives the log back; `hold` and `release` put several changes into one turn.
  A turn is a kernel lock (`flock`), so it ends with its process: when a writer was killed in the middle of an append, the next one on that machine removes the lock it left, moves aside what the tree state does not cover and goes on.
  A lock that a writer left on another machine, or before a restart, is respected until somebody removes it.
  `Writer::open` and `Store::open` keep the lock from open to drop as before, and shared writers and an exclusive one exclude each other.
  A store of your own takes part by implementing `SharedStore`.
  Windows and Solaris have no such lock: for a log in files, `Writer::open_shared` and `Store::open_concurrent` return an `Unsupported` I/O error there.
  `rfc9162-tiles` depends on `rustix` on Unix for the lock; `rfc9162-log` already did.

### Fixes

- A log opens again after a crash between the manifest and the tree state of an append that sealed a bundle.
  The manifest then has a row for a bundle that is not in the tree, whose sidecar the open quarantines; since 0.14.2 the row was checked against that sidecar before it was dropped, and every open failed with `manifest row has no sidecar`.
- A log that lost its `.state/treeState`, or has one from before its published checkpoint, is refused, and so is a store with sealed runs and no tree state.
  Open took the entries for the rest of an append that was cut short and moved them to `.state/torn-<utc>`, and a writer could go on at an older size or at 0.
- A pack on a network file system is read again after another machine compacted it, also when the new file has the number of the old one.
  Readers and writers told the two apart by that number, which a server gives to a new file once the old one is deleted.
- A pack opens again after a record that did not fit on the disk.
  The next record of the same writer went over the head of the one that was cut short and left the rest of it behind, and with more than 64 KiB left every open failed with `pack record fails its digest`.
  A writer whose write or sync failed now reads the end of the pack again before its next change, and cuts off what is not whole.
- A reader at an older tree no longer takes the tail for corrupt while a writer appends.
  The partial tile or bundle it had found could be replaced by a wider one before the read, which failed with `missing, and no wider tile covers it`; the reader now looks again when the tree state moved meanwhile.
- A writer whose append, seal or compaction failed with an I/O error reads the log again before its next change.
  Such a change can be in the log all the same; the writer went on from the tree it had before, gave the same indexes out again and replaced entries that a reader may have seen.
- The crates build with Rust 1.85 again, the version they state, when the versions of the lock file are used, as by `cargo install rfc9162-log --locked`.
  The lock file held `sha2` 0.11.3, which needs Rust 1.88; it holds 0.11.0 now, and CI runs the suite with Rust 1.85 as well.
- Two torn tails that are quarantined within one second go to directories of their own, `.state/torn-<utc>` and `.state/torn-<utc>-1`.
  The second one replaced files of the first.

### Documentation

- The crate READMEs link to the guide's Org pages; the pages they named are gone.


## 0.14.5 (2026-12-23)

### Fixes

- Compile on Windows with a stable compiler: since 0.14.2 the pack store called `file_index` and `volume_serial_number` of the standard library, which only nightly compilers have.
- Wait on Windows for the lock of a shared pack also while its holder removes it: the lock file refuses to be opened in that moment, and the change failed with `PermissionDenied`.
- Write to `PosixStore` and `PackStore` on Windows: both opened a directory to make a new name in it durable, in a way that Windows refuses, so every write failed.


## 0.14.4 (2026-12-19)

### Fixes

- Pass explicit `-p rfc9162 -p rfc9162-tiles -p rfc9162-log` to `cargo package` in `publish.yml` so `rfc9162-docs-examples` (`publish = false`) is not packaged.


## 0.14.3 (2026-12-19)

### Fixes

- Package the workspace together in the tokenless `publish` workflow job and publish each crate with `cargo publish --locked --no-verify -p` so inter-crate releases succeed on crates.io.


## 0.14.2 (2026-12-19)

### Fixes

- Harden log, pack, checkpoint, and sidecar verification paths against forged or truncated inputs: verify leaf inclusion bindings in `Ledger::find` and `Sidecar::found`, require consistency proofs when extending child checkpoints in `include_checkpoint`, harden pack locking and index/record bounds checks against panics and NUL bytes, remove production `unwrap`/`expect` calls across the workspace, and tighten release/publish workflow permissions.


## 0.14.1 (2026-12-17)

### Fixes

- Pin `rust-toolchain` to `1.97.1` in the release and publish workflows so the musl targets match `rust-toolchain.toml`, and publish SLSA build provenance attestations for the static `rfc9162-sidecar` binaries and `SHA256SUMS`.


## 0.14.0 (2026-12-17)

### Features

- Build and attach static `x86_64` and `aarch64` musl `rfc9162-sidecar` binaries with `SHA256SUMS` to tagged GitHub Releases alongside the `main`-branch tag ancestry guard.


## 0.13.0 (2026-12-13)

### Features

- `rfc9162-sidecar verify --since NOTE_FILE` checks that the pack's checkpoint extends a checkpoint the caller saw before: the same origin, and the same root at the same size or a larger tree whose consistency proof verifies. An older checkpoint is as validly signed as the newest, so without it a pack rolled back to an earlier snapshot verified with status 0. The check runs only when `--since` is given: a site that needs rollback detection keeps the signed checkpoint note it last accepted and passes it on every later `verify`. A shorter tree, another root at the same size, another origin or a failed consistency proof is status 1 with nothing on stdout.

### Fixes

- A logged run manifest whose count of replaced runs is larger than the entry can hold is refused before memory is reserved for it. The count is four bytes of the entry, and a store that names its own tree state could ask a reader for 32 GiB with one short entry.
- A pack index whose slot start does not fit in a `u64` once the record head is added is refused as unusable, and the pack opens by reading every record. The unchecked sum overflowed: a panic in a build with overflow checks, and without them a slot outside the covered region taken as valid.
- A pack reader inflates a record to at most `MAX_BODY_LEN`, the 4 GiB less one byte a writer stores, and refuses a DEFLATE record that states a length over 1032 times the bytes it stores, the most DEFLATE expands by, before inflating any of it. The only limit was the record's own raw-length field. Reading such a record is an `InvalidData` error that names the claimed and the stored byte counts. No pack a writer of this crate produced is refused: a writer stores at most `MAX_BODY_LEN` per record and DEFLATE cannot exceed the ratio.
- `Head::checked_material` returns the bytes of `Head::material` and refuses a domain that holds a tab, a newline, a carriage return or another control character, and a root that is not 64 lower-case hex characters; `Head::from_material` reads signed bytes back under the same rule. `Head::material` joins its fields unchecked, so a tab in the domain gave two heads the same signed bytes; its encoding is unchanged. Nothing that calls `Head::material` is refused: a caller is protected only once its signer and its verifier call `checked_material` and `from_material`, which return `MaterialError` for such a domain or root where `material` gave bytes.
- `Sidecar::sync_dir` and `rfc9162-sidecar sync` open the directory once and open every directory and file under it relative to the descriptor that lists it, with `O_NOFOLLOW`, on Unix. A file was read by its path after its kind came from the listing, so a path component swapped for a symbolic link while the sync ran had its target, a file outside the project, read into the log. `rfc9162-log` depends on `rustix` on Unix for these calls; the lock file already held it.
- `TreeState::parse` accepts only the two lines `TreeState::to_text` writes. A `.state/treeState` with further lines, carriage returns or no final newline is `Error::Corrupt`; the extra bytes were ignored. A store whose `.state/treeState` was edited by hand or passed through a tool that rewrites line ends opened before and no longer opens; restore the two lines, each ended by a single newline, to open it.
- `checkpoint::verify` and `checkpoint::verify_cosignatures` return each trusted key once: a signature line repeated in a note, or a key listed twice, no longer adds to the count, so one witness repeated cannot meet a quorum counted on the answer and `rfc9162-sidecar verify` no longer reports one key as several. A note that met a witness quorum only through a repeated cosignature line now falls short of it; the quorum needs that many distinct witness keys.
- `rfc9162-sidecar blob HEX` checks that the bytes the pack holds hash to `HEX` before writing them to stdout or `--out`, and exits 1 when they do not. It used the store's answer as given, so a pack edited outside the tool handed out other bytes under a trusted name with status 0.
- `rfc9162-sidecar include` refuses a child checkpoint whose origin is not the name of a trusted key that signed it, the rule `verify` and `verify-proof` apply. Under a key shared by two child logs, the checkpoint of one with its signature line renamed was logged as the other's first checkpoint. A child log whose checkpoint is signed under a key name other than its origin was included before and is now refused with status 1; re-sign the child under a key named after its origin, as `snapshot` does.
- `rfc9162-sidecar verify --path` and `prove` look a path up through the runs the log records as entries, which the checkpoint signs, instead of the tile sidecars and manifest, which it does not. A pack whose tile manifest was edited to pass over a sealed bundle made both answer with an older entry for the path, signature and inclusion proof intact; they answer with the latest entry or fail. Both commands now exit 1 with a `find PATH` error when a run the log records is missing from the pack or does not match its logged hash, where they answered with status 0; a pack the sidecar wrote and nothing else edited is unaffected.
- `rfc9162-sidecar verify` and `verify-proof` refuse a checkpoint whose origin is not the name of a trusted key that signed it. A signature line's key name is outside the signed text, so where one key signs two logs, the checkpoint of one with its line renamed verified as the other. Both commands now exit 1 on a checkpoint that verified before when the `--trusted` key line carries a name other than the checkpoint's origin. Checkpoints `rfc9162-sidecar snapshot` writes pass, since it signs under the origin as the key name; a site that signs with another tool names each log's key after that log's origin, one name per log.
- `rfc9162-sidecar verify` and `verify-proof` refuse a tree size or index that does not fit in `usize` instead of truncating it. On a 32-bit target a proof for index `2^32 + i` of a tree of `2^32 + n` leaves was checked as index `i` of `n`.
- `rfc9162-sidecar verify` prints its `verified` lines only after every check it was asked for has passed. With `--path`, a failed inclusion check exited 1 but had already printed `verified checkpoint ...` on stdout, which a caller reading the output took for success.

### Documentation

- Every page carries a meta description taken from its first paragraph, the figures sit on a light card in the dark theme, and the landing-page strip and keyboard focus rings are readable in it.
- The sidecar reference now says which commands open the pack for writing and which read-only, gives the tree line fields, the keys of the prove JSON, and the include refusal of a child note with another origin; a test pins that verify and prove create nothing.

### Miscellaneous

- The `release` and `publish` workflows refuse a tag whose commit is not on `main` and run their jobs in the `release` environment. `publish.yml` runs only on a `v` tag and no longer has a manual trigger; `release.yml` grants `contents: write` to its one job instead of the whole workflow. `CONTRIBUTING.md` says what the ancestry check does not cover and which repository settings do.


## 0.12.0 (2026-12-08)

### Features

- `rfc9162-log` seals a caller-supplied record as one canonical JSON line, signs an Ed25519 head over those lines, and finds a record with its inclusion proof.
  A signing key stored inside the log directory, or reached through a symlink there, is refused.
  Find answers for a signed head: a record that head covers still proves against it after later records are appended, and a record past the head is refused. Two heads are consistent only when each root is the log prefix it claims to cover.

### Fixes

- Harden `PackStore` (bounded DEFLATE inflation against zip-bomb OOM, unique crash-safe compaction temp files with cleanup, poison-safe mutex locking, overflow-safe length decoding), make `Writer::append_batch` commit in-memory frontier/manifest state atomically only after `tree_state` persists, reject empty file paths in `PosixStore` and leading `+` in C2SP/tree-state sizes, switch read-only `rfc9162-sidecar` subcommands (`verify`, `prove`, `history`, `tree`, `diff`, `blob`) to `PackStore::open_read` with strict argument checks and stdout error propagation, and fail `publish.yml` when Trusted Publishing authentication fails.
- Update `serde_json` in `Cargo.lock` past `1.0.157` to resolve RUSTSEC-2026-0649 and RUSTSEC-2026-0650.

### Documentation

- The install lines in the README and the Windows install page pin version 0.11.0, the latest release.

### Miscellaneous

- Upgrade `sha2` to `0.11`, `ed25519-dalek` to `3` (`curve25519-dalek` `5.1`, resolving `RUSTSEC-2026-0620`), `miniz_oxide` to `0.9`, and `pkcs8` to `0.11`, updating `rfc9162-sidecar` to decode PEM keys via `SigningKey::from_pkcs8_pem`.


## 0.11.0 (2026-11-17)

### Features

- `rfc9162-sidecar prove` writes a checkpoint and an inclusion proof for one path, and `verify-proof` checks that proof, and an optional blob file, without opening the log.

### Fixes

- A sidecar whose pair count or key length does not fit in its u16 prefix is refused, instead of being written with the length truncated.
  A bundle of more than 256 entries is refused, because the entry offset is one byte.
- The tile split no longer overflows when a tree is wider than 2^63.
  A perfect subtree whose span does not fit in a u64 is refused instead of being accepted or panicking.
- `rfc9162-log`: A seal or compaction retried after its manifest append failed, or after a crash between storing the run file and logging the manifest, logs the run.
  It found its own run file and refused every retry with "a run for that entry range is already stored"; a run file with other bytes for the range is still refused.
- `rfc9162-sidecar`: A command line the binary does not take exits with status 2 and opens nothing: the command and its arguments are checked before `DIR/.sidecar/pack` is opened.
  An unknown command or a missing argument created the pack, and a non-numeric tree `SIZE`, `include` without `--trusted`, or a `--trusted` line that is not a key exited 1.
- `rfc9162-tiles`: Opening or refreshing a `PackStore` stops at a record head that declares more bytes than the file holds before sizing a buffer for it.
  A torn head after a crash cost an allocation of whatever length its bytes claimed, up to 4 GiB.
- `rfc9162-tiles`: `PosixStore::create_new` writes a temporary file and links it at the path, so a write cut short by an error or a crash leaves nothing there, as the store promises, instead of a partial file that every later `create_new` takes for one already stored.
  The root must be on a file system with hard links.
- `rfc9162-tiles`: `PosixStore` handles in one process draw temporary file names from one counter, so two handles on one root no longer write the same temporary file and rename each other's bytes into place.
  A temporary name that is already taken is passed over rather than truncated, and a temporary file whose write fails is removed.
- `rfc9162-tiles`: `Writer::checkpoint` signs only a tree that extends the checkpoint already published under its origin: the same root at that size, or a larger tree the tiles prove consistent with it.
  A tree of the published size with another root, or a larger one that does not extend it, is `Error::Corrupt`, where it was signed.

### Documentation

- The install and getting-started docs now state the minimum supported Rust version (1.85) before `cargo add`, and `docs/examples/Cargo.toml` now inherits the workspace `rust-version` so the examples package declares the same compiler floor as the crates.
- The sidecar reference and the log how-to describe `prove` and `verify-proof`, including a proof that still checks after a later snapshot.
- `rfc9162-log`: The `Recovery::quarantined` doc says what it counts: store paths of the data log beyond its tree state that opening the store moved to `.state/torn-<utc>`.
  It said entries.
- `rfc9162-log`: The `sidecar` module doc and `sidecar_keys` list every lookup key an entry gets: `path=`, `blob=` for a put, and `origin=` for a child's checkpoint.
  They left out `origin=`.
- `rfc9162-log`: The `store` module doc describes the run format the writer writes, v3: front-coded blocks of `BLOCK_PAIRS` pairs behind a block index.
  It said v2 and pointed at `RUN_MAGIC`, which only readers still accept.
- `rfc9162`: `Head.root`, `verify_inclusion` and `verify_consistency` say that a root is the lower-case hex `hex` writes: the same root in upper case does not verify, so a head has one form for `Head::material` to sign.
  They said only "hex".

### Miscellaneous

- Added `rfc9162-sidecar verify` for offline checkpoint verification against trusted signed-note key lines, with optional inclusion proof verification for a path at the signed checkpoint.
- Inclusion and consistency proofs at sizes 0, 1, 2 and either side of a power of two are checked against a second tree, and a flipped, truncated or extended proof is rejected.
- `scripts/build-docs.sh` and `docs/examples/sidecar-demo.sh` ask `cargo metadata` for the target directory, so the book's transcripts and API docs come from the builds cargo just made when `CARGO_TARGET_DIR` or a configured target-dir moves them out of `target/`.
  They read `target/` under the checkout, and ran stale binaries or none; the docs workflow now builds outside the checkout.


## 0.10.0 (2026-11-09)

### Features

- `rfc9162-log`: index runs are written in run format v2, which front-codes each key against the one before it and stores each log index as a varint offset from the run's first entry; a run of 100000 entries takes about half the bytes of v1. v1 runs stay readable.
- `rfc9162-log`: index runs are written in run format v3, sorted pairs in front-coded blocks of 64 behind a block index of first keys, so a lookup decodes only the blocks that can hold its key instead of the whole run. At 1000000 entries `Index::find` takes about 130 µs at p50 against about 1 ms for a scan of the store. v1 and v2 runs stay readable.
- `rfc9162-tiles`: `PackStore::open_shared` and `open_shared_waiting` open a writer that takes the pack lock for each change instead of for its lifetime, so several processes can write one pack. Under the lock the writer reads what others appended, reopens after another's compaction and truncates a torn tail before applying its change.
- `rfc9162-tiles`: a compaction writes the pack's live table as its first record, so opening a compacted pack reads that index and the records after it rather than every record. A pack in the v1 layout opens by scanning and takes the index at its next compaction.

### Fixes

- `rfc9162-tiles`: an index record whose digest or bounds do not hold is stepped over and the pack is scanned, rather than read as a torn tail; a rename read by the scan gives back the bytes `live_bytes` had counted for the path.

### Documentation

- The top README shows the sidecar workflow: init, sync, snapshot, history and diff from a shell, one signed file beside the tree, and nesting a stack's checkpoint under a site's.


## 0.9.0 (2026-11-08)

### Features

- `rfc9162-sidecar`, a binary in `rfc9162-log`: `init`, `sync`, `snapshot`, `history`, `tree`, `diff`, `blob` and `include` over a project directory from a shell, the sidecar at `DIR/.sidecar/pack`, the signing key a PKCS#8 PEM.


## 0.8.1 (2026-11-08)

### Fixes

- `rfc9162-tiles`: a reader at an older size reads a partial tile or bundle the writer has since widened from the widest partial or the full one, whose prefix it is. With a writer keeping only the widest partial, a reader at a signed checkpoint behind the tail failed with a missing tile.


## 0.8.0 (2026-11-08)

### Features

- `Sidecar::include_checkpoint` logs a child project's signed checkpoint under a path, verified against trusted keys and refused when it does not extend the child's last logged checkpoint, so a parent log's checkpoint signs its children's; `checkpoints(path)` reads them back.
- `Sidecar::sync_dir` records the regular files under a directory against the tree the log holds, the way etckeeper commits `/etc`: a file the log lacks or holds with other bytes is a put, a path the directory lacks is a delete, an unchanged file is left alone, and every change goes in one batch after its blob.
- `rfc9162-log::Sidecar`: a sidecar log beside a project tree. Every change to a path is a JSON entry keyed `path=` and `blob=`, its bytes a content-addressed blob stored once in the same store before the entry that names it; `history`, `under`, `tree_at`, `diff` read it back with proofs, and `snapshot` seals the tail and signs the log. Over a `PackStore` the whole history is one file and its lock.


## 0.7.0 (2026-11-08)

### Features

- New crate `rfc9162-tiles`: tiled, indexed storage for an `rfc9162` log in the C2SP tlog-tiles layout (256-hash tiles, 256-entry bundles, partial tiles for the tail), a locked writer that writes bundles, tiles, index sidecars, manifest and tree state in that order and quarantines a torn tail on open, a reader that checks every tile against the trusted root and assembles inclusion and consistency proofs identical to the flat crate's, per-bundle key sidecars with a split-block Bloom filter and a manifest for `find`, and C2SP checkpoints as Ed25519 signed notes with cosignature/v1 verification.
- `rfc9162-log` is published: an authenticated, indexed, append-only log over the other two crates. Keys are sorted into runs whose manifests are themselves entries, so the checkpoint signs the index and a lookup returns an inclusion path for the entry and for the run that located it; compaction writes a new run and logs it, the replaced runs stay provable; `Store::open_split` keeps a data tile log of the caller's entries alone and the runs and manifests in an index log beside it with its own checkpoint, so a consumer that signs its own head over the data log is unchanged.
- `rfc9162-tiles::PackStore`: a `TileStore` over one append-only file, so a log costs a constant number of inodes however long its history. Each record is a path with its bytes, a deletion or a rename and ends in a SHA-256, so a torn tail is found and ignored; bodies that shrink under DEFLATE are stored compressed; `compact` rewrites the pack with one record per live path. One writer holds `<pack>.lock`; readers open without a lock, see a writer's appends, and reopen after a compaction.

### Fixes

- `rfc9162-tiles`: a tail tile keeps only its widest partial. Every width a partial bundle or hash tile passed through stayed until the full tile existed, up to 255 files per level per tail tile; the tree state names the widest, which covers the narrower ones, so those are removed with each write.

### Miscellaneous

- The two crates live in their own repository, with the history of the commits that wrote them.
  `rfc9162-tiles` requires `rfc9162` at the one workspace version, and the publish workflow publishes `rfc9162` before `rfc9162-tiles`.


## 0.6.1 (2026-11-05)

### Features

- `rfc9162`: the Merkle tree of RFC 9162 (doi:10.17487/RFC9162) as pure functions over 32-byte leaf hashes.
  Leaf `SHA-256(0x00 || entry)`, node `SHA-256(0x01 || left || right)`, the root over a leaf slice, inclusion and consistency proofs, the checks for both, and a `Head` whose `material(domain)` is what a log signs.
  The crate stores nothing and serialises nothing.
  This release was published from the deedar repository, whose deed log builds on it; the version number is deedar's at the time.
