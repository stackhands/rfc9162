The sidecar writes signed build provenance and cache admission statements
with OCI descriptors. `verify-scitt` checks the signed statement. Readers
supply a log proof to authenticate a checkpoint and the corresponding entry.
