A log opens again after a crash between the manifest and the tree state of an append that sealed a bundle.
The manifest then has a row for a bundle that is not in the tree, whose sidecar the open quarantines; since 0.14.2 the row was checked against that sidecar before it was dropped, and every open failed with `manifest row has no sidecar`.
