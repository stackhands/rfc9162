# Security Policy

## Supported versions

Security fixes apply to the latest tagged release (`vX.Y.Z`) on `main`.

## Trust boundaries

- `rfc9162`, `rfc9162-tiles`, and `rfc9162-sidecar` verify RFC 9162 Merkle
  tree inclusion, consistency proofs, and signed checkpoints over untrusted
  tile packs and checkpoint notes.
- Signing keys must remain outside version control and shared build caches.
- Treat release tags, `SHA256SUMS`, `Cargo.lock`, and GitHub build provenance
  attestations as part of the security surface.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Email the maintainer privately at [rgoswami@ieee.org](mailto:rgoswami@ieee.org)
with the affected version, a description, a minimal reproducer, and the
expected impact. Do not include credentials or private site configuration.

### Response targets

- Acknowledgment: within 2 business days.
- Initial triage and remediation timeline: within 5 business days.

## Safe harbor

Good-faith security research that avoids service disruption, data destruction,
and privacy violations is welcome and will not be pursued legally.
