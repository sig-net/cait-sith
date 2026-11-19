# Unreleased

- Presigning and signing complete on `threshold` shares that pass the check instead of waiting for every participant. Shares are sent unweighted, presigning sends its three in one message, and each receiver interpolates; one wrong share among its first `threshold` is tolerated once a further correct share arrives. Incompatible on the wire with earlier versions: upgraded parties complete only among themselves. With fewer than `threshold` of them a signing run fails its check and a presigning run waits for the caller's timeout. Upgrade all parties together.
- `presign` no longer takes `bt_participants` and `bt_id`: key and triple shares must sit under the same identifier. `sign` takes the `threshold`.
- `presign` and `sign` reject a threshold below 2 and a participant list without the caller.
- Removed `signature_share` and `combine_signature_shares`.
- Alternate the multiplication sender role per session (id order, reversed for odd session ids). Incompatible with earlier versions: upgrade all parties together.

# 0.8.0

- Added an extra requirement to Curve API for constant-time scalar sampling

# 0.7.0

- Remove triple setup interface, always doing a fresh setup, for security reasons.
- Fix various security bugs.
- Update dependencies.

# 0.6.0

- Modify specification to use a single threshold (turns out the code accidentally enforced this already)
- Modify code to match simplified presigning protocol because of this threshold.
- Modify specification to pre-commit to C polynomial in triple generation.
- Modify code accordingly.

# 0.5.0

- Modify specification & implementation to use perfectly hiding commitments.
- Update dependencies to recent Rust-Crypto ECDSA versions.
- Support arbitrary curves and message hashes.
- Add curve description (name) to transcript in keysharing and triple generation.

# 0.4.0

- Added key refresh and resharing protocols.
