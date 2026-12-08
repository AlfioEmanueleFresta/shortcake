# Changelog

## 0.1.0-pre.5 (2026-12-08)

- Added associated data for messages 1 and 2: `Initiator::start_with_aad`,
  `Initiator::finish_with_aad` and `Responder::finish_with_aad`. Empty
  associated data gives the same messages, SAS and session key as before.
  With the `serde` feature, serializing an Initiator started with non-empty
  associated data returns an error and writes nothing; other states,
  including every Responder state, serialize to the same bytes as before.
- Added `#[must_use]` to `start`, `finish` and their `_with_aad` variants,
  and to `sas_code`, `into_session_key` and `Sas::as_bytes`.
- Exported `Sas` and `SAS_MAX_LEN`. `Sas` implements
  `subtle::ConstantTimeEq`, and its `==` is constant time.
- **Breaking:** `ProtocolOutput::sas_code()` now returns `&Sas` instead of
  `&[u8]`. Use `sas_code().as_bytes()` for the raw bytes.
- Added the `protocol_with_aad` example.
- Raised the minimum supported Rust version to 1.87.

## 0.1.0-pre.4

- Protocol hardening: bound session key to the full transcript, standardized
  hashes to length-prefixed field encoding, and pinned test vectors against
  non-backwards-compatible changes.
- Security fixes: constant-time reflection check, removed unsafe zeroization
  paths, fixed `Responder` deserialization panic and rejected invalid states.
- Added serde support for `Initiator` and `Responder` (via derive).
- Misc cleanups: domain separation constants, `xwing` benchmark guidance,
  KDF nits, code dedup, and added error-path integration tests.
