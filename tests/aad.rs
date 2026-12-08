// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

//! Tests for associated data on messages 1 and 2.
//!
//! The pinned vectors use the same zero-seeded ChaCha20Rng as
//! `tests/test_vectors.rs`. Associated data does not change what the RNG
//! produces, so every run below has the same keys, ciphertext and nonces as
//! the pinned run in `tests/full_test_vectors.txt`; only the commitment, the
//! SAS and the session key change.
//!
//! To regenerate `tests/aad_test_vectors.txt` after a deliberate change:
//! ```sh
//! SHORTCAKE_GENERATE_AAD_TEST_VECTORS=tests/aad_test_vectors.txt \
//!     cargo test --all-features -- regenerate_aad_vectors
//! ```

#![cfg(feature = "xwing")]

use core::mem::ManuallyDrop;
use core::ptr;

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use shortcake::{Error, Initiator, Responder, XWingSha3};

const AAD1: &[u8] = b"example associated data for message 1";
const AAD2: &[u8] = b"example associated data for message 2";

/// The (name, aad1, aad2) cases pinned in `tests/aad_test_vectors.txt`.
const CASES: [(&str, &[u8], &[u8]); 3] = [
    ("aad1_only", AAD1, b""),
    ("aad2_only", b"", AAD2),
    ("both", AAD1, AAD2),
];

fn seeded_rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

fn parse_vectors(s: &str) -> Vec<(&str, &str)> {
    s.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_once(": ").expect("expected 'key: value'"))
        .collect()
}

fn expect_vector<'a>(vectors: &'a [(&str, &str)], key: &str) -> &'a str {
    vectors
        .iter()
        .find(|(k, _)| *k == key)
        .unwrap_or_else(|| panic!("missing key '{key}' in test vectors file"))
        .1
}

/// SAS and session key of each side, as hex.
struct Outcome {
    i_sas: String,
    i_key: String,
    r_sas: String,
    r_key: String,
}

/// Runs the protocol from one RNG, letting each side pass its own view of
/// the associated data. Returns the first error from either side.
fn run(
    seed: u8,
    i_aad1: &[u8],
    i_aad2: &[u8],
    r_aad1: &[u8],
    r_aad2: &[u8],
) -> Result<Outcome, Error> {
    let mut rng = seeded_rng(seed);
    let (initiator, msg1) = Initiator::<XWingSha3>::start_with_aad(&mut rng, i_aad1);
    let (responder, msg2) = Responder::<XWingSha3>::start(&mut rng, msg1)?;
    let (i_output, msg3) = initiator.finish_with_aad(msg2, i_aad2)?;
    let r_output = responder.finish_with_aad(msg3, r_aad1, r_aad2)?;
    Ok(Outcome {
        i_sas: hex::encode(i_output.sas_code()),
        r_sas: hex::encode(r_output.sas_code()),
        i_key: hex::encode(i_output.into_session_key()),
        r_key: hex::encode(r_output.into_session_key()),
    })
}

fn honest(seed: u8, aad1: &[u8], aad2: &[u8]) -> Outcome {
    let out = run(seed, aad1, aad2, aad1, aad2).expect("honest run failed");
    assert_eq!(out.i_sas, out.r_sas, "honest SAS mismatch");
    assert_eq!(out.i_key, out.r_key, "honest session key mismatch");
    out
}

fn assert_commitment_mismatch(result: Result<Outcome, Error>) {
    match result {
        Err(Error::CommitmentMismatch) => {}
        Err(e) => panic!("expected CommitmentMismatch, got {e:?}"),
        Ok(_) => panic!("expected CommitmentMismatch, got Ok"),
    }
}

fn assert_disagree(result: Result<Outcome, Error>) {
    let out = result.expect("both sides should finish");
    assert_ne!(out.i_sas, out.r_sas, "SAS should differ");
    assert_ne!(out.i_key, out.r_key, "session keys should differ");
}

// === Compatibility ===

/// Empty associated data reproduces today's pinned SAS and session key.
#[test]
fn test_empty_aad_matches_pinned_vectors() {
    let vectors = parse_vectors(include_str!("full_test_vectors.txt"));
    let out = honest(0, b"", b"");
    assert_eq!(out.i_sas, expect_vector(&vectors, "sas"));
    assert_eq!(out.i_key, expect_vector(&vectors, "session_key"));
}

/// The `_with_aad` functions and the plain ones interoperate when the
/// associated data is empty.
#[test]
fn test_plain_and_empty_aad_interoperate() {
    let mut rng = seeded_rng(1);
    let (initiator, msg1) = Initiator::<XWingSha3>::start_with_aad(&mut rng, b"");
    let (responder, msg2) = Responder::<XWingSha3>::start(&mut rng, msg1).unwrap();
    let (i_output, msg3) = initiator.finish(msg2).unwrap();
    let r_output = responder.finish(msg3).unwrap();
    assert_eq!(i_output.sas_code(), r_output.sas_code());

    let mut rng = seeded_rng(1);
    let (initiator, msg1) = Initiator::<XWingSha3>::start(&mut rng);
    let (responder, msg2) = Responder::<XWingSha3>::start(&mut rng, msg1).unwrap();
    let (i_output2, msg3) = initiator.finish_with_aad(msg2, b"").unwrap();
    let r_output2 = responder.finish_with_aad(msg3, b"", b"").unwrap();
    assert_eq!(i_output2.sas_code(), r_output2.sas_code());
    assert_eq!(i_output.sas_code(), i_output2.sas_code());
}

// === Pinned vectors with associated data ===

#[test]
fn test_pinned_aad_sas_and_session_key() {
    let vectors = parse_vectors(include_str!("aad_test_vectors.txt"));
    assert_eq!(expect_vector(&vectors, "aad1"), hex::encode(AAD1));
    assert_eq!(expect_vector(&vectors, "aad2"), hex::encode(AAD2));
    for (name, aad1, aad2) in CASES {
        let out = honest(0, aad1, aad2);
        assert_eq!(out.i_sas, expect_vector(&vectors, &format!("{name}.sas")));
        assert_eq!(
            out.i_key,
            expect_vector(&vectors, &format!("{name}.session_key"))
        );
    }
}

/// Each case gives a SAS and key different from every other case and from
/// the run without associated data.
#[test]
fn test_aad_cases_are_distinct() {
    let mut seen = vec![honest(0, b"", b"")];
    for (_, aad1, aad2) in CASES {
        let out = honest(0, aad1, aad2);
        for other in &seen {
            assert_ne!(out.i_sas, other.i_sas);
            assert_ne!(out.i_key, other.i_key);
        }
        seen.push(out);
    }
}

// === Tampering ===

#[test]
fn test_tampered_aad1_fails_commitment() {
    let mut tampered = AAD1.to_vec();
    tampered[0] ^= 1;
    assert_commitment_mismatch(run(2, AAD1, AAD2, &tampered, AAD2));
}

#[test]
fn test_stripped_or_added_aad1_fails_commitment() {
    assert_commitment_mismatch(run(3, AAD1, AAD2, b"", AAD2));
    assert_commitment_mismatch(run(3, b"", AAD2, AAD1, AAD2));
}

#[test]
fn test_tampered_aad2_changes_sas_and_key() {
    let mut tampered = AAD2.to_vec();
    tampered[0] ^= 1;
    assert_disagree(run(4, AAD1, &tampered, AAD1, AAD2));
}

#[test]
fn test_stripped_or_added_aad2_changes_sas_and_key() {
    // With and without aad1, so the "no associated data at all" transcript
    // is covered on one side.
    assert_disagree(run(5, AAD1, b"", AAD1, AAD2));
    assert_disagree(run(5, AAD1, AAD2, AAD1, b""));
    assert_disagree(run(5, b"", b"", b"", AAD2));
    assert_disagree(run(5, b"", AAD2, b"", b""));
}

#[test]
fn test_swapped_aad_fails() {
    assert_commitment_mismatch(run(6, AAD1, AAD2, AAD2, AAD1));
}

#[test]
fn test_aad_moved_between_fields_fails() {
    assert_commitment_mismatch(run(7, AAD1, b"", b"", AAD1));
    assert_commitment_mismatch(run(7, b"", AAD1, AAD1, b""));
}

#[test]
fn test_aad_boundary_shift_fails() {
    assert_commitment_mismatch(run(8, b"ab", b"c", b"a", b"bc"));
}

#[test]
fn test_empty_vs_one_zero_byte_differ() {
    assert_commitment_mismatch(run(9, b"", b"", &[0u8], b""));
    assert_disagree(run(9, b"", b"", b"", &[0u8]));
}

#[test]
fn test_plain_api_against_aad_api_fails() {
    // Initiator without associated data, Responder with aad1.
    let mut rng = seeded_rng(10);
    let (initiator, msg1) = Initiator::<XWingSha3>::start(&mut rng);
    let (responder, msg2) = Responder::<XWingSha3>::start(&mut rng, msg1).unwrap();
    let (_i_output, msg3) = initiator.finish(msg2).unwrap();
    assert!(matches!(
        responder.finish_with_aad(msg3, AAD1, b""),
        Err(Error::CommitmentMismatch)
    ));

    // Initiator with aad1, Responder without associated data.
    let mut rng = seeded_rng(10);
    let (initiator, msg1) = Initiator::<XWingSha3>::start_with_aad(&mut rng, AAD1);
    let (responder, msg2) = Responder::<XWingSha3>::start(&mut rng, msg1).unwrap();
    let (_i_output, msg3) = initiator.finish(msg2).unwrap();
    assert!(matches!(
        responder.finish(msg3),
        Err(Error::CommitmentMismatch)
    ));
}

// === Zeroize ===

/// `Hash(label || len(aad) || aad)`: the digest the Initiator keeps for `aad1`.
fn aad_digest(label: &[u8], aad: &[u8]) -> Vec<u8> {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(label);
    h.update((aad.len() as u64).to_be_bytes());
    h.update(aad);
    h.finalize().to_vec()
}

/// Drops `state` in place and returns its raw bytes before and after.
fn bytes_before_and_after_drop<T>(state: T) -> (Vec<u8>, Vec<u8>) {
    let mut state = ManuallyDrop::new(state);
    let raw_ptr = &*state as *const T as *const u8;
    let read = || -> Vec<u8> {
        (0..core::mem::size_of::<T>())
            .map(|i| unsafe { ptr::read_volatile(raw_ptr.add(i)) })
            .collect()
    };
    let before = read();
    unsafe { ManuallyDrop::drop(&mut state) };
    (before, read())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn test_initiator_drop_wipes_aad1_digest() {
    let (initiator, _msg1) = Initiator::<XWingSha3>::start_with_aad(&mut seeded_rng(30), AAD1);
    let a1 = aad_digest(b"shortcake-aad1-v1", AAD1);
    let (before, after) = bytes_before_and_after_drop(initiator);
    assert!(contains(&before, &a1));
    assert!(!contains(&after, &a1));
}

// === Serialization (needs serde) ===

#[cfg(feature = "serde")]
mod serde_tests {
    use super::*;

    /// An Initiator that holds associated data refuses to serialize before
    /// it writes anything, so the output buffer stays untouched.
    #[test]
    fn test_initiator_with_aad1_refuses_to_serialize() {
        let mut buf = [0u8; 4096];
        let mut rng = seeded_rng(20);
        let (initiator, _msg1) = Initiator::<XWingSha3>::start_with_aad(&mut rng, AAD1);
        assert!(postcard::to_slice(&initiator, &mut buf).is_err());
        assert!(buf.iter().all(|&b| b == 0));
    }

    /// The Responder state holds no associated data. Started from message 1
    /// of a run with associated data, it serializes to the pinned state with
    /// this run's message 1 in place of the pinned one, loads back, and
    /// finishes with the associated data to the pinned SAS and session key.
    #[test]
    fn test_responder_state_serializes_as_before_with_aad() {
        let vectors = parse_vectors(include_str!("full_test_vectors.txt"));
        let aad_vectors = parse_vectors(include_str!("aad_test_vectors.txt"));
        let pinned_msg1 = expect_vector(&vectors, "msg1");
        let pinned_state = expect_vector(&vectors, "responder_state");
        assert!(pinned_state.starts_with(pinned_msg1));
        for (name, aad1, aad2) in CASES {
            let mut rng = seeded_rng(0);
            let (initiator, msg1) = Initiator::<XWingSha3>::start_with_aad(&mut rng, aad1);
            let msg1_hex = hex::encode(postcard::to_allocvec(&msg1).unwrap());
            let (responder, msg2) = Responder::<XWingSha3>::start(&mut rng, msg1).unwrap();
            let bytes = postcard::to_allocvec(&responder).unwrap();
            assert_eq!(
                hex::encode(&bytes),
                format!("{msg1_hex}{}", &pinned_state[pinned_msg1.len()..])
            );
            drop(responder);

            let responder: Responder<XWingSha3> = postcard::from_bytes(&bytes).unwrap();
            let (_i_output, msg3) = initiator.finish_with_aad(msg2, aad2).unwrap();
            let r_output = responder.finish_with_aad(msg3, aad1, aad2).unwrap();
            assert_eq!(
                hex::encode(r_output.sas_code()),
                expect_vector(&aad_vectors, &format!("{name}.sas"))
            );
            assert_eq!(
                hex::encode(r_output.into_session_key()),
                expect_vector(&aad_vectors, &format!("{name}.session_key"))
            );
        }
    }

    /// An Initiator started with empty aad1 serializes to today's pinned
    /// bytes, and can be restored and then finished with aad2.
    #[test]
    fn test_initiator_with_empty_aad1_serializes_as_before() {
        let vectors = parse_vectors(include_str!("full_test_vectors.txt"));
        let mut rng = seeded_rng(0);
        let (initiator, msg1) = Initiator::<XWingSha3>::start_with_aad(&mut rng, b"");
        let bytes = postcard::to_allocvec(&initiator).unwrap();
        assert_eq!(
            hex::encode(&bytes),
            expect_vector(&vectors, "initiator_state")
        );
        drop(initiator);

        let (responder, msg2) = Responder::<XWingSha3>::start(&mut rng, msg1).unwrap();
        let initiator: Initiator<XWingSha3> = postcard::from_bytes(&bytes).unwrap();
        let (i_output, msg3) = initiator.finish_with_aad(msg2, AAD2).unwrap();
        let r_output = responder.finish_with_aad(msg3, b"", AAD2).unwrap();
        assert_eq!(i_output.sas_code(), r_output.sas_code());

        let aad_vectors = parse_vectors(include_str!("aad_test_vectors.txt"));
        assert_eq!(
            hex::encode(i_output.sas_code()),
            expect_vector(&aad_vectors, "aad2_only.sas")
        );
    }

    /// State serialized by 0.1.0-pre.4 (the pinned blobs) still loads and
    /// finishes to the pinned SAS and session key.
    #[test]
    fn test_pre4_state_still_loads() {
        let vectors = parse_vectors(include_str!("full_test_vectors.txt"));
        let bytes = |key: &str| hex::decode(expect_vector(&vectors, key)).unwrap();

        let initiator: Initiator<XWingSha3> =
            postcard::from_bytes(&bytes("initiator_state")).unwrap();
        let msg2 = postcard::from_bytes(&bytes("msg2")).unwrap();
        let (i_output, msg3) = initiator.finish(msg2).unwrap();
        assert_eq!(postcard::to_allocvec(&msg3).unwrap(), bytes("msg3"));
        assert_eq!(
            hex::encode(i_output.sas_code()),
            expect_vector(&vectors, "sas")
        );

        let responder: Responder<XWingSha3> =
            postcard::from_bytes(&bytes("responder_state")).unwrap();
        let msg3 = postcard::from_bytes(&bytes("msg3")).unwrap();
        let r_output = responder.finish(msg3).unwrap();
        assert_eq!(
            hex::encode(r_output.sas_code()),
            expect_vector(&vectors, "sas")
        );
        assert_eq!(
            hex::encode(r_output.into_session_key()),
            expect_vector(&vectors, "session_key")
        );
    }

    /// Associated data is not part of the messages: messages 2 and 3 are
    /// byte-identical to the pinned run, and message 1 differs only in the
    /// commitment (pinned per case).
    #[test]
    fn test_pinned_aad_messages() {
        let vectors = parse_vectors(include_str!("full_test_vectors.txt"));
        let aad_vectors = parse_vectors(include_str!("aad_test_vectors.txt"));
        for (name, aad1, aad2) in CASES {
            let mut rng = seeded_rng(0);
            let (initiator, msg1) = Initiator::<XWingSha3>::start_with_aad(&mut rng, aad1);
            let msg1_hex = hex::encode(postcard::to_allocvec(&msg1).unwrap());
            // Same encapsulation key as the pinned run; only the commitment differs.
            let pinned_msg1 = expect_vector(&vectors, "msg1");
            assert_eq!(msg1_hex[..2436], pinned_msg1[..2436]);
            assert_eq!(
                &msg1_hex[2436..],
                expect_vector(&aad_vectors, &format!("{name}.commitment"))
            );

            let (_responder, msg2) = Responder::<XWingSha3>::start(&mut rng, msg1).unwrap();
            let msg2_hex = hex::encode(postcard::to_allocvec(&msg2).unwrap());
            assert_eq!(msg2_hex, expect_vector(&vectors, "msg2"));

            let (_i_output, msg3) = initiator.finish_with_aad(msg2, aad2).unwrap();
            let msg3_hex = hex::encode(postcard::to_allocvec(&msg3).unwrap());
            assert_eq!(msg3_hex, expect_vector(&vectors, "msg3"));
        }
    }

    /// Writes `tests/aad_test_vectors.txt` when
    /// `SHORTCAKE_GENERATE_AAD_TEST_VECTORS` is set, otherwise prints it.
    /// The name avoids the `generate_test_vectors` filter used to regenerate
    /// the main vectors file.
    #[test]
    fn regenerate_aad_vectors() {
        let mut output = String::new();
        output
            .push_str("# Shortcake XWingSha3 test vectors with associated data (auto-generated)\n");
        output.push_str("# Same RNG as full_test_vectors.txt. Message 1 differs from it only in\n");
        output.push_str("# the commitment, and messages 2 and 3 are unchanged.\n");
        output.push_str("# To regenerate:\n");
        output.push_str("#   SHORTCAKE_GENERATE_AAD_TEST_VECTORS=tests/aad_test_vectors.txt \\\n");
        output.push_str("#       cargo test --all-features -- regenerate_aad_vectors\n\n");
        output.push_str(&format!("aad1: {}\n", hex::encode(AAD1)));
        output.push_str(&format!("aad2: {}\n", hex::encode(AAD2)));
        for (name, aad1, aad2) in CASES {
            let mut rng = seeded_rng(0);
            let (_initiator, msg1) = Initiator::<XWingSha3>::start_with_aad(&mut rng, aad1);
            let msg1_hex = hex::encode(postcard::to_allocvec(&msg1).unwrap());
            let out = honest(0, aad1, aad2);
            output.push_str(&format!("\n{name}.commitment: {}\n", &msg1_hex[2436..]));
            output.push_str(&format!("{name}.sas: {}\n", out.i_sas));
            output.push_str(&format!("{name}.session_key: {}\n", out.i_key));
        }

        if let Ok(path) = std::env::var("SHORTCAKE_GENERATE_AAD_TEST_VECTORS") {
            std::fs::write(&path, &output).unwrap();
            eprintln!("Wrote test vectors to {path}");
        } else {
            eprintln!("{output}");
        }
    }
}
