// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

//! # Shortcake
//!
//! A generic, `#![no_std]`-compatible Rust implementation of the Pasini-Vaudenay
//! 3-move SAS-based authenticated key agreement protocol.
//!
//! # Overview
//!
//! Shortcake is a protocol between two parties — an Initiator and a
//! Responder — for establishing a shared secret with human verification of
//! a short code (the SAS). After exchanging three protocol messages, both
//! sides compare a Short Authentication String out-of-band (e.g., by reading
//! digits aloud). If the strings match, each side derives the same shared
//! key.
//!
//! # Setup
//!
//! The protocol is generic over a [`CipherSuite`] that bundles a KEM and hash
//! function. Enable the `xwing` feature for a ready-to-use ciphersuite using
//! the X-Wing hybrid KEM (X25519 + ML-KEM-768) and SHA3-256.
//!
//! We will use [`XWingSha3`] in the examples below.
//!
//! See [`examples/protocol.rs`](https://github.com/facebook/shortcake/blob/main/examples/protocol.rs)
//! for a full working example.
//!
//! # Protocol Execution
//!
//! The protocol is a 3-move exchange. Each state transition consumes the
//! previous state, making it impossible to reuse or skip steps. Fallible
//! steps return [`Error`] on failure (e.g., commitment mismatch,
//! reflection attack detected, decapsulation failure).
//!
//! ## Move 1: Initiator starts
//!
//! The Initiator generates a KEM keypair internally, creates a commitment,
//! and produces a [`MessageOne`] to send to the Responder.
//!
//! ```ignore
//! use shortcake::{Initiator, XWingSha3};
//!
//! let mut rng = /* your CryptoRng */;
//! let (initiator, msg1) = Initiator::<XWingSha3>::start(&mut rng);
//! // Send msg1 to the Responder.
//! ```
//!
//! ## Move 2: Responder processes Move 1
//!
//! The Responder encapsulates to the Initiator's public key, generates a
//! nonce, and produces a [`MessageTwo`] to send back.
//!
//! ```ignore
//! use shortcake::{Responder, XWingSha3};
//!
//! let (responder, msg2) = Responder::<XWingSha3>::start(&mut rng, msg1)
//!     .expect("Responder failed to start");
//! // Send msg2 to the Initiator.
//! ```
//!
//! ## Move 3: Initiator processes Move 2
//!
//! The Initiator decapsulates the ciphertext, computes the SAS, and
//! produces a [`MessageThree`] to send back along with a [`ProtocolOutput`].
//!
//! ```ignore
//! let (i_output, msg3) = initiator.finish(msg2)
//!     .expect("Initiator failed to finish");
//! // Send msg3 to the Responder.
//! ```
//!
//! ## Responder processes Move 3
//!
//! The Responder verifies the commitment and computes its own [`ProtocolOutput`].
//!
//! ```ignore
//! let r_output = responder.finish(msg3)
//!     .expect("Responder failed to finish");
//! ```
//!
//! ## Verification
//!
//! Both parties compare their SAS codes out-of-band (e.g., reading
//! digits aloud, displaying an emoji sequence). Once confirmed, call
//! `into_session_key()` to obtain the session key.
//!
//! ```ignore
//! // Compare SAS codes out-of-band
//! assert_eq!(i_output.sas_code(), r_output.sas_code());
//!
//! // After human confirmation, extract the session key
//! let i_key = i_output.into_session_key();
//! let r_key = r_output.into_session_key();
//! ```
//!
//! # Associated data
//!
//! Applications can bind associated data to messages 1 and 2: bytes that
//! they send next to a protocol message, such as device or session metadata.
//! Associated data is authenticated, not encrypted, and is not part of the
//! protocol messages, so the application sends it itself.
//!
//! - `aad1` is sent with message 1. Pass it to [`Initiator::start_with_aad`]
//!   and [`Responder::finish_with_aad`]. It is bound into the commitment, the
//!   SAS and the session key, so it is fixed before the Responder replies.
//! - `aad2` is sent with message 2. Pass it to [`Initiator::finish_with_aad`]
//!   and [`Responder::finish_with_aad`]. It is bound into the SAS and the
//!   session key, so it is fixed before the Initiator reveals its nonce.
//!
//! The Responder starts with [`Responder::start`] as usual. At the end, it
//! passes exactly the `aad1` it received with message 1 and the `aad2` it
//! sent with message 2 to [`Responder::finish_with_aad`].
//!
//! ```ignore
//! // The application sends aad1 next to msg1, and aad2 next to msg2.
//! let (initiator, msg1) = Initiator::<XWingSha3>::start_with_aad(&mut rng, aad1);
//! let (responder, msg2) = Responder::<XWingSha3>::start(&mut rng, msg1)?;
//! let (i_output, msg3) = initiator.finish_with_aad(msg2, aad2)?;
//! let r_output = responder.finish_with_aad(msg3, aad1, aad2)?;
//! ```
//!
//! If both sides pass the same bytes, the protocol runs as usual. If they
//! differ, the Responder fails with [`Error::CommitmentMismatch`] (for
//! `aad1`) or the two SAS codes and session keys differ (for `aad2`).
//!
//! Empty associated data is the same as none: [`Initiator::start`],
//! [`Initiator::finish`] and [`Responder::finish`] call the `_with_aad`
//! functions with empty slices, and produce exactly the same messages, SAS
//! and session key as earlier versions of this crate.
//!
//! The hashes, with `len(x)` the 8-byte big-endian length of `x`:
//!
//! ```text
//! a1 = Hash("shortcake-aad1-v1" || len(aad1) || aad1)
//! a2 = Hash("shortcake-aad2-v1" || len(aad2) || aad2)
//! ```
//!
//! If `aad1` is not empty, `len(a1) || a1` is appended to the commitment
//! input. If `aad1` or `aad2` is not empty, `len(a1) || a1 || len(a2) || a2`
//! is appended to the SAS and session key inputs. Nothing else changes.
//!
//! Rules for callers:
//!
//! 1. Pass the same bytes on both sides. For data that is sent, use exactly
//!    the bytes sent or received, and never re-encode them.
//! 2. Associated data is not confidential. Anyone with a transcript can test
//!    guesses for it offline, so never put secrets in it, and do not rely on
//!    hashing to hide low-entropy values.
//! 3. Treat associated data as unauthenticated until both parties have
//!    confirmed that their SAS codes match, unless your protocol
//!    authenticates it another way. Do nothing irreversible based on it
//!    before then.
//! 4. Empty associated data binds nothing. If your protocol needs associated
//!    data, reject empty input instead of passing it, and do not decide
//!    whether to use associated data based on what the peer sent.
//! 5. If one input holds several fields, encode them unambiguously (for
//!    example with length prefixes). If several applications share this
//!    crate, start `aad1` with a fixed label for your application: `aad1`
//!    is bound into the commitment, the SAS and the session key. The label
//!    can be implicit: known to both sides and never sent.
//! 6. An Initiator started with non-empty `aad1` cannot be serialized
//!    (serialization returns an error), so keep it in memory. The Responder
//!    state holds no associated data and serializes as before; the
//!    application keeps `aad1` and `aad2` until it calls
//!    [`Responder::finish_with_aad`].
//!
//! # Features
//!
//! - `xwing` — Ciphersuite using X-Wing (X25519 + ML-KEM-768) and SHA3-256,
//!   providing both classical and post-quantum security.
//! - `dhkem-p256` — Ciphersuite using DHKEM(P-256, HKDF-SHA256) per RFC 9180
//!   and SHA-256, at the 128-bit security level. Classical only.
//! - `dhkem-p384` — Ciphersuite using DHKEM(P-384, HKDF-SHA384) per RFC 9180
//!   and SHA-384, at the 192-bit security level. Classical only.
//! - `std` — Enable `std::error::Error` impl for the error type (disabled
//!   by default for `no_std`).
//!
//! The DHKEM suites give no post-quantum security, so they do not protect
//! against harvest-now-decrypt-later attacks; prefer `xwing` where that
//! matters.

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs, rust_2018_idioms)]

mod ciphersuite;
mod commitment;
mod error;
mod initiator;
mod responder;
mod sas;
#[cfg(any(feature = "xwing", feature = "dhkem-p256", feature = "dhkem-p384"))]
mod util;
mod verification;

pub use ciphersuite::{CipherSuite, Kem};
pub use error::Error;
#[cfg(feature = "getrandom")]
pub use getrandom;
pub use initiator::{Initiator, MessageOne, MessageThree};
pub use rand_core;
pub use responder::{MessageTwo, Responder};
pub use verification::ProtocolOutput;

#[cfg(feature = "xwing")]
mod xwing;

#[cfg(feature = "xwing")]
#[cfg_attr(docsrs, doc(cfg(feature = "xwing")))]
pub use xwing::{
    XWingCiphertext, XWingDecapsulationKey, XWingEncapsulationKey, XWingKem, XWingKemError,
    XWingSha3, XWingSharedSecret,
};

#[cfg(any(feature = "dhkem-p256", feature = "dhkem-p384"))]
mod dhkem;

#[cfg(feature = "dhkem-p256")]
#[cfg_attr(docsrs, doc(cfg(feature = "dhkem-p256")))]
pub use dhkem::{
    DhkemP256Sha256, P256Ciphertext, P256DecapsulationKey, P256EncapsulationKey, P256Kem,
    P256SharedSecret,
};

#[cfg(feature = "dhkem-p384")]
#[cfg_attr(docsrs, doc(cfg(feature = "dhkem-p384")))]
pub use dhkem::{
    DhkemP384Sha384, P384Ciphertext, P384DecapsulationKey, P384EncapsulationKey, P384Kem,
    P384SharedSecret,
};

#[cfg(any(feature = "dhkem-p256", feature = "dhkem-p384"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "dhkem-p256", feature = "dhkem-p384"))))]
pub use dhkem::DhKemError;

/// 32-byte nonce used in the protocol.
pub type Nonce = [u8; 32];
