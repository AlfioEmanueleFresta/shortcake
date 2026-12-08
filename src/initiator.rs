// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

//! Initiator protocol implementation.
//!
//! The Initiator starts the 3-move SAS protocol by generating a KEM keypair,
//! creating a commitment, and sending the first message.

use core::marker::PhantomData;

use digest::Output;
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::ciphersuite::{CipherSuite, Kem};
use crate::commitment;
use crate::error::Error;
use crate::responder::MessageTwo;
use crate::sas::{
    aad_digest, compute_sas, derive_session_key, transcript_aad, AAD1_DOMAIN_SEPARATOR,
    AAD2_DOMAIN_SEPARATOR,
};
use crate::verification::ProtocolOutput;
use crate::Nonce;

/// The first protocol message (Initiator -> Responder).
#[derive(Clone)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(bound(
        serialize = "<CS::Kem as Kem>::EncapsulationKey: serde::Serialize",
        deserialize = "<CS::Kem as Kem>::EncapsulationKey: serde::Deserialize<'de>",
    ))
)]
pub struct MessageOne<CS: CipherSuite> {
    /// The Initiator's encapsulation (public) key.
    pub(crate) ek: <CS::Kem as Kem>::EncapsulationKey,
    /// Commitment to the encapsulation key and nonce.
    pub(crate) commitment: Output<CS::Hash>,
}

/// The third protocol message (Initiator -> Responder).
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MessageThree {
    /// The Initiator's nonce, opening the commitment.
    pub(crate) initiator_nonce: Nonce,
}

/// Initiator state in the 3-move SAS protocol.
///
/// Created by [`Initiator::start`] (or [`Initiator::start_with_aad`]), which
/// generates a KEM keypair internally and produces the first protocol
/// message. Call [`Initiator::finish`] (or [`Initiator::finish_with_aad`])
/// after receiving the responder's reply to obtain a [`ProtocolOutput`] and
/// the final protocol message.
///
/// With the `serde` feature, a state started with non-empty associated data
/// cannot be serialized: serialization returns an error before it writes
/// anything. Every other state serializes to the same bytes as in earlier
/// versions.
#[cfg_attr(
    feature = "serde",
    derive(serde::Deserialize),
    serde(bound(
        deserialize = "<CS::Kem as Kem>::DecapsulationKey: serde::Deserialize<'de>, <CS::Kem as Kem>::EncapsulationKey: serde::Deserialize<'de>",
    ))
)]
pub struct Initiator<CS: CipherSuite> {
    dk: <CS::Kem as Kem>::DecapsulationKey,
    ek: <CS::Kem as Kem>::EncapsulationKey,
    initiator_nonce: Nonce,
    /// Digest of the associated data sent with message 1, `None` if empty.
    #[cfg_attr(feature = "serde", serde(skip_deserializing))]
    aad1_digest: Option<Output<CS::Hash>>,
    _marker: PhantomData<CS>,
}

// Written by hand, not derived, so that a state holding associated data is
// refused before anything is written. A derived impl writes the other fields
// first, which leaves a complete state without associated data in the
// output when the error is returned. Without associated data, this makes
// the same serializer calls as the derived impl in earlier versions.
#[cfg(feature = "serde")]
impl<CS: CipherSuite> serde::Serialize for Initiator<CS>
where
    <CS::Kem as Kem>::DecapsulationKey: serde::Serialize,
    <CS::Kem as Kem>::EncapsulationKey: serde::Serialize,
{
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error as _, SerializeStruct as _};
        if self.aad1_digest.is_some() {
            return Err(S::Error::custom(
                "state that holds associated data cannot be serialized",
            ));
        }
        let mut st = serializer.serialize_struct("Initiator", 4)?;
        st.serialize_field("dk", &self.dk)?;
        st.serialize_field("ek", &self.ek)?;
        st.serialize_field("initiator_nonce", &self.initiator_nonce)?;
        st.serialize_field("_marker", &self._marker)?;
        st.end()
    }
}

impl<CS: CipherSuite> Drop for Initiator<CS> {
    fn drop(&mut self) {
        self.initiator_nonce.zeroize();
        self.dk.zeroize();
        self.ek.zeroize();
        if let Some(ref mut a1) = self.aad1_digest {
            a1.as_mut_slice().zeroize();
        }
    }
}

impl<CS: CipherSuite> Initiator<CS> {
    /// Start the protocol as Initiator.
    ///
    /// Generates a KEM keypair internally and produces the first protocol
    /// message to send to the Responder.
    ///
    /// # Arguments
    ///
    /// * `rng` - A cryptographically secure random number generator.
    ///
    /// # Returns
    ///
    /// A tuple of (initiator_state, first_message).
    #[must_use]
    pub fn start(rng: &mut impl CryptoRng) -> (Self, MessageOne<CS>) {
        Self::start_with_aad(rng, &[])
    }

    /// Start the protocol as Initiator, binding associated data to the first
    /// message.
    ///
    /// `aad1` is data that the application sends next to the first message.
    /// It is authenticated, not encrypted: it goes into the commitment, the
    /// SAS and the session key, so the Responder must pass the same bytes to
    /// [`Responder::finish_with_aad`](crate::Responder::finish_with_aad). An
    /// empty `aad1` is the same as calling [`Initiator::start`]. See the
    /// crate-level docs on associated data.
    ///
    /// # Arguments
    ///
    /// * `rng` - A cryptographically secure random number generator.
    /// * `aad1` - The associated data sent with the first message.
    ///
    /// # Returns
    ///
    /// A tuple of (initiator_state, first_message).
    #[must_use = "the initiator state is needed for finish, and msg1 must be sent"]
    pub fn start_with_aad(rng: &mut impl CryptoRng, aad1: &[u8]) -> (Self, MessageOne<CS>) {
        let (dk, ek) = CS::Kem::generate(rng);

        let mut initiator_nonce = [0u8; 32];
        rng.fill_bytes(&mut initiator_nonce);

        let aad1_digest = aad_digest::<CS::Hash>(AAD1_DOMAIN_SEPARATOR, aad1);
        let commitment =
            commitment::commit::<CS::Hash>(ek.as_ref(), &initiator_nonce, aad1_digest.as_ref());

        let state = Self {
            dk,
            ek: ek.clone(),
            initiator_nonce,
            aad1_digest,
            _marker: PhantomData,
        };

        let message = MessageOne { ek, commitment };

        (state, message)
    }

    /// Process the responder's message and produce the protocol output.
    ///
    /// This decapsulates the ciphertext to recover the shared secret,
    /// checks for reflection attacks, and computes the SAS.
    ///
    /// # Arguments
    ///
    /// * `msg2` - The second protocol message from the Responder.
    ///
    /// # Returns
    ///
    /// A tuple of (protocol_output, third_message) on success.
    #[must_use = "the output holds the SAS and session key, and msg3 must be sent"]
    pub fn finish(self, msg2: MessageTwo<CS>) -> Result<(ProtocolOutput<CS>, MessageThree), Error> {
        self.finish_with_aad(msg2, &[])
    }

    /// Process the responder's message, and the associated data that came
    /// with it, and produce the protocol output.
    ///
    /// `aad2` is the data that the Responder sent next to the second message.
    /// It goes into the SAS and the session key, so pass exactly the bytes
    /// received. An empty `aad2` is the same as calling
    /// [`Initiator::finish`].
    ///
    /// # Arguments
    ///
    /// * `msg2` - The second protocol message from the Responder.
    /// * `aad2` - The associated data received with the second message.
    ///
    /// # Returns
    ///
    /// A tuple of (protocol_output, third_message) on success.
    #[must_use = "the output holds the SAS and session key, and msg3 must be sent"]
    pub fn finish_with_aad(
        self,
        msg2: MessageTwo<CS>,
        aad2: &[u8],
    ) -> Result<(ProtocolOutput<CS>, MessageThree), Error> {
        // Check for reflection attack: ek must not equal ct.
        // For KEMs where ek and ct have different sizes (e.g., X-Wing),
        // this check is always false and acts as defense-in-depth.
        if self.ek.as_ref().ct_eq(msg2.ct.as_ref()).into() {
            return Err(Error::ReflectionDetected);
        }

        // Decapsulate to get KEM shared secret
        let mut kem_ss =
            CS::Kem::decaps(&self.dk, &msg2.ct).map_err(|_| Error::DecapsulationFailed)?;

        // Associated data digests, `None` if both are empty
        let aad2_digest = aad_digest::<CS::Hash>(AAD2_DOMAIN_SEPARATOR, aad2);
        let aad = transcript_aad::<CS::Hash>(self.aad1_digest.as_ref(), aad2_digest.as_ref());

        // Derive session key from full transcript
        let session_key = derive_session_key::<CS::Hash>(
            self.ek.as_ref(),
            msg2.ct.as_ref(),
            &msg2.responder_nonce,
            &self.initiator_nonce,
            kem_ss.as_ref(),
            aad.as_ref(),
        );
        kem_ss.zeroize();

        // Compute SAS
        let sas = compute_sas::<CS::Hash>(
            &msg2.responder_nonce,
            &self.initiator_nonce,
            msg2.ct.as_ref(),
            aad.as_ref(),
        );

        let output = ProtocolOutput {
            sas,
            session_key,
            _marker: PhantomData,
        };

        let message = MessageThree {
            initiator_nonce: self.initiator_nonce,
        };

        Ok((output, message))
    }
}
