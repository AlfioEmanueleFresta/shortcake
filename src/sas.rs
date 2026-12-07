// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

//! SAS and session key derivation.

use digest::{Digest, Output};
use subtle::{Choice, ConstantTimeEq};

use crate::Nonce;

/// Domain separation string for SAS derivation.
const SAS_DOMAIN_SEPARATOR: &[u8] = b"shortcake-sas-v1";

/// Domain separation string for session key derivation.
const SESSION_KEY_DOMAIN_SEPARATOR: &[u8] = b"shortcake-session-key-v1";

/// Domain separation string for the digest of the associated data sent
/// with message 1.
pub(crate) const AAD1_DOMAIN_SEPARATOR: &[u8] = b"shortcake-aad1-v1";

/// Domain separation string for the digest of the associated data sent
/// with message 2.
pub(crate) const AAD2_DOMAIN_SEPARATOR: &[u8] = b"shortcake-aad2-v1";

/// I2OSP(n, 8) from RFC 8017: encode an integer as 8 bytes big-endian.
fn i2osp_8(n: usize) -> [u8; 8] {
    (n as u64).to_be_bytes()
}

/// Hash a domain separator and a sequence of fields, each length-prefixed
/// with I2OSP(len, 8) per RFC 8017.
pub(crate) fn hash_fields<H: Digest>(domain_sep: &[u8], fields: &[&[u8]]) -> Output<H> {
    let mut h = H::new();
    h.update(domain_sep);
    for field in fields {
        h.update(i2osp_8(field.len()));
        h.update(field);
    }
    h.finalize()
}

/// Digest of one associated data input under its label
/// ([`AAD1_DOMAIN_SEPARATOR`] or [`AAD2_DOMAIN_SEPARATOR`]), or `None` if the
/// input is empty.
///
/// `Hash(label || len(aad) || aad)`
pub(crate) fn aad_digest<H: Digest>(label: &[u8], aad: &[u8]) -> Option<Output<H>> {
    (!aad.is_empty()).then(|| hash_fields::<H>(label, &[aad]))
}

/// The two digests `[a1, a2]` that the SAS and the session key bind, or
/// `None` if both associated data inputs were empty.
///
/// If only one input was empty, its digest is the digest of the empty
/// string, so both fields are always present together.
pub(crate) fn transcript_aad<H: Digest>(
    a1: Option<&Output<H>>,
    a2: Option<&Output<H>>,
) -> Option<[Output<H>; 2]> {
    if a1.is_none() && a2.is_none() {
        return None;
    }
    let a1 = a1
        .cloned()
        .unwrap_or_else(|| hash_fields::<H>(AAD1_DOMAIN_SEPARATOR, &[&[]]));
    let a2 = a2
        .cloned()
        .unwrap_or_else(|| hash_fields::<H>(AAD2_DOMAIN_SEPARATOR, &[&[]]));
    Some([a1, a2])
}

/// The maximum length of the SAS in bytes, equal to the nonce size.
pub const SAS_MAX_LEN: usize = core::mem::size_of::<Nonce>();

/// A Short Authenticated String.
///
/// Contains the full [`SAS_MAX_LEN`]-byte SAS value. Callers should
/// truncate to their desired length when displaying or comparing
/// out-of-band.
///
/// Equality (`==` and [`ConstantTimeEq`]) is constant time.
#[derive(Clone, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Sas(pub(crate) [u8; SAS_MAX_LEN]);

impl Sas {
    /// Returns the full raw SAS bytes.
    ///
    /// Truncate to a prefix of the desired length before displaying.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SAS_MAX_LEN] {
        &self.0
    }
}

impl AsRef<[u8]> for Sas {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl ConstantTimeEq for Sas {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0[..].ct_eq(&other.0[..])
    }
}

/// Constant time, via [`ConstantTimeEq`].
impl PartialEq for Sas {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Sas {}

impl core::fmt::Debug for Sas {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Sas({:02x?})", self.0)
    }
}

/// Compute the SAS from protocol values.
///
/// The computation, with `len(x)` the 8-byte big-endian length of `x`:
/// ```text
/// hash = Hash("shortcake-sas-v1" || len(initiator_nonce) || initiator_nonce
///             || len(ct_bytes) || ct_bytes [|| len(a1) || a1 || len(a2) || a2])
/// sas = responder_nonce XOR hash[0..SAS_MAX_LEN]
/// ```
///
/// The bracketed part is present only with associated data (`aad` is
/// `Some([a1, a2])`). Every field is length-prefixed, which ensures
/// unambiguous parsing for variable-length ciphertext types.
pub fn compute_sas<H: Digest>(
    responder_nonce: &Nonce,
    initiator_nonce: &Nonce,
    ct_bytes: &[u8],
    aad: Option<&[Output<H>; 2]>,
) -> Sas {
    let hash = match aad {
        None => hash_fields::<H>(SAS_DOMAIN_SEPARATOR, &[initiator_nonce, ct_bytes]),
        Some([a1, a2]) => hash_fields::<H>(
            SAS_DOMAIN_SEPARATOR,
            &[initiator_nonce, ct_bytes, a1.as_slice(), a2.as_slice()],
        ),
    };

    let mut sas = [0u8; SAS_MAX_LEN];
    for i in 0..SAS_MAX_LEN {
        sas[i] = responder_nonce[i] ^ hash[i];
    }
    Sas(sas)
}

/// Derive a session key from the full protocol transcript.
///
/// Inputs are ordered by protocol message flow, each length-prefixed with
/// its 8-byte big-endian length `len(x)`:
/// ```text
/// Hash("shortcake-session-key-v1" || len(ek) || ek || len(ct) || ct
///      || len(responder_nonce) || responder_nonce
///      || len(initiator_nonce) || initiator_nonce || len(kem_ss) || kem_ss
///      [|| len(a1) || a1 || len(a2) || a2])
/// ```
///
/// The bracketed part is present only with associated data (`aad` is
/// `Some([a1, a2])`).
pub fn derive_session_key<H: Digest>(
    ek_bytes: &[u8],
    ct_bytes: &[u8],
    responder_nonce: &Nonce,
    initiator_nonce: &Nonce,
    kem_ss: &[u8],
    aad: Option<&[Output<H>; 2]>,
) -> Output<H> {
    match aad {
        None => hash_fields::<H>(
            SESSION_KEY_DOMAIN_SEPARATOR,
            &[ek_bytes, ct_bytes, responder_nonce, initiator_nonce, kem_ss],
        ),
        Some([a1, a2]) => hash_fields::<H>(
            SESSION_KEY_DOMAIN_SEPARATOR,
            &[
                ek_bytes,
                ct_bytes,
                responder_nonce,
                initiator_nonce,
                kem_ss,
                a1.as_slice(),
                a2.as_slice(),
            ],
        ),
    }
}

// Ensure the SAS max length does not exceed the minimum expected hash output size.
const _: () = assert!(
    SAS_MAX_LEN <= 32,
    "SAS_MAX_LEN must not exceed the minimum expected hash output size"
);

#[cfg(test)]
mod tests {
    #[cfg(feature = "xwing")]
    use super::*;

    #[test]
    fn test_sas_eq_matches_ct_eq() {
        use subtle::ConstantTimeEq;

        let a = super::Sas([7u8; super::SAS_MAX_LEN]);
        let mut b = a;
        assert!(a == b && bool::from(a.ct_eq(&b)));

        b.0[super::SAS_MAX_LEN - 1] ^= 1;
        assert!(a != b && !bool::from(a.ct_eq(&b)));
    }

    #[cfg(feature = "xwing")]
    #[test]
    fn test_sas_deterministic() {
        use sha3::Sha3_256;

        let responder_nonce = [1u8; 32];
        let initiator_nonce = [2u8; 32];
        let ct = [3u8; 32];

        let sas1 = compute_sas::<Sha3_256>(&responder_nonce, &initiator_nonce, &ct, None);
        let sas2 = compute_sas::<Sha3_256>(&responder_nonce, &initiator_nonce, &ct, None);

        assert_eq!(sas1, sas2);
    }

    #[cfg(feature = "xwing")]
    #[test]
    fn test_sas_changes_with_inputs() {
        use sha3::Sha3_256;

        let responder_nonce = [1u8; 32];
        let initiator_nonce = [2u8; 32];
        let ct = [3u8; 32];

        let sas1 = compute_sas::<Sha3_256>(&responder_nonce, &initiator_nonce, &ct, None);

        let mut different_nonce = responder_nonce;
        different_nonce[0] = 99;
        let sas2 = compute_sas::<Sha3_256>(&different_nonce, &initiator_nonce, &ct, None);

        assert_ne!(sas1, sas2);
    }

    /// Known-answer test for the associated data hashing, with no RNG.
    /// The expected values were computed independently from the formulas in
    /// the docs.
    #[cfg(feature = "xwing")]
    #[test]
    fn test_aad_known_answers() {
        use crate::commitment::commit;
        use sha3::Sha3_256;

        let ek = [1u8; 40];
        let initiator_nonce = [2u8; 32];
        let ct = [3u8; 48];
        let responder_nonce = [4u8; 32];
        let kem_ss = [5u8; 32];

        let a1 = aad_digest::<Sha3_256>(AAD1_DOMAIN_SEPARATOR, b"aad1").unwrap();
        let a2 = aad_digest::<Sha3_256>(AAD2_DOMAIN_SEPARATOR, b"aad2").unwrap();
        assert!(aad_digest::<Sha3_256>(AAD1_DOMAIN_SEPARATOR, b"").is_none());
        assert!(aad_digest::<Sha3_256>(AAD2_DOMAIN_SEPARATOR, b"").is_none());
        assert_eq!(
            hex::encode(a1),
            "2e2df719b8815b60e464340027c1252831425b326dede591d9f1b85b665361c5"
        );
        assert_eq!(
            hex::encode(a2),
            "580443531b13d97d8d9dca8ba5194a5616ca4330cdc312b59a2ad4d0f374a7b8"
        );

        assert_eq!(
            hex::encode(commit::<Sha3_256>(&ek, &initiator_nonce, None)),
            "2f36215b2e467d43498f7a2456b5dd9100b5f4b2b2705a4ad9aa703d066d2b57"
        );
        assert_eq!(
            hex::encode(commit::<Sha3_256>(&ek, &initiator_nonce, Some(&a1))),
            "9c15ff08862df8d04f24064774a8ffaa453b58c5e028fa81e413195315b36afb"
        );

        let both = transcript_aad::<Sha3_256>(Some(&a1), Some(&a2));
        let a2_only = transcript_aad::<Sha3_256>(None, Some(&a2));
        assert!(transcript_aad::<Sha3_256>(None, None).is_none());

        let sas = |aad: Option<&[Output<Sha3_256>; 2]>| {
            hex::encode(compute_sas::<Sha3_256>(&responder_nonce, &initiator_nonce, &ct, aad).0)
        };
        assert_eq!(
            sas(None),
            "133ba0d7fb779218283d7cfa6120b24653f9db5431e6683ce7ce4901fafad37c"
        );
        assert_eq!(
            sas(both.as_ref()),
            "92aa73baa2b66fdeff262983c6a311a66e878c8c6b9494ec03ceeb62b8902018"
        );
        assert_eq!(
            sas(a2_only.as_ref()),
            "4eb3af674b2a87fe1fb2847b1b87c0ceecadab3e285c7880f4caffabf7b465e2"
        );

        let key = |aad: Option<&[Output<Sha3_256>; 2]>| {
            hex::encode(derive_session_key::<Sha3_256>(
                &ek,
                &ct,
                &responder_nonce,
                &initiator_nonce,
                &kem_ss,
                aad,
            ))
        };
        assert_eq!(
            key(None),
            "6751a600a526cbaa761c270475687bd4f94571828b90051118e79104ebbe8580"
        );
        assert_eq!(
            key(both.as_ref()),
            "8d8898aa21e17550ce2a8ee84732c43500544a41f4e69c6bc63bc3242d79b4b3"
        );
    }
}
