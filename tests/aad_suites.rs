// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

//! Associated data round trip and tamper checks for every enabled suite.

#![allow(dead_code)]

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use shortcake::{CipherSuite, Error, Initiator, Responder};

fn run<CS: CipherSuite>(i: (&[u8], &[u8]), r: (&[u8], &[u8])) -> Result<bool, Error> {
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let (initiator, msg1) = Initiator::<CS>::start_with_aad(&mut rng, i.0);
    let (responder, msg2) = Responder::<CS>::start(&mut rng, msg1)?;
    let (i_output, msg3) = initiator.finish_with_aad(msg2, i.1)?;
    let r_output = responder.finish_with_aad(msg3, r.0, r.1)?;
    let same_sas = i_output.sas_code() == r_output.sas_code();
    let same_key = i_output.into_session_key() == r_output.into_session_key();
    assert_eq!(same_sas, same_key);
    Ok(same_sas)
}

fn check_suite<CS: CipherSuite>() {
    let (a1, a2): (&[u8], &[u8]) = (b"aad1", b"aad2");
    assert_eq!(run::<CS>((a1, a2), (a1, a2)), Ok(true));
    assert_eq!(
        run::<CS>((a1, a2), (b"aad!", a2)),
        Err(Error::CommitmentMismatch)
    );
    assert_eq!(
        run::<CS>((a1, a2), (b"", a2)),
        Err(Error::CommitmentMismatch)
    );
    assert_eq!(run::<CS>((a1, a2), (a1, b"aad!")), Ok(false));
    assert_eq!(run::<CS>((a1, b""), (a1, a2)), Ok(false));
}

#[cfg(feature = "xwing")]
#[test]
fn test_aad_xwing_sha3() {
    check_suite::<shortcake::XWingSha3>();
}

#[cfg(feature = "dhkem-p256")]
#[test]
fn test_aad_dhkem_p256_sha256() {
    check_suite::<shortcake::DhkemP256Sha256>();
}

#[cfg(feature = "dhkem-p384")]
#[test]
fn test_aad_dhkem_p384_sha384() {
    check_suite::<shortcake::DhkemP384Sha384>();
}
