// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

//! Full 3-move SAS protocol demo with associated data, using the X-Wing +
//! SHA3-256 ciphersuite.
//!
//! Run with:
//! ```sh
//! cargo run --example protocol_with_aad --features xwing
//! ```

use rand_core::UnwrapErr;
use shortcake::{Initiator, Responder, XWingSha3};

fn main() {
    let mut initiator_rng = UnwrapErr(getrandom::SysRng);
    let mut responder_rng = UnwrapErr(getrandom::SysRng);

    // Associated data that the application sends next to msg1 and msg2, for
    // example device metadata. It is authenticated, not encrypted.
    let aad1: &[u8] = b"initiator device metadata";
    let aad2: &[u8] = b"responder device metadata";

    // Move 1: Initiator starts. Send msg1 and aad1.
    let (initiator, msg1) = Initiator::<XWingSha3>::start_with_aad(&mut initiator_rng, aad1);

    // Move 2: Responder receives msg1 and aad1. Send msg2 and aad2.
    let (responder, msg2) =
        Responder::<XWingSha3>::start(&mut responder_rng, msg1).expect("Responder failed to start");

    // Move 3: Initiator receives msg2 and aad2. Send msg3.
    let (i_output, msg3) = initiator
        .finish_with_aad(msg2, aad2)
        .expect("Initiator failed to finish");

    // Responder receives msg3 and finishes with the aad1 it received and the
    // aad2 it sent. This fails if the two sides used different aad1.
    let r_output = responder
        .finish_with_aad(msg3, aad1, aad2)
        .expect("Responder failed to finish");

    // Both parties display their SAS codes for out-of-band comparison. The
    // codes differ if the two sides used different aad2.
    println!("Initiator SAS: {:02x?}", i_output.sas_code());
    println!("Responder SAS: {:02x?}", r_output.sas_code());
    assert_eq!(
        i_output.sas_code(),
        r_output.sas_code(),
        "SAS codes must match"
    );

    // After human confirms SAS codes match, extract shared secrets
    let i_secret = i_output.into_session_key();
    let r_secret = r_output.into_session_key();
    assert_eq!(
        i_secret.as_slice(),
        r_secret.as_slice(),
        "Shared secrets must match"
    );

    println!(
        "shared secret ({} bytes): {:?}",
        i_secret.as_slice().len(),
        hex::encode(i_secret.as_slice())
    );
    println!("Protocol complete!");
}
