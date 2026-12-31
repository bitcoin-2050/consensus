// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fuzzes the compact target codec (`nBits`) on the first four bytes of the input: decoding
//! never panics, its faults are those of a plain formula, encoding never sets the sign bit, and
//! a decoded value encodes and decodes back to itself.

#![no_main]

use bitcoin2050_consensus::{decode_compact, encode_compact};
use libfuzzer_sys::fuzz_target;

/// The sign bit of the compact form.
const SIGN_BIT: u32 = 0x0080_0000;

/// The two faults, computed plainly from the mantissa shifted right for an exponent below three
/// bytes.
fn plain_flags(bits: u32) -> (bool, bool) {
    let exponent = bits >> 24;
    let mut word = bits & 0x007f_ffff;
    if exponent <= 3 {
        word >>= 8 * (3 - exponent);
    }
    let is_negative = word != 0 && bits & SIGN_BIT != 0;
    let is_overflowing = word != 0
        && (exponent > 34 || (word > 0xff && exponent > 33) || (word > 0xffff && exponent > 32));
    (is_negative, is_overflowing)
}

fuzz_target!(|data: &[u8]| {
    let Some(bits_bytes) = data.first_chunk::<4>() else {
        return;
    };
    let bits = u32::from_le_bytes(*bits_bytes);
    let decoded = decode_compact(bits);
    assert_eq!(
        (decoded.is_negative, decoded.is_overflowing),
        plain_flags(bits),
        "flags of {bits:#010x}"
    );
    let encoded = encode_compact(decoded.value);
    assert_eq!(encoded & SIGN_BIT, 0, "sign bit set encoding {bits:#010x}");
    let decoded_again = decode_compact(encoded);
    assert_eq!(
        decoded_again.value, decoded.value,
        "round trip of {bits:#010x}"
    );
    assert!(!decoded_again.is_negative);
    assert!(!decoded_again.is_overflowing);
});
