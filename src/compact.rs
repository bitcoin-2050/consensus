// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The compact form of a target, the header's `nBits`: one exponent byte, then a sign
//! bit and a 23-bit mantissa. The number is `mantissa * 256^(exponent - 3)`.
//!
//! Decoded byte by byte: each mantissa byte lands at the byte position its exponent gives,
//! below the units (dropped), inside the 256 bits, or above them (an overflow). The known
//! values are in `tests/known_vectors.rs`.

use crate::uint256::{U256, U256_SIZE_BYTES};

/// The sign bit, inside the mantissa's top byte (`0x00800000` of the compact form).
const SIGN_BIT_OF_TOP_BYTE: u8 = 0x80;

/// The mantissa holds three bytes: the exponent counts them in the number's size.
const MANTISSA_SIZE_BYTES: usize = 3;

/// A compact target decoded, with its two faults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecodedCompact {
    /// The number, its bits past 256 dropped.
    pub value: U256,
    /// The sign bit is set on a mantissa that is not zero.
    pub is_negative: bool,
    /// A non-zero mantissa byte lands past the 256 bits.
    pub is_overflowing: bool,
}

/// Where one byte of the mantissa lands.
enum BytePlacement {
    /// Below the units: dropped (exponent below 3).
    BelowTheUnits,
    /// At this position, `256^position` being its weight.
    Inside(usize),
    /// Past the 256 bits.
    AboveTheTop,
}

/// The placement of the mantissa byte of weight `256^significance` in the mantissa.
fn place_mantissa_byte(exponent_bytes: u8, significance: usize) -> BytePlacement {
    // An exponent byte plus a significance below 3 is far below `usize::MAX`.
    let shifted_significance = usize::from(exponent_bytes).saturating_add(significance);
    let Some(position) = shifted_significance.checked_sub(MANTISSA_SIZE_BYTES) else {
        return BytePlacement::BelowTheUnits;
    };
    if position >= U256_SIZE_BYTES {
        return BytePlacement::AboveTheTop;
    }
    BytePlacement::Inside(position)
}

/// Decodes `bits`.
#[must_use]
pub fn decode_compact(bits: u32) -> DecodedCompact {
    let [exponent_bytes, signed_top_byte, middle_byte, low_byte] = bits.to_be_bytes();
    let has_sign_bit = signed_top_byte & SIGN_BIT_OF_TOP_BYTE != 0;
    let top_byte = signed_top_byte & !SIGN_BIT_OF_TOP_BYTE;
    let mantissa_low_byte_first = [low_byte, middle_byte, top_byte];
    let mut value_bytes = [0_u8; U256_SIZE_BYTES];
    let mut has_kept_mantissa = false;
    let mut is_overflowing = false;
    for (significance, byte) in mantissa_low_byte_first.into_iter().enumerate() {
        let is_byte_set = byte != 0;
        match place_mantissa_byte(exponent_bytes, significance) {
            BytePlacement::BelowTheUnits => {}
            BytePlacement::Inside(position) => {
                has_kept_mantissa |= is_byte_set;
                write_byte_at_position(&mut value_bytes, position, byte);
            }
            BytePlacement::AboveTheTop => {
                has_kept_mantissa |= is_byte_set;
                is_overflowing |= is_byte_set;
            }
        }
    }
    DecodedCompact {
        value: U256::from_big_endian_bytes(value_bytes),
        is_negative: has_kept_mantissa && has_sign_bit,
        is_overflowing,
    }
}

/// Writes the byte of weight `256^position` into big-endian bytes.
fn write_byte_at_position(big_endian_bytes: &mut [u8; U256_SIZE_BYTES], position: usize, byte: u8) {
    let Some(index) = (U256_SIZE_BYTES - 1).checked_sub(position) else {
        return;
    };
    if let Some(slot) = big_endian_bytes.get_mut(index) {
        *slot = byte;
    }
}

/// The compact form of `value`, rounded down to three significant bytes, never with the sign
/// bit set.
#[must_use]
pub fn encode_compact(value: U256) -> u32 {
    let significant_bytes = value.significant_byte_count();
    let top_byte = byte_below_top(value, significant_bytes, 0);
    let middle_byte = byte_below_top(value, significant_bytes, 1);
    let low_byte = byte_below_top(value, significant_bytes, 2);
    // A top byte with its high bit set would read as the sign: the mantissa moves down
    // one byte and the exponent grows by one.
    let is_top_bit_set = top_byte & SIGN_BIT_OF_TOP_BYTE != 0;
    let (exponent_bytes, mantissa) = if is_top_bit_set {
        (
            significant_bytes.saturating_add(1),
            [0, top_byte, middle_byte],
        )
    } else {
        (significant_bytes, [top_byte, middle_byte, low_byte])
    };
    // At most 32 significant bytes plus one: always a byte.
    let exponent_byte = u8::try_from(exponent_bytes).unwrap_or(u8::MAX);
    let [mantissa_top, mantissa_middle, mantissa_low] = mantissa;
    u32::from_be_bytes([exponent_byte, mantissa_top, mantissa_middle, mantissa_low])
}

/// The byte `depth` positions below the top significant byte, zero below the units.
fn byte_below_top(value: U256, significant_bytes: usize, depth: usize) -> u8 {
    let Some(top_position) = significant_bytes.checked_sub(1) else {
        return 0;
    };
    let Some(position) = top_position.checked_sub(depth) else {
        return 0;
    };
    value.byte_at_position(position)
}

/// The exponent and the mantissa of `0x1d00ffff`, the difficulty of the first block, which is 1.
const DIFFICULTY_ONE_EXPONENT: i32 = 0x1d;
const DIFFICULTY_ONE_MANTISSA: f64 = 0xffff as f64;

/// The difficulty of a header as everyone shows it: how many times harder than the first block, whose bits are
/// `0x1d00ffff`. Infinite for a target of zero.
///
/// It is for people: no rule reads it, and it is rounded. To compare two headers, compare their targets, or their
/// `ChainWork`. Bits that no node takes, whose target is negative or too large, have a number here too, the one that
/// nodes show: [`decode_compact`] says which bits these are.
///
/// ```
/// use bitcoin2050_consensus::difficulty_of;
///
/// assert_eq!(difficulty_of(0x1d00_ffff), 1.0);
/// assert_eq!(difficulty_of(0x1b04_04cb).round(), 16_307.0); // January 2011
/// ```
#[must_use]
pub fn difficulty_of(bits: u32) -> f64 {
    let [exponent, high, middle, low] = bits.to_be_bytes();
    let mantissa = u32::from_be_bytes([0, high, middle, low]);
    // Multiplied one step at a time, as nodes do: the last digit is then the same as theirs.
    let mut difficulty = DIFFICULTY_ONE_MANTISSA / f64::from(mantissa);
    for _ in i32::from(exponent)..DIFFICULTY_ONE_EXPONENT {
        difficulty *= 256.0;
    }
    for _ in DIFFICULTY_ONE_EXPONENT..i32::from(exponent) {
        difficulty /= 256.0;
    }
    difficulty
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{DecodedCompact, decode_compact, difficulty_of, encode_compact};
    use crate::drawn_cases::from_the_same_seed;
    use crate::uint256::U256;

    /// Whether the target overflows, written as the usual one-line formula: the mantissa already
    /// shifted right for an exponent below 3.
    fn plain_overflow_flag(bits: u32) -> bool {
        let exponent = bits >> 24;
        let mut word = bits & 0x007f_ffff;
        if exponent <= 3 {
            word >>= 8 * (3 - exponent);
        }
        word != 0
            && (exponent > 34 || (word > 0xff && exponent > 33) || (word > 0xffff && exponent > 32))
    }

    /// Whether the target is negative, written the same way.
    fn plain_negative_flag(bits: u32) -> bool {
        let exponent = bits >> 24;
        let mut word = bits & 0x007f_ffff;
        if exponent <= 3 {
            word >>= 8 * (3 - exponent);
        }
        word != 0 && bits & 0x0080_0000 != 0
    }

    #[test]
    fn passing_the_mainnet_genesis_bits_decode_to_ffff_times_256_to_the_26() {
        let decoded = decode_compact(0x1d00_ffff);
        assert_eq!(
            decoded.value.to_string(),
            "00000000ffff0000000000000000000000000000000000000000000000000000"
        );
        assert!(!decoded.is_negative);
        assert!(!decoded.is_overflowing);
    }

    #[test]
    fn breaking_a_byte_past_the_top_sets_the_overflow_flag() {
        assert!(decode_compact(0x2101_0000).is_overflowing);
        assert!(decode_compact(0x2300_00ff).is_overflowing);
        assert!(decode_compact(0xff12_3456).is_overflowing);
    }

    #[test]
    fn neutral_bytes_below_the_units_are_dropped_without_a_flag() {
        let decoded = decode_compact(0x0112_3456);
        assert_eq!(decoded.value, U256::from_u64(0x12));
        assert!(!decoded.is_overflowing);
        assert!(!decoded.is_negative);
    }

    #[test]
    fn derived_the_overflow_flag_is_right_at_every_exponent() {
        let mantissas = [
            0, 1, 0xff, 0x100, 0xffff, 0x01_0000, 0x7f_ffff, 0x80_0000, 0x80_00ff, 0xff_ffff,
        ];
        for exponent in 0..=255_u32 {
            for mantissa in mantissas {
                let bits = (exponent << 24) | mantissa;
                let decoded = decode_compact(bits);
                assert_eq!(
                    decoded.is_overflowing,
                    plain_overflow_flag(bits),
                    "{bits:#010x}"
                );
                assert_eq!(
                    decoded.is_negative,
                    plain_negative_flag(bits),
                    "{bits:#010x}"
                );
            }
        }
    }

    #[test]
    fn passing_encoding_never_sets_the_sign_bit() {
        // The network's `bignum_SetCompact`: 0x80 encodes as 0x02008000, not 0x01800000.
        assert_eq!(encode_compact(U256::from_u64(0x80)), 0x0200_8000);
        assert_eq!(encode_compact(U256::MAX), 0x2100_ffff);
        assert_eq!(encode_compact(U256::ZERO), 0);
    }

    proptest! {
        #![proptest_config(from_the_same_seed())]

        #[test]
        fn derived_decoding_agrees_with_the_flags_on_any_bits(bits in any::<u32>()) {
            let decoded = decode_compact(bits);
            prop_assert_eq!(decoded.is_overflowing, plain_overflow_flag(bits));
            prop_assert_eq!(decoded.is_negative, plain_negative_flag(bits));
        }

        #[test]
        fn inverse_encoding_then_decoding_keeps_the_rounded_number(bits in any::<u32>()) {
            let DecodedCompact { value, .. } = decode_compact(bits);
            let encoded = encode_compact(value);
            let decoded_again = decode_compact(encoded);
            prop_assert_eq!(decoded_again.value, value);
            prop_assert!(!decoded_again.is_negative);
            prop_assert!(!decoded_again.is_overflowing);
            prop_assert_eq!(encode_compact(decoded_again.value), encoded);
        }

        #[test]
        fn derived_codec_agrees_with_rust_bitcoin_on_positive_targets(bits in any::<u32>()) {
            let decoded = decode_compact(bits);
            let has_sign_bit = bits & 0x0080_0000 != 0;
            if !decoded.is_negative && !decoded.is_overflowing && !has_sign_bit {
                let reference = bitcoin::pow::Target::from_compact(
                    bitcoin::pow::CompactTarget::from_consensus(bits),
                );
                prop_assert_eq!(decoded.value.to_big_endian_bytes(), reference.to_be_bytes());
                prop_assert_eq!(
                    encode_compact(decoded.value),
                    reference.to_compact_lossy().to_consensus()
                );
            }
        }
    }

    /// The network's `SetCompact` leaves the sign bit out before it shifts the digits: under one, a number whose digits all
    /// go is zero, and not negative. The reference of the test above takes that bit for a digit: it is not asked here.
    #[test]
    fn derived_a_sign_bit_over_no_digit_that_stays_is_zero() {
        let one_byte_kept = 0x0180_0000..=0x0180_ffff;
        let two_bytes_kept = 0x0280_0000..=0x0280_00ff;
        let all_kept = (3..=0xff_u32).map(|size_bytes| size_bytes << 24 | 0x0080_0000);
        for bits in one_byte_kept.chain(two_bytes_kept).chain(all_kept) {
            let decoded = decode_compact(bits);
            assert_eq!(decoded.value, U256::ZERO, "{bits:#010x}");
            assert!(!decoded.is_negative, "{bits:#010x}");
            assert!(!decoded.is_overflowing, "{bits:#010x}");
            assert_eq!(encode_compact(decoded.value), 0);
        }
    }

    /// The numbers that nodes show for these blocks.
    #[test]
    fn passing_the_difficulty_shown_is_that_of_nodes() {
        let cases = [
            (0x1d00_ffff, "1"),
            (0x1b04_04cb, "16307.420938523983"),
            (0x207f_ffff, "0.00000000046565423739069247"),
            (0x1700_ffff, "281474976710656"),
        ];
        for (bits, shown) in cases {
            assert_eq!(difficulty_of(bits).to_string(), shown, "{bits:#010x}");
        }
    }

    /// Bits that no chain has are shown too: too small to be written, the difficulty is zero.
    #[test]
    fn derived_the_difficulty_of_any_bits_is_a_number() {
        assert!(difficulty_of(0).is_infinite());
        for bits in [u32::MAX, 0xff00_0001, 0x0100_0001, 0x00ff_ffff] {
            assert!(difficulty_of(bits) >= 0.0, "{bits:#010x}");
        }
    }
}
