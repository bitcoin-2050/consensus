// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Known values for the header rules:
//!
//! - four mainnet retargets, three of them taken from real blocks, and five proof-of-work
//!   refusals;
//! - the compact decoding and encoding vectors;
//! - the two blocks of mainnet that repeat a coinbase, with their hashes;
//! - the genesis headers of the four networks, with their hashes.

mod support;

use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, HeaderCheckError, HeaderRuleViolation, NetworkParameters, U256,
    check_contextual_header, check_proof_of_work, check_proof_of_work_of_hash, decode_compact,
    derive_target, difficulty_of, encode_compact, expected_bits, is_bip30_repeat,
};
use bitcoin2050_primitives::{BlockHash, Hash256};
use support::{
    ComputedAncestry, SparseAncestry, block_hash_from_display_hex, context_at, header_from_hex,
    header_with,
};

const MAINNET: &NetworkParameters = &NetworkParameters::MAINNET;

/// One retarget: the period's first and last blocks, and the bits of the next block.
struct RetargetVector {
    name: &'static str,
    first_height: u32,
    first_time: u32,
    last_height: u32,
    last_time: u32,
    last_bits: u32,
    expected_bits: u32,
}

/// In the last one, the first time is not that of a real block.
const MAINNET_RETARGET_VECTORS: [RetargetVector; 4] = [
    RetargetVector {
        name: "get_next_work",
        first_height: 30_240,
        first_time: 1_261_130_161,
        last_height: 32_255,
        last_time: 1_262_152_739,
        last_bits: 0x1d00_ffff,
        expected_bits: 0x1d00_d86a,
    },
    RetargetVector {
        name: "get_next_work_pow_limit",
        first_height: 0,
        first_time: 1_231_006_505,
        last_height: 2015,
        last_time: 1_233_061_996,
        last_bits: 0x1d00_ffff,
        expected_bits: 0x1d00_ffff,
    },
    RetargetVector {
        name: "get_next_work_lower_limit_actual",
        first_height: 66_528,
        first_time: 1_279_008_237,
        last_height: 68_543,
        last_time: 1_279_297_671,
        last_bits: 0x1c05_a3f4,
        expected_bits: 0x1c01_68fd,
    },
    RetargetVector {
        name: "get_next_work_upper_limit_actual",
        first_height: 44_352,
        first_time: 1_263_163_443,
        last_height: 46_367,
        last_time: 1_269_211_443,
        last_bits: 0x1c38_7f6f,
        expected_bits: 0x1d00_e1fd,
    },
];

/// The ancestry of a retarget vector: its period's first and last blocks only. The
/// first block's bits are not read on mainnet (no BIP94); any value would do.
fn retarget_ancestry(vector: &RetargetVector) -> SparseAncestry {
    let mut ancestry = SparseAncestry::default();
    ancestry.headers.insert(
        vector.first_height,
        AncestorHeader {
            time: vector.first_time,
            bits: vector.last_bits,
        },
    );
    ancestry.headers.insert(
        vector.last_height,
        AncestorHeader {
            time: vector.last_time,
            bits: vector.last_bits,
        },
    );
    ancestry
}

#[test]
fn passing_the_mainnet_retarget_vectors_give_the_expected_bits() {
    for vector in &MAINNET_RETARGET_VECTORS {
        let ancestry = retarget_ancestry(vector);
        let context = context_at(MAINNET, vector.last_height, &ancestry);
        let next_header_time = vector.last_time + 600;
        assert_eq!(
            expected_bits(next_header_time, &context),
            Ok(vector.expected_bits),
            "{}",
            vector.name
        );
    }
}

/// `get_next_work_lower_limit_actual` and `_upper_limit_actual` also check that one mantissa
/// step beyond the clamp is not a permitted transition: a header carrying it is refused with
/// the right bits as the expected ones, and a header carrying the right bits passes. The blocks
/// between the period's first and last are filled one second apart.
#[test]
fn breaking_one_step_beyond_the_clamps_is_refused() {
    for vector in &MAINNET_RETARGET_VECTORS[2..] {
        let ancestry = ComputedAncestry {
            header_at_height: |height: u32| {
                if height == vector.first_height {
                    return AncestorHeader {
                        time: vector.first_time,
                        bits: vector.last_bits,
                    };
                }
                AncestorHeader {
                    time: vector.last_time - (vector.last_height - height),
                    bits: vector.last_bits,
                }
            },
        };
        let context = context_at(MAINNET, vector.last_height, &ancestry);
        let header_time = vector.last_time + 600;
        for off_by_one_bits in [vector.expected_bits - 1, vector.expected_bits + 1] {
            let header = header_with(header_time, off_by_one_bits, 1);
            assert_eq!(
                check_contextual_header(&header, &context),
                Err(HeaderCheckError::Invalid(
                    HeaderRuleViolation::UnexpectedBits {
                        height: BlockHeight::new(vector.last_height + 1),
                        bits: off_by_one_bits,
                        expected_bits: vector.expected_bits,
                    }
                )),
                "{}",
                vector.name
            );
        }
        let header = header_with(header_time, vector.expected_bits, 1);
        assert_eq!(
            check_contextual_header(&header, &context),
            Ok(()),
            "{}",
            vector.name
        );
    }
}

/// The same vectors, with the duration recomputed by hand: the lower-limit case lasted
/// less than a quarter of two weeks, the upper-limit case more than four times.
#[test]
fn derived_the_clamp_vectors_lie_beyond_the_clamps() {
    let two_weeks_seconds = 14 * 24 * 60 * 60;
    let lower = &MAINNET_RETARGET_VECTORS[2];
    assert!(lower.last_time - lower.first_time < two_weeks_seconds / 4);
    let upper = &MAINNET_RETARGET_VECTORS[3];
    assert!(upper.last_time - upper.first_time > two_weeks_seconds * 4);
}

/// The limit's bits with the sign bit set, against the hash 1.
#[test]
fn breaking_the_negative_target_vector_is_refused() {
    let bits = 0x1d80_ffff;
    assert_eq!(
        check_proof_of_work_of_hash(hash_of_number(U256::from_u64(1)), bits, MAINNET),
        Err(HeaderRuleViolation::NegativeTarget { bits })
    );
}

/// Every bit but the sign. Exponent 255: every mantissa byte lands past 256 bits, so the number
/// is both overflowing and, once truncated, zero. The rule broken first is the zero target; the
/// reason is `high-hash` for both.
#[test]
fn breaking_the_overflow_target_vector_is_refused() {
    let bits = !0x0080_0000_u32;
    let decoded = decode_compact(bits);
    assert!(decoded.is_overflowing);
    assert!(decoded.value.is_zero());
    let violation =
        check_proof_of_work_of_hash(hash_of_number(U256::from_u64(1)), bits, MAINNET).unwrap_err();
    assert_eq!(violation, HeaderRuleViolation::ZeroTarget { bits });
    assert_eq!(violation.reject_reason(), "high-hash");
}

/// An overflow that leaves bits inside the 256: refused as overflowing.
#[test]
fn breaking_an_overflow_with_bits_left_inside_is_refused_as_overflowing() {
    let bits = 0x2112_3456;
    assert!(!decode_compact(bits).value.is_zero());
    assert_eq!(
        check_proof_of_work_of_hash(hash_of_number(U256::from_u64(1)), bits, MAINNET),
        Err(HeaderRuleViolation::OverflowingTarget { bits })
    );
}

/// The bits of twice the limit.
#[test]
fn breaking_the_too_easy_target_vector_is_refused() {
    let twice_the_limit = MAINNET.proof_of_work_limit().checked_mul_u64(2).unwrap();
    let bits = encode_compact(twice_the_limit);
    assert_eq!(bits, 0x1d01_ffff);
    assert_eq!(
        check_proof_of_work_of_hash(hash_of_number(U256::from_u64(1)), bits, MAINNET),
        Err(HeaderRuleViolation::TargetAboveLimit { bits })
    );
}

/// The limit's bits, a hash of twice the limit.
#[test]
fn breaking_the_hash_above_target_vector_is_refused() {
    let bits = MAINNET.proof_of_work_limit_bits();
    let twice_the_limit = MAINNET.proof_of_work_limit().checked_mul_u64(2).unwrap();
    let block_hash = hash_of_number(twice_the_limit);
    assert_eq!(
        check_proof_of_work_of_hash(block_hash, bits, MAINNET),
        Err(HeaderRuleViolation::HashAboveTarget { block_hash, bits })
    );
}

/// The bits of zero, the hash zero.
#[test]
fn breaking_the_zero_target_vector_is_refused() {
    let bits = encode_compact(U256::ZERO);
    assert_eq!(
        check_proof_of_work_of_hash(hash_of_number(U256::ZERO), bits, MAINNET),
        Err(HeaderRuleViolation::ZeroTarget { bits })
    );
}

/// A hash equal to the target passes; one above it fails: the comparison is `<=`.
#[test]
fn inverse_a_hash_equal_to_its_target_passes_and_one_above_fails() {
    let bits = MAINNET.proof_of_work_limit_bits();
    let target = derive_target(bits, MAINNET).unwrap();
    assert_eq!(
        check_proof_of_work_of_hash(hash_of_number(target), bits, MAINNET),
        Ok(())
    );
    let mut above_bytes = target.to_big_endian_bytes();
    above_bytes[31] = 1;
    let above = U256::from_big_endian_bytes(above_bytes);
    assert!(above > target);
    let block_hash = hash_of_number(above);
    assert_eq!(
        check_proof_of_work_of_hash(block_hash, bits, MAINNET),
        Err(HeaderRuleViolation::HashAboveTarget { block_hash, bits })
    );
}

/// The block hash whose little-endian reading is `number`.
fn hash_of_number(number: U256) -> BlockHash {
    let mut little_endian = number.to_big_endian_bytes();
    little_endian.reverse();
    BlockHash::from_hash(Hash256::from_bytes(little_endian))
}

/// The bits, the low hexadecimal digits of the value, the bits it encodes back to (with the sign
/// for the negative vectors), whether it is negative.
const SET_COMPACT_VECTORS: [(u32, &str, u32, bool); 19] = [
    (0x0000_0000, "0", 0, false),
    (0x0012_3456, "0", 0, false),
    (0x0100_3456, "0", 0, false),
    (0x0200_0056, "0", 0, false),
    (0x0300_0000, "0", 0, false),
    (0x0400_0000, "0", 0, false),
    (0x0092_3456, "0", 0, false),
    (0x0180_3456, "0", 0, false),
    (0x0280_0056, "0", 0, false),
    (0x0380_0000, "0", 0, false),
    (0x0480_0000, "0", 0, false),
    (0x0112_3456, "12", 0x0112_0000, false),
    (0x01fe_dcba, "7e", 0x01fe_0000, true),
    (0x0212_3456, "1234", 0x0212_3400, false),
    (0x0312_3456, "123456", 0x0312_3456, false),
    (0x0412_3456, "12345600", 0x0412_3456, false),
    (0x0492_3456, "12345600", 0x0492_3456, true),
    (0x0500_9234, "92340000", 0x0500_9234, false),
    (
        0x2012_3456,
        "1234560000000000000000000000000000000000000000000000000000000000",
        0x2012_3456,
        false,
    ),
];

#[test]
fn passing_the_set_compact_vectors_decode_and_encode() {
    for (bits, value_hex, compact_back, is_negative) in SET_COMPACT_VECTORS {
        let decoded = decode_compact(bits);
        assert_eq!(
            decoded.value.to_string(),
            format!("{value_hex:0>64}"),
            "{bits:#010x}"
        );
        assert_eq!(decoded.is_negative, is_negative, "{bits:#010x}");
        assert!(!decoded.is_overflowing, "{bits:#010x}");
        // The value has no sign: the bit of a negative vector is put back.
        let sign_bit = if is_negative { 0x0080_0000 } else { 0 };
        assert_eq!(
            encode_compact(decoded.value) | sign_bit,
            compact_back,
            "{bits:#010x}"
        );
    }
    let overflowing = decode_compact(0xff12_3456);
    assert!(overflowing.is_overflowing);
    assert!(!overflowing.is_negative);
}

/// Bits, and the difficulty that they are, to five decimals.
const DIFFICULTY_VECTORS: [(u32, f64); 5] = [
    (0x1f11_1111, 0.000_001),
    (0x1ef8_8f6f, 0.000_016),
    (0x1df8_8f6f, 0.004_023),
    (0x1cf8_8f6f, 1.029_916),
    (0x1234_5678, 5_913_134_931_067_755_359_633_408.0),
];
const DIFFICULTY_TOLERANCE: f64 = 0.000_01;

#[test]
fn passing_the_difficulty_vectors_are_what_their_bits_say() {
    for (bits, expected) in DIFFICULTY_VECTORS {
        let distance = (difficulty_of(bits) - expected).abs();
        assert!(distance < DIFFICULTY_TOLERANCE, "{bits:#010x}: {distance}");
    }
}

/// The bit of the sign is never set by a value: it takes a byte more instead.
#[test]
fn neutral_a_value_whose_first_bit_is_that_of_the_sign_is_written_with_a_byte_more() {
    assert_eq!(encode_compact(U256::from_u64(0x80)), 0x0200_8000);
}

/// The genesis headers, serialized: each meets its own network's proof of work.
const GENESIS_HEADERS: [(&NetworkParameters, &str, &str); 4] = [
    (
        &NetworkParameters::MAINNET,
        "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    ),
    (
        &NetworkParameters::TESTNET3,
        "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff001d1aa4ae18",
        "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
    ),
    (
        &NetworkParameters::TESTNET4,
        "0100000000000000000000000000000000000000000000000000000000000000000000004e7b2b9128fe0291db0693af2ae418b767e657cd407e80cb1434221eaea7a07a046f3566ffff001dbb0c7817",
        "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
    ),
    (
        &NetworkParameters::REGTEST,
        "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff7f2002000000",
        "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
    ),
];

#[test]
fn passing_each_genesis_header_meets_its_networks_proof_of_work() {
    for (network, header_hex, hash_display_hex) in GENESIS_HEADERS {
        let header = header_from_hex(header_hex);
        assert_eq!(
            header.block_hash(),
            block_hash_from_display_hex(hash_display_hex)
        );
        assert_eq!(
            check_proof_of_work(&header, network),
            Ok(()),
            "{:?}",
            network.network()
        );
        assert_eq!(header.bits, network.proof_of_work_limit_bits());
    }
}

/// Regtest's genesis is easy enough for every network's encoding, but above the public
/// networks' limit.
#[test]
fn neutral_a_genesis_header_meets_only_its_own_networks_limit() {
    let (_, regtest_hex, _) = GENESIS_HEADERS[3];
    let header = header_from_hex(regtest_hex);
    assert_eq!(
        check_proof_of_work(&header, MAINNET),
        Err(HeaderRuleViolation::TargetAboveLimit { bits: header.bits })
    );
}

/// The two blocks that BIP30 lets through, each a height and a hash as everyone shows it. With one digit wrong, a node
/// refuses that block and never goes further.
const MAINNET_REPEATED_COINBASES: [(u32, &str); 2] = [
    (
        91_842,
        "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec",
    ),
    (
        91_880,
        "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721",
    ),
];

#[test]
fn passing_the_two_blocks_of_mainnet_that_repeat_a_coinbase_are_let_through() {
    for (height, displayed_hash) in MAINNET_REPEATED_COINBASES {
        let block_hash = block_hash_from_display_hex(displayed_hash);
        assert!(
            is_bip30_repeat(BlockHeight::new(height), &block_hash, MAINNET),
            "{height}"
        );
    }
}

/// The value and the sign of a compact form of at most three bytes: the sign bit is put aside first, and only then are the
/// digits shifted.
fn value_and_sign_of_a_short_form(bits: u32) -> (u64, bool) {
    const SIGN_BIT: u32 = 0x0080_0000;
    const DIGIT_BITS: u32 = 0x007f_ffff;
    let size_bytes = bits >> 24;
    let digits = (bits & DIGIT_BITS) >> (8 * (3 - size_bytes));
    let is_negative = digits != 0 && bits & SIGN_BIT != 0;
    (u64::from(digits), is_negative)
}

/// One form in 61, from 0 to 3 bytes, over a million of them: the sign bit never becomes a digit of the number, even when
/// the shift leaves nothing else.
#[test]
fn derived_the_short_forms_have_their_value_and_their_sign() {
    const FIRST_FORM_OF_FOUR_BYTES: u32 = 0x0400_0000;
    const FORMS_BETWEEN_TWO: usize = 61;
    for bits in (0..FIRST_FORM_OF_FOUR_BYTES).step_by(FORMS_BETWEEN_TWO) {
        let (value, is_negative) = value_and_sign_of_a_short_form(bits);
        let decoded = decode_compact(bits);
        let is_the_same = decoded.value == U256::from_u64(value)
            && decoded.is_negative == is_negative
            && !decoded.is_overflowing;
        assert!(
            is_the_same,
            "{bits:#010x}: {decoded:?}, not {value} {is_negative}"
        );
    }
}
