// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The header arithmetic against a second writing of it: a plain big number of bytes for the compact form and the retarget,
//! a sort for the median time. SHA-256 and the Merkle trees, which this crate takes from `bitcoin2050-primitives`, are
//! compared with those that the hashes of rust-bitcoin give.

use bitcoin::hashes::{Hash, sha256, sha256d};
use bitcoin2050_consensus::{
    AncestorHeader, Bip94, BlockHeight, HeaderContext, NetworkParameters, U256, UnixTimeSeconds,
    decode_compact, encode_compact, expected_bits, median_time_past,
};
use bitcoin2050_primitives::{
    Hash256, Sha256, Txid, Wtxid, compute_merkle_root, compute_witness_merkle_root,
};

/// A small generator, so that each case can be played again from its seed.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn word(&mut self) -> u32 {
        u32::try_from(self.next() >> 32).unwrap()
    }
}

/// A number of any size, its bytes from the lowest: slow, and with nothing to get wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PlainNumber(Vec<u8>);

impl PlainNumber {
    fn from_value(value: u64) -> PlainNumber {
        PlainNumber(value.to_le_bytes().to_vec()).trimmed()
    }

    fn trimmed(mut self) -> PlainNumber {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
        self
    }

    fn shifted_left_bytes(&self, count: usize) -> PlainNumber {
        let mut bytes = vec![0; count];
        bytes.extend_from_slice(&self.0);
        PlainNumber(bytes).trimmed()
    }

    fn times(&self, factor: u64) -> PlainNumber {
        let mut bytes = Vec::new();
        let mut carry: u128 = 0;
        for byte in &self.0 {
            let sum = u128::from(*byte) * u128::from(factor) + carry;
            bytes.push(u8::try_from(sum % 256).unwrap());
            carry = sum / 256;
        }
        while carry > 0 {
            bytes.push(u8::try_from(carry % 256).unwrap());
            carry /= 256;
        }
        PlainNumber(bytes).trimmed()
    }

    fn over(&self, divisor: u64) -> PlainNumber {
        let mut bytes = vec![0; self.0.len()];
        let mut remainder: u128 = 0;
        for (slot, byte) in bytes.iter_mut().zip(&self.0).rev() {
            let dividend = remainder * 256 + u128::from(*byte);
            *slot = u8::try_from(dividend / u128::from(divisor)).unwrap();
            remainder = dividend % u128::from(divisor);
        }
        PlainNumber(bytes).trimmed()
    }

    fn is_above(&self, other: &PlainNumber) -> bool {
        if self.0.len() != other.0.len() {
            return self.0.len() > other.0.len();
        }
        self.0.iter().rev().gt(other.0.iter().rev())
    }

    /// The low 256 bits.
    fn low_256_bits(&self) -> U256 {
        let mut bytes = [0; 32];
        for (slot, byte) in bytes.iter_mut().zip(&self.0) {
            *slot = *byte;
        }
        U256::from_little_endian_bytes(bytes)
    }

    fn from_u256(value: U256) -> PlainNumber {
        let mut bytes = value.to_big_endian_bytes().to_vec();
        bytes.reverse();
        PlainNumber(bytes).trimmed()
    }

    /// The compact form: three significant bytes and their count, one byte more when the top
    /// one would read as a sign.
    fn compact(&self) -> u32 {
        let size = self.0.len();
        let byte_from_top = |depth: usize| {
            let position = size.checked_sub(depth + 1);
            position.map_or(0, |position| u32::from(self.0[position]))
        };
        let mantissa = (byte_from_top(0) << 16) | (byte_from_top(1) << 8) | byte_from_top(2);
        let (mantissa, size) = if mantissa & 0x0080_0000 == 0 {
            (mantissa, size)
        } else {
            (mantissa >> 8, size + 1)
        };
        (u32::try_from(size).unwrap() << 24) | mantissa
    }
}

/// The plain number of a compact form: its value, whether it is negative, whether it overflows.
fn plain_set_compact(bits: u32) -> (PlainNumber, bool, bool) {
    let size = bits >> 24;
    let mut word = bits & 0x007f_ffff;
    let value = if size <= 3 {
        word >>= 8 * (3 - size);
        PlainNumber::from_value(u64::from(word))
    } else {
        PlainNumber::from_value(u64::from(word))
            .shifted_left_bytes(usize::try_from(size - 3).unwrap())
    };
    let is_negative = word != 0 && bits & 0x0080_0000 != 0;
    let is_overflowing =
        word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
    (value, is_negative, is_overflowing)
}

/// Every exponent, both signs, the edges of the mantissa and 200 drawn ones.
fn compact_forms() -> Vec<u32> {
    let mut draws = Draws(22);
    let mut mantissas = vec![
        0, 1, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x1_0000, 0x7f_ffff,
    ];
    for _ in 0..200 {
        mantissas.push(draws.word() & 0x007f_ffff);
    }
    let mut forms = Vec::new();
    for exponent in 0..=255_u32 {
        for mantissa in &mantissas {
            forms.push((exponent << 24) | mantissa);
            forms.push((exponent << 24) | 0x0080_0000 | mantissa);
        }
    }
    forms
}

#[test]
fn passing_every_compact_form_decodes_as_the_formula_says() {
    for bits in compact_forms() {
        let (value, is_negative, is_overflowing) = plain_set_compact(bits);

        let decoded = decode_compact(bits);

        assert_eq!(decoded.value, value.low_256_bits(), "{bits:#010x}");
        assert_eq!(decoded.is_negative, is_negative, "{bits:#010x}");
        assert_eq!(decoded.is_overflowing, is_overflowing, "{bits:#010x}");
    }
}

#[test]
fn inverse_every_number_encodes_as_the_formula_says() {
    let mut draws = Draws(23);
    for size in 0..=32_usize {
        for _ in 0..500 {
            let mut bytes = [0_u8; 32];
            for byte in bytes.iter_mut().take(size) {
                *byte = u8::try_from(draws.below(256)).unwrap();
            }
            let value = U256::from_little_endian_bytes(bytes);

            assert_eq!(
                encode_compact(value),
                PlainNumber::from_u256(value).compact()
            );
        }
    }
}

/// The bits of a period's first block, on plain numbers.
fn plain_retarget(first: AncestorHeader, last: AncestorHeader, network: &NetworkParameters) -> u32 {
    let timespan = i64::from(network.target_timespan_seconds().get());
    let actual = (i64::from(last.time) - i64::from(first.time)).clamp(timespan / 4, timespan * 4);
    let base = if network.bip94() == Bip94::Enforced {
        first.bits
    } else {
        last.bits
    };
    let (base_target, _, _) = plain_set_compact(base);
    let moved = base_target
        .times(u64::try_from(actual).unwrap())
        .over(u64::try_from(timespan).unwrap());
    let limit = PlainNumber::from_u256(network.proof_of_work_limit());
    if moved.is_above(&limit) {
        limit.compact()
    } else {
        moved.compact()
    }
}

#[test]
fn derived_every_retarget_drawn_is_the_one_of_the_formula() {
    let mut draws = Draws(24);
    let networks = [
        NetworkParameters::MAINNET,
        NetworkParameters::TESTNET3,
        NetworkParameters::TESTNET4,
        NetworkParameters::SIGNET,
    ];
    for network in networks {
        let limit_bits = network.proof_of_work_limit_bits();
        for _ in 0..400 {
            // The exponent drawn below the limit's, or the limit itself: targets a chain holds.
            let mut any_bits = || {
                if draws.below(4) == 0 {
                    return limit_bits;
                }
                let exponent = 0x10 + u32::try_from(draws.below(0x0d)).unwrap();
                (exponent << 24) | (0x0001_0000 + draws.word() % 0x007e_ffff)
            };
            let (first_bits, last_bits) = (any_bits(), any_bits());
            let first_time = 1_600_000_000 + draws.word() % 100_000_000;
            let duration = i64::try_from(draws.below(12_000_000)).unwrap() - 2_000_000;
            let last_time = u32::try_from(i64::from(first_time) + duration).unwrap();
            let first = AncestorHeader {
                time: first_time,
                bits: first_bits,
            };
            let last = AncestorHeader {
                time: last_time,
                bits: last_bits,
            };
            let mut branch = vec![
                AncestorHeader {
                    time: first_time,
                    bits: last_bits
                };
                2016
            ];
            branch[0] = first;
            branch[2015] = last;
            let context = HeaderContext {
                network: &network,
                parent_height: BlockHeight::new(2015),
                ancestry: branch.as_slice(),
                current_time: UnixTimeSeconds::new(0),
            };

            let expected = expected_bits(last_time.saturating_add(600), &context);

            assert_eq!(
                expected,
                Ok(plain_retarget(first, last, &network)),
                "{first:?} {last:?}"
            );
        }
    }
}

#[test]
fn neutral_the_median_time_is_the_middle_of_the_eleven_times_sorted() {
    let mut draws = Draws(25);
    for _ in 0..2_000 {
        let count = 1 + usize::try_from(draws.below(40)).unwrap();
        let mut branch = Vec::with_capacity(count);
        for _ in 0..count {
            branch.push(AncestorHeader {
                time: draws.word() % 50,
                bits: 0,
            });
        }
        let mut last_times: Vec<u32> = branch
            .iter()
            .rev()
            .take(11)
            .map(|header| header.time)
            .collect();
        last_times.sort_unstable();
        let context = HeaderContext {
            network: &NetworkParameters::MAINNET,
            parent_height: BlockHeight::new(u32::try_from(count - 1).unwrap()),
            ancestry: branch.as_slice(),
            current_time: UnixTimeSeconds::new(0),
        };

        assert_eq!(
            median_time_past(&context),
            Ok(last_times[last_times.len() / 2])
        );
    }
}

#[test]
fn passing_every_length_and_every_cut_gives_the_digest_of_rust_bitcoin() {
    let mut draws = Draws(26);
    let mut data = Vec::new();
    for _ in 0..400 {
        let whole = sha256::Hash::hash(&data).to_byte_array();
        assert_eq!(Sha256::digest(&data), whole, "{} bytes", data.len());
        assert_eq!(
            *Hash256::double_sha256(&data).as_bytes(),
            sha256d::Hash::hash(&data).to_byte_array()
        );
        for mut hasher in [Sha256::new(), Sha256::new_portable()] {
            let mut rest = data.as_slice();
            while !rest.is_empty() {
                let cut = 1 + usize::try_from(draws.below(150))
                    .unwrap()
                    .min(rest.len() - 1);
                let (piece, left) = rest.split_at(cut);
                hasher.update(piece);
                rest = left;
            }
            assert_eq!(hasher.finalize(), whole, "{} bytes, cut", data.len());
        }
        data.push(u8::try_from(draws.below(256)).unwrap());
    }
}

/// The root of `leaves` by halves of the next power of two, and whether two real siblings
/// are equal anywhere: written from the definition, not level by level.
fn plain_root(leaves: &[[u8; 32]], width: usize) -> ([u8; 32], bool) {
    if width == 1 {
        return (leaves[0], false);
    }
    let half = width / 2;
    let (left, is_left_mutated) = plain_root(&leaves[..leaves.len().min(half)], half);
    let (right, is_right_mutated, is_real) = if leaves.len() > half {
        let (right, is_mutated) = plain_root(&leaves[half..], half);
        (right, is_mutated, true)
    } else {
        (left, false, false)
    };
    let pair = [left, right].concat();
    let is_mutated = is_left_mutated || is_right_mutated || (is_real && left == right);
    (sha256d::Hash::hash(&pair).to_byte_array(), is_mutated)
}

#[test]
fn breaking_every_tree_with_twin_nodes_is_told_and_every_root_is_the_definition_s() {
    let mut draws = Draws(27);
    let mut mutated_trees = 0;
    for count in 1..=130_usize {
        for _ in 0..20 {
            // Few distinct leaves, often a copy of the end: twins at every level.
            let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(count);
            let distinct = 1 + draws.below(200);
            while leaves.len() < count {
                let copied = usize::try_from(draws.below(9)).unwrap();
                if copied > 0
                    && copied <= leaves.len()
                    && leaves.len() + copied <= count
                    && draws.below(4) == 0
                {
                    leaves.extend_from_within(leaves.len() - copied..);
                } else {
                    let seed = draws.below(distinct).to_le_bytes();
                    leaves.push(sha256::Hash::hash(&seed).to_byte_array());
                }
            }
            let txids: Vec<Txid> = leaves
                .iter()
                .map(|leaf| Txid::from_hash(Hash256::from_bytes(*leaf)))
                .collect();
            let wtxids: Vec<Wtxid> = leaves
                .iter()
                .map(|leaf| Wtxid::from_hash(Hash256::from_bytes(*leaf)))
                .collect();
            let (root, is_mutated) = plain_root(&leaves, count.next_power_of_two());
            let mut witness_leaves = leaves.clone();
            witness_leaves[0] = [0; 32];
            let (witness_root, _) = plain_root(&witness_leaves, count.next_power_of_two());

            let computed = compute_merkle_root(&txids);
            let computed_witness = compute_witness_merkle_root(&wtxids);

            assert_eq!(
                computed.root().as_hash().as_bytes(),
                &root,
                "{count} leaves"
            );
            assert_eq!(computed.is_mutated(), is_mutated, "{count} leaves");
            assert_eq!(
                computed_witness.as_hash().as_bytes(),
                &witness_root,
                "{count} leaves"
            );
            mutated_trees += usize::from(is_mutated);
        }
    }
    assert!(
        (200..2_400).contains(&mutated_trees),
        "{mutated_trees} trees with twins"
    );
}
