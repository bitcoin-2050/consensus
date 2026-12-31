// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fuzzes every header rule on hostile input: an 80-byte header decoded first, any network or a
//! chain of one's own, any clock, any parent height, and an ancestry built from the remaining
//! bytes. The rules never panic, never read above the parent, and give the same verdict twice.
//!
//! Layout of the input: the header (80 bytes), a network selector (1 byte), the numbers of the
//! chain when the selector asks for one's own (8 bytes, [`own_network`]), the clock (8 bytes,
//! little-endian `i64`), the parent height (4 bytes, little-endian `u32`), then `(time, bits)`
//! pairs of 8 bytes. The ancestry repeats the pairs by height
//! (`pairs[height % pair_count]`), so that any height, retargets included, can be
//! reached from a short input. An accepted header carries the expected bits and a time
//! after the median time past.

#![no_main]

use std::cell::Cell;

use bitcoin2050_consensus::{
    AncestorHeader, Bip94, BlockHeight, HeaderAncestry, HeaderContext, NetworkParameters, OwnRules,
    UnixTimeSeconds, check_header, expected_bits, median_time_past,
};
use bitcoin2050_primitives::{BlockHeader, ByteReader};
use libfuzzer_sys::fuzz_target;

/// Bytes of a serialized header.
const HEADER_SIZE_BYTES: usize = 80;

/// Bytes of one `(time, bits)` pair of the ancestry.
const PAIR_SIZE_BYTES: usize = 8;

/// The networks a selector byte picks from, regtest with BIP94 included; past the last one, it
/// picks a chain of one's own.
const NETWORKS: [NetworkParameters; 6] = [
    NetworkParameters::MAINNET,
    NetworkParameters::TESTNET3,
    NetworkParameters::TESTNET4,
    NetworkParameters::REGTEST,
    NetworkParameters::REGTEST.with_bip94(Bip94::Enforced),
    NetworkParameters::SIGNET,
];

/// The ancestry the fuzzer gives, which records the highest height asked for.
struct CyclicAncestry {
    pairs: Vec<AncestorHeader>,
    highest_height_read: Cell<Option<u32>>,
}

impl HeaderAncestry for CyclicAncestry {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let highest = self
            .highest_height_read
            .get()
            .unwrap_or(0)
            .max(height.value());
        self.highest_height_read.set(Some(highest));
        let pair_count = u32::try_from(self.pairs.len()).ok()?;
        let index = height.value().checked_rem(pair_count)?;
        self.pairs.get(usize::try_from(index).ok()?).copied()
    }
}

/// The ancestry's pairs, from the bytes after the fixed fields.
fn ancestry_pairs(bytes: &[u8]) -> Vec<AncestorHeader> {
    let (pairs, _) = bytes.as_chunks::<PAIR_SIZE_BYTES>();
    pairs
        .iter()
        .map(|pair| {
            let [
                time_0,
                time_1,
                time_2,
                time_3,
                bits_0,
                bits_1,
                bits_2,
                bits_3,
            ] = *pair;
            AncestorHeader {
                time: u32::from_le_bytes([time_0, time_1, time_2, time_3]),
                bits: u32::from_le_bytes([bits_0, bits_1, bits_2, bits_3]),
            }
        })
        .collect()
}

/// A chain of one's own, and the bytes after its numbers: the easiest target (4 bytes, a compact
/// form), the seconds between two blocks and the blocks of a period (2 bytes each), little-endian.
/// `None` for numbers that no chain may have. The coins are the least there can be: no header
/// rule reads them.
fn own_network(bytes: &[u8]) -> Option<(NetworkParameters, &[u8])> {
    let (limit_bytes, rest) = bytes.split_first_chunk::<4>()?;
    let (spacing_bytes, rest) = rest.split_first_chunk::<2>()?;
    let (period_bytes, rest) = rest.split_first_chunk::<2>()?;
    let rules = OwnRules {
        proof_of_work_limit_bits: u32::from_le_bytes(*limit_bytes),
        target_spacing_seconds: u32::from(u16::from_le_bytes(*spacing_bytes)),
        blocks_per_period: u32::from(u16::from_le_bytes(*period_bytes)),
        first_subsidy_sats: 0,
        halving_interval_blocks: 1,
    };
    let network = NetworkParameters::of_own_rules(rules).ok()?;
    Some((network, rest))
}

/// The network that `selector` picks, and the bytes after what describes it.
fn picked_network(selector: u8, bytes: &[u8]) -> Option<(NetworkParameters, &[u8])> {
    let choice_count = NETWORKS.len().checked_add(1)?;
    let choice = usize::from(selector).checked_rem(choice_count)?;
    match NETWORKS.get(choice) {
        Some(network) => Some((*network, bytes)),
        None => own_network(bytes),
    }
}

/// The fields of the input, or `None` when it is too short or describes no chain.
fn split_input(data: &[u8]) -> Option<(BlockHeader, NetworkParameters, i64, u32, &[u8])> {
    let (header_bytes, rest) = data.split_at_checked(HEADER_SIZE_BYTES)?;
    let header = BlockHeader::decode(&mut ByteReader::new(header_bytes)).ok()?;
    let (selector, rest) = rest.split_first()?;
    let (network, rest) = picked_network(*selector, rest)?;
    let (clock_bytes, rest) = rest.split_first_chunk::<8>()?;
    let (height_bytes, rest) = rest.split_first_chunk::<4>()?;
    Some((
        header,
        network,
        i64::from_le_bytes(*clock_bytes),
        u32::from_le_bytes(*height_bytes),
        rest,
    ))
}

fuzz_target!(|data: &[u8]| {
    let Some((header, network, clock_seconds, parent_height, pair_bytes)) = split_input(data)
    else {
        return;
    };
    let pairs = ancestry_pairs(pair_bytes);
    if pairs.is_empty() {
        return;
    }
    let ancestry = CyclicAncestry {
        pairs,
        highest_height_read: Cell::new(None),
    };
    let context = HeaderContext {
        network: &network,
        parent_height: BlockHeight::new(parent_height),
        ancestry: &ancestry,
        current_time: UnixTimeSeconds::new(clock_seconds),
    };
    let first_verdict = check_header(&header, &context);
    let second_verdict = check_header(&header, &context);
    assert_eq!(
        first_verdict, second_verdict,
        "the verdict is deterministic"
    );
    if let Some(highest) = ancestry.highest_height_read.get() {
        assert!(
            highest <= parent_height,
            "read {highest} above the parent {parent_height}"
        );
    }
    if first_verdict.is_ok() {
        assert_eq!(expected_bits(header.time, &context), Ok(header.bits));
        let median = median_time_past(&context).ok();
        assert!(
            median < Some(header.time),
            "accepted at or before the median time past"
        );
    }
});
