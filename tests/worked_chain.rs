// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Another chain on the first block of mainnet (`tests/data/mainnet_alt.json`): 2,016 blocks of one transaction, whose work was
//! really done, and whose times ask for a difficulty four times greater at the end of the period.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, HeaderCheckError, HeaderContext, HeaderRuleViolation,
    NetworkParameters, UnixTimeSeconds, check_contextual_header, check_header, difficulty_of,
    expected_bits,
};
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, Hash256};
use serde_json::Value;

const BLOCK_COUNT: usize = 2_016;
const GENESIS_TIME: u32 = 1_231_006_505;
const FIRST_BITS: u32 = 0x1d00_ffff;
const BITS_AFTER_THE_PERIOD: u32 = 0x1c3f_ffc0;
const GENESIS_HASH: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
/// Long after the last block.
const NOW: UnixTimeSeconds = UnixTimeSeconds::new(1_800_000_000);

const TRANSACTION_VERSION: u32 = 2;
const HEADER_VERSION: u32 = 0x2000_0000;
const SUBSIDY_SATS: i64 = 50 * 100_000_000;
const LARGEST_NUMBER_OPCODE: u32 = 16;
const OP_1: u8 = 0x51;
/// The script that every coinbase pays: `OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG`.
const REWARD_SCRIPT: [u8; 25] = [
    0x76, 0xa9, 0x14, 0xea, 0xdb, 0xac, 0x7f, 0x36, 0xc3, 0x7e, 0x39, 0x36, 0x11, 0x68, 0xb7, 0xaa,
    0xee, 0x3c, 0xb2, 0x4a, 0x25, 0x31, 0x2d, 0x88, 0xac,
];

/// The height of a block as its coinbase starts with it (BIP34), two bytes at least.
fn height_script(height: u32) -> Vec<u8> {
    if height <= LARGEST_NUMBER_OPCODE {
        let opcode = OP_1 + u8::try_from(height).unwrap() - 1;
        return vec![opcode, 0];
    }
    let mut number = height.to_le_bytes().to_vec();
    while number.last() == Some(&0) {
        number.pop();
    }
    if number.last().is_some_and(|last| last & 0x80 != 0) {
        number.push(0);
    }
    let mut script = vec![u8::try_from(number.len()).unwrap()];
    script.extend_from_slice(&number);
    script
}

/// The only transaction of the block at `height`.
fn coinbase(height: u32) -> Vec<u8> {
    let script_sig = height_script(height);
    let mut bytes = TRANSACTION_VERSION.to_le_bytes().to_vec();
    bytes.push(1);
    bytes.extend_from_slice(&[0; 32]);
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.push(u8::try_from(script_sig.len()).unwrap());
    bytes.extend_from_slice(&script_sig);
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.push(1);
    bytes.extend_from_slice(&SUBSIDY_SATS.to_le_bytes());
    bytes.push(u8::try_from(REWARD_SCRIPT.len()).unwrap());
    bytes.extend_from_slice(&REWARD_SCRIPT);
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes
}

fn header_after(previous: &BlockHash, height: u32, time: u32, nonce: u32) -> BlockHeader {
    let bits = if height < u32::try_from(BLOCK_COUNT).unwrap() {
        FIRST_BITS
    } else {
        BITS_AFTER_THE_PERIOD
    };
    let mut bytes = HEADER_VERSION.to_le_bytes().to_vec();
    bytes.extend_from_slice(previous.as_hash().as_bytes());
    bytes.extend_from_slice(Hash256::double_sha256(&coinbase(height)).as_bytes());
    for field in [time, bits, nonce] {
        bytes.extend_from_slice(&field.to_le_bytes());
    }
    BlockHeader::decode(&mut ByteReader::new(&bytes)).unwrap()
}

/// The headers of the file, each after the one before: the first is at height 1.
fn headers() -> Vec<BlockHeader> {
    let vectors: Value = serde_json::from_str(include_str!("data/mainnet_alt.json")).unwrap();
    let numbers = |name: &str| -> Vec<u32> {
        let list = vectors[name].as_array().unwrap();
        let read = |number: &Value| u32::try_from(number.as_u64().unwrap()).unwrap();
        list.iter().map(read).collect()
    };
    let (times, nonces) = (numbers("timestamps"), numbers("nonces"));
    assert_eq!(times.len(), BLOCK_COUNT);
    assert_eq!(nonces.len(), BLOCK_COUNT);
    let mut previous: BlockHash = GENESIS_HASH.parse().unwrap();
    let mut headers = Vec::new();
    for (height, (time, nonce)) in (1..).zip(times.into_iter().zip(nonces)) {
        let header = header_after(&previous, height, time, nonce);
        previous = header.block_hash();
        headers.push(header);
    }
    headers
}

/// The branch from the first block of mainnet up to the parent of the header at `height`.
fn branch_below(headers: &[BlockHeader], height: usize) -> Vec<AncestorHeader> {
    let mut branch = vec![AncestorHeader {
        time: GENESIS_TIME,
        bits: FIRST_BITS,
    }];
    for header in &headers[..height - 1] {
        branch.push(AncestorHeader::from_header(header));
    }
    branch
}

fn context(branch: &Vec<AncestorHeader>) -> HeaderContext<'_, Vec<AncestorHeader>> {
    HeaderContext {
        network: &NetworkParameters::MAINNET,
        parent_height: BlockHeight::new(u32::try_from(branch.len() - 1).unwrap()),
        ancestry: branch,
        current_time: NOW,
    }
}

#[test]
fn passing_every_block_of_the_chain_meets_the_rules_of_mainnet() {
    let headers = headers();
    let mut branch = branch_below(&headers, 1);
    for header in &headers {
        let verdict = check_header(header, &context(&branch));
        assert_eq!(verdict, Ok(()), "height {}", branch.len());
        branch.push(AncestorHeader::from_header(header));
    }
    assert_eq!(branch.len(), BLOCK_COUNT + 1);
}

#[test]
fn derived_the_difficulty_is_four_times_greater_after_the_period() {
    let headers = headers();
    let branch = branch_below(&headers, BLOCK_COUNT);
    let next_bits = expected_bits(headers[BLOCK_COUNT - 1].time, &context(&branch));
    assert_eq!(next_bits, Ok(BITS_AFTER_THE_PERIOD));
    assert!((difficulty_of(FIRST_BITS) - 1.0).abs() < f64::EPSILON);
    assert!((difficulty_of(BITS_AFTER_THE_PERIOD) - 4.0).abs() < f64::EPSILON);
}

#[test]
fn breaking_a_block_that_keeps_the_old_difficulty_is_refused() {
    let headers = headers();
    let branch = branch_below(&headers, BLOCK_COUNT);
    let mut late = headers[BLOCK_COUNT - 1];
    late.bits = FIRST_BITS;
    assert_eq!(
        check_contextual_header(&late, &context(&branch)),
        Err(HeaderCheckError::Invalid(
            HeaderRuleViolation::UnexpectedBits {
                height: BlockHeight::new(u32::try_from(BLOCK_COUNT).unwrap()),
                bits: FIRST_BITS,
                expected_bits: BITS_AFTER_THE_PERIOD,
            }
        ))
    );
}

/// The work of each header is that of its own bytes: a time changed by a second is another header, and nobody worked for it.
#[test]
fn breaking_a_block_whose_time_is_changed_has_no_work() {
    let headers = headers();
    let mut changed = headers[0];
    changed.time += 1;
    let verdict = check_header(&changed, &context(&branch_below(&headers, 1)));
    assert!(
        matches!(
            verdict,
            Err(HeaderCheckError::Invalid(
                HeaderRuleViolation::HashAboveTarget { .. }
            ))
        ),
        "{verdict:?}"
    );
}
