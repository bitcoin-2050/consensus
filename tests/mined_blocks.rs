// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A hundred and ten blocks on the first block of mainnet (`tests/data/mined_blocks.json`), whose work was really done, each one second after
//! the median of the eleven before it: the chain that nodes check their own miners on. The file gives what the miners looked for: a number in
//! the coinbase, and the nonce.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, HeaderCheckError, HeaderContext, HeaderRuleViolation,
    MEDIAN_TIME_SPAN_BLOCKS, NetworkParameters, UnixTimeSeconds, check_contextual_header,
    check_header,
};
use bitcoin2050_primitives::{
    BlockHeader, MerkleRoot, OutPoint, SerializedAmount, Transaction, TransactionInput,
    TransactionOutput, Witness,
};

const BLOCK_COUNT: usize = 110;
const GENESIS_TIME: u32 = 1_231_006_505;
const GENESIS_HASH: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
const FIRST_BITS: u32 = 0x1d00_ffff;
const SUBSIDY_SATS: i64 = 50 * 100_000_000;
/// The sequence that lets the lock time of a transaction count.
const LOCK_TIME_SEQUENCE: u32 = 0xffff_fffe;
const OP_1: u8 = 0x51;
const LARGEST_NUMBER_OPCODE: u32 = 16;
/// Long after the last block.
const NOW: UnixTimeSeconds = UnixTimeSeconds::new(1_800_000_000);

/// A number as a script pushes it, the shortest way.
fn number_push(number: u32) -> Vec<u8> {
    if number == 0 {
        return vec![0];
    }
    if number <= LARGEST_NUMBER_OPCODE {
        return vec![OP_1 + u8::try_from(number).unwrap() - 1];
    }
    let mut bytes = number.to_le_bytes().to_vec();
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    if bytes.last().is_some_and(|last| last & 0x80 != 0) {
        bytes.push(0);
    }
    bytes.insert(0, u8::try_from(bytes.len()).unwrap());
    bytes
}

/// The only transaction of a block: it pays nobody, and cannot be mined before its height.
fn coinbase(height: u32, extra_nonce: u32) -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig: [number_push(height), number_push(extra_nonce)].concat(),
            sequence: LOCK_TIME_SEQUENCE,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(SUBSIDY_SATS),
            script_pubkey: Vec::new().into(),
        }],
        lock_time: height - 1,
    }
}

fn median_time(branch: &[AncestorHeader]) -> u32 {
    let first = branch.len().saturating_sub(MEDIAN_TIME_SPAN_BLOCKS);
    let mut times: Vec<u32> = branch[first..].iter().map(|header| header.time).collect();
    times.sort_unstable();
    times[times.len() / 2]
}

/// The headers of the file, each with the branch that it is on.
fn headers() -> Vec<(BlockHeader, Vec<AncestorHeader>)> {
    let found: Vec<[u32; 2]> =
        serde_json::from_str(include_str!("data/mined_blocks.json")).unwrap();
    assert_eq!(found.len(), BLOCK_COUNT);
    let mut previous_block_hash = GENESIS_HASH.parse().unwrap();
    let mut branch = vec![AncestorHeader {
        time: GENESIS_TIME,
        bits: FIRST_BITS,
    }];
    let mut headers = Vec::new();
    for (height, [extra_nonce, nonce]) in (1..).zip(found) {
        let txid = coinbase(height, extra_nonce).txid();
        let header = BlockHeader {
            version: 0x2000_0000,
            previous_block_hash,
            merkle_root: MerkleRoot::from_hash(*txid.as_hash()),
            time: median_time(&branch) + 1,
            bits: FIRST_BITS,
            nonce,
        };
        headers.push((header, branch.clone()));
        previous_block_hash = header.block_hash();
        branch.push(AncestorHeader::from_header(&header));
    }
    headers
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
fn passing_every_block_that_was_mined_meets_the_rules_of_mainnet() {
    for (header, branch) in headers() {
        let verdict = check_header(&header, &context(&branch));
        assert_eq!(verdict, Ok(()), "height {}", branch.len());
    }
}

/// One second earlier is the median itself: too early.
#[test]
fn breaking_every_block_a_second_earlier_is_refused() {
    for (mut header, branch) in headers() {
        header.time -= 1;
        let refused = HeaderRuleViolation::TimeNotAfterMedianTimePast {
            height: BlockHeight::new(u32::try_from(branch.len()).unwrap()),
            time: header.time,
            median_time_past: header.time,
        };
        let verdict = check_contextual_header(&header, &context(&branch));
        assert_eq!(verdict, Err(HeaderCheckError::Invalid(refused)));
    }
}
