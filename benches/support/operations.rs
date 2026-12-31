// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The same check on both sides: the target of the header, its hash, and the comparison.

use bitcoin::consensus::deserialize;
use bitcoin2050_consensus::{NetworkParameters, check_proof_of_work};
use bitcoin2050_primitives::{BlockHeader, ByteReader};

/// Real testnet4 headers, one per line that starts with `candidate`.
const SAMPLE: &str = include_str!("../../tests/data/testnet4-sample.txt");
const HEADER_COUNT: usize = 1_000;

/// The bytes of the headers of the sample, over and over.
fn header_bytes() -> impl Iterator<Item = Vec<u8>> {
    let headers: Vec<Vec<u8>> = SAMPLE
        .lines()
        .filter(|line| line.starts_with("candidate"))
        .map(|line| bytes_of_hex(line.rsplit(' ').next().unwrap()))
        .collect();
    headers.into_iter().cycle().take(HEADER_COUNT)
}

fn bytes_of_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&text[start..start + 2], 16).unwrap())
        .collect()
}

pub(crate) fn our_headers() -> Vec<BlockHeader> {
    header_bytes()
        .map(|bytes| BlockHeader::decode(&mut ByteReader::new(&bytes)).unwrap())
        .collect()
}

pub(crate) fn their_headers() -> Vec<bitcoin::block::Header> {
    header_bytes()
        .map(|bytes| deserialize(&bytes).unwrap())
        .collect()
}

/// How many headers have the proof of work they claim.
pub(crate) fn check_with_ours(headers: &[BlockHeader]) -> usize {
    let network = &NetworkParameters::TESTNET4;
    let is_valid = |header: &&BlockHeader| check_proof_of_work(header, network).is_ok();
    headers.iter().filter(is_valid).count()
}

/// The same with `bitcoin`.
pub(crate) fn check_with_rust_bitcoin(headers: &[bitcoin::block::Header]) -> usize {
    let is_valid = |header: &&bitcoin::block::Header| header.validate_pow(header.target()).is_ok();
    headers.iter().filter(is_valid).count()
}
