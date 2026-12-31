// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared test data: ancestries built by hand, ancestries that record what the rules read, the
//! testnet4 sample embedded in `tests/data/`.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "each test file includes this module and uses part of it; a failing unwrap \
              or index is the test failure, with its location"
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, HeaderAncestry, HeaderContext, NetworkParameters, UnixTimeSeconds,
};
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, Hash256};

/// The minimum-difficulty bits of mainnet, testnet3 and testnet4.
pub(crate) const LIMIT_BITS: u32 = 0x1d00_ffff;

/// A time after every header of the sample: 2026-12-17T12:02:00Z.
pub(crate) const DATASET_SYNC_TIME: UnixTimeSeconds = UnixTimeSeconds::new(1_797_508_920);

/// The sample of testnet4 headers embedded in the repository.
pub(crate) const TESTNET4_SAMPLE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/testnet4-sample.txt"
);

/// Ancestors known at a few heights only; any other height is missing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SparseAncestry {
    pub(crate) headers: BTreeMap<u32, AncestorHeader>,
}

impl HeaderAncestry for SparseAncestry {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        self.headers.get(&height.value()).copied()
    }
}

/// An ancestry that remembers every height the rules asked for.
pub(crate) struct RecordingAncestry<'inner, Inner: HeaderAncestry + ?Sized> {
    pub(crate) inner: &'inner Inner,
    pub(crate) heights_read: RefCell<BTreeSet<u32>>,
}

impl<'inner, Inner: HeaderAncestry + ?Sized> RecordingAncestry<'inner, Inner> {
    pub(crate) fn new(inner: &'inner Inner) -> Self {
        RecordingAncestry {
            inner,
            heights_read: RefCell::new(BTreeSet::new()),
        }
    }
}

impl<Inner: HeaderAncestry + ?Sized> HeaderAncestry for RecordingAncestry<'_, Inner> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        self.heights_read.borrow_mut().insert(height.value());
        self.inner.header_at(height)
    }
}

/// An ancestry computed from the height: no memory, any length.
pub(crate) struct ComputedAncestry<Rule: Fn(u32) -> AncestorHeader> {
    pub(crate) header_at_height: Rule,
}

impl<Rule: Fn(u32) -> AncestorHeader> HeaderAncestry for ComputedAncestry<Rule> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        Some((self.header_at_height)(height.value()))
    }
}

/// The context of a header whose parent is at `parent_height`.
pub(crate) fn context_at<'chain, Ancestry: HeaderAncestry + ?Sized>(
    network: &'chain NetworkParameters,
    parent_height: u32,
    ancestry: &'chain Ancestry,
) -> HeaderContext<'chain, Ancestry> {
    HeaderContext {
        network,
        parent_height: BlockHeight::new(parent_height),
        ancestry,
        current_time: DATASET_SYNC_TIME,
    }
}

/// A branch of `length` headers from height 0, `spacing_seconds` apart from
/// `first_time`, all with `bits`.
pub(crate) fn steady_branch(
    length: u32,
    first_time: u32,
    spacing_seconds: u32,
    bits: u32,
) -> Vec<AncestorHeader> {
    (0..length)
        .map(|height| AncestorHeader {
            time: first_time + height * spacing_seconds,
            bits,
        })
        .collect()
}

/// A header with the given time, bits and version; the hashes do not matter to the
/// contextual rules.
pub(crate) fn header_with(time: u32, bits: u32, version: i32) -> BlockHeader {
    BlockHeader {
        version,
        previous_block_hash: BlockHash::default(),
        merkle_root: bitcoin2050_primitives::MerkleRoot::default(),
        time,
        bits,
        nonce: 0,
    }
}

/// Bytes from hexadecimal digits.
pub(crate) fn bytes_from_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "odd hexadecimal length: {hex}");
    (0..hex.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&hex[start..start + 2], 16).unwrap())
        .collect()
}

/// Lower-case hexadecimal of `bytes`.
pub(crate) fn hex_from_bytes(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

/// A block hash from its display form (reversed bytes).
pub(crate) fn block_hash_from_display_hex(display_hex: &str) -> BlockHash {
    let mut bytes: [u8; 32] = bytes_from_hex(display_hex).try_into().unwrap();
    bytes.reverse();
    BlockHash::from_hash(Hash256::from_bytes(bytes))
}

/// A header from its 80 serialized bytes, in hexadecimal.
pub(crate) fn header_from_hex(hex: &str) -> BlockHeader {
    let bytes = bytes_from_hex(hex);
    let mut reader = ByteReader::new(&bytes);
    let header = BlockHeader::decode(&mut reader).unwrap();
    assert_eq!(header.encode(), bytes, "80 bytes, read whole");
    header
}

/// One candidate header of the testnet4 sample, at its height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SampleHeader {
    pub(crate) height: u32,
    pub(crate) header: BlockHeader,
    /// Why this header is in the sample.
    pub(crate) case: SampleCase,
}

/// The difficulty path each sample header takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum SampleCase {
    /// The first header after the genesis block.
    FirstBlock,
    /// Inside a period, at the network's difficulty, its parent too.
    InsidePeriod,
    /// More than 20 minutes after its parent: the minimum difficulty.
    MinimumDifficulty,
    /// At the network's difficulty right after minimum-difficulty blocks: the walk back.
    AfterMinimumDifficulty,
    /// A retarget whose closing period ends on a minimum-difficulty block: BIP94's base.
    RetargetAfterMinimumDifficulty,
    /// A retarget with none of the cases below.
    Retarget,
    /// A retarget whose period lasted less than a quarter of two weeks: the clamp.
    RetargetClampedUp,
    /// A retarget whose period lasted more than four times two weeks: the clamp.
    RetargetClampedDown,
    /// A retarget the timewarp rule reads with a parent later than the header.
    RetargetEarlierThanParent,
}

impl SampleCase {
    pub(crate) fn name(self) -> &'static str {
        match self {
            SampleCase::FirstBlock => "first-block",
            SampleCase::InsidePeriod => "inside-period",
            SampleCase::MinimumDifficulty => "minimum-difficulty",
            SampleCase::AfterMinimumDifficulty => "after-minimum-difficulty",
            SampleCase::RetargetAfterMinimumDifficulty => "retarget-after-minimum-difficulty",
            SampleCase::Retarget => "retarget",
            SampleCase::RetargetClampedUp => "retarget-clamped-up",
            SampleCase::RetargetClampedDown => "retarget-clamped-down",
            SampleCase::RetargetEarlierThanParent => "retarget-earlier-than-parent",
        }
    }

    pub(crate) fn from_name(name: &str) -> SampleCase {
        let all = [
            SampleCase::FirstBlock,
            SampleCase::InsidePeriod,
            SampleCase::MinimumDifficulty,
            SampleCase::AfterMinimumDifficulty,
            SampleCase::RetargetAfterMinimumDifficulty,
            SampleCase::Retarget,
            SampleCase::RetargetClampedUp,
            SampleCase::RetargetClampedDown,
            SampleCase::RetargetEarlierThanParent,
        ];
        all.into_iter()
            .find(|case| case.name() == name)
            .unwrap_or_else(|| panic!("unknown sample case {name}"))
    }
}

/// The testnet4 sample: a few real headers and every ancestor the rules read for them.
#[derive(Debug, Clone, Default)]
pub(crate) struct Testnet4Sample {
    pub(crate) candidates: Vec<SampleHeader>,
    pub(crate) ancestors: SparseAncestry,
}

impl Testnet4Sample {
    /// Reads `tests/data/testnet4-sample.txt`: `candidate <case> <height> <header hex>`
    /// and `ancestor <height> <time> <bits hex>` lines, `#` comments.
    pub(crate) fn read() -> Testnet4Sample {
        let text = std::fs::read_to_string(TESTNET4_SAMPLE_PATH).unwrap();
        Testnet4Sample::parse(&text)
    }

    pub(crate) fn parse(text: &str) -> Testnet4Sample {
        let mut sample = Testnet4Sample::default();
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            match fields.as_slice() {
                [] => {}
                [comment, ..] if comment.starts_with('#') => {}
                ["candidate", case, height, header_hex] => sample.candidates.push(SampleHeader {
                    height: height.parse().unwrap(),
                    header: header_from_hex(header_hex),
                    case: SampleCase::from_name(case),
                }),
                ["ancestor", height, time, bits_hex] => {
                    sample.ancestors.headers.insert(
                        height.parse().unwrap(),
                        AncestorHeader {
                            time: time.parse().unwrap(),
                            bits: u32::from_str_radix(bits_hex, 16).unwrap(),
                        },
                    );
                }
                _ => panic!("unreadable sample line: {line}"),
            }
        }
        sample
    }

    /// The sample candidate of `case`.
    pub(crate) fn candidate(&self, case: SampleCase) -> SampleHeader {
        *self
            .candidates
            .iter()
            .find(|candidate| candidate.case == case)
            .unwrap_or_else(|| panic!("no sample of case {}", case.name()))
    }
}
