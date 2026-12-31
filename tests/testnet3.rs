// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Testnet3: what a node must know to join it, and its rules on its own first blocks.

mod support;

use bitcoin2050_consensus::{
    AncestorHeader, Bip30Check, BlockHeight, ChainParameters, HeaderCheckError,
    HeaderRuleViolation, Network, NetworkParameters, bip30_check, check_contextual_header,
    check_header, expected_bits,
};
use bitcoin2050_primitives::BlockHeader;
use support::{
    LIMIT_BITS, block_hash_from_display_hex, context_at, header_from_hex, steady_branch,
};

const TESTNET3: &NetworkParameters = &NetworkParameters::TESTNET3;
/// The header of the first block.
const GENESIS_HEADER: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff001d1aa4ae18";
/// The headers of the three blocks after it.
const FIRST_HEADERS: [&str; 3] = [
    "0100000043497fd7f826957108f4a30fd9cec3aeba79972084e90ead01ea330900000000bac8b0fa927c0ac8234287e33c5f74d38d354820e24756ad709d7038fc5f31f020e7494dffff001d03e4b672",
    "0100000006128e87be8b1b4dea47a7247d5528d2702c96826c7a648497e773b800000000e241352e3bec0a95a6217e10c3abb54adfa05abb12c126695595580fb92e222032e7494dffff001d00d23534",
    "0100000020782a005255b657696ea057d5b98f34defcf75196f64f6eeac8026c0000000041ba5afc532aae03151b8aa87b65e1594f97504a768e010c98c0add79216247186e7494dffff001d058dc2b6",
];
/// The hash of the last of them, as nodes show it.
const THIRD_BLOCK_HASH: &str = "000000008b896e272758da5297bcd98fdc6d97c9b765ecec401e286dc1fdbe10";
/// A target far below the limit.
const HARD_BITS: u32 = 0x1c03_fffc;
/// The blocks of a period of difficulty.
const PERIOD_BLOCKS: u32 = 2_016;

/// The header of each block, from the first one on.
fn real_headers() -> Vec<BlockHeader> {
    let mut headers = vec![header_from_hex(GENESIS_HEADER)];
    for header in FIRST_HEADERS {
        headers.push(header_from_hex(header));
    }
    headers
}

fn ancestors_of(headers: &[BlockHeader]) -> Vec<AncestorHeader> {
    headers
        .iter()
        .map(|header| AncestorHeader {
            time: header.time,
            bits: header.bits,
        })
        .collect()
}

/// Each one follows the one before, and passes every rule.
#[test]
fn passing_the_first_blocks_of_testnet3_follow_its_first_one() {
    let headers = real_headers();
    let ancestors = ancestors_of(&headers);

    let genesis_hash = ChainParameters::TESTNET3.genesis_block_hash();
    assert_eq!(headers[0].block_hash(), genesis_hash);
    for (parent_height, pair) in headers.windows(2).enumerate() {
        let context = context_at(
            TESTNET3,
            u32::try_from(parent_height).unwrap(),
            ancestors.as_slice(),
        );
        assert_eq!(pair[1].previous_block_hash, pair[0].block_hash());
        assert_eq!(check_header(&pair[1], &context), Ok(()), "{parent_height}");
    }
    assert_eq!(
        headers[3].block_hash(),
        block_hash_from_display_hex(THIRD_BLOCK_HASH)
    );
}

#[test]
fn breaking_another_difficulty_than_the_one_expected_is_refused() {
    let headers = real_headers();
    let ancestors = ancestors_of(&headers);
    let context = context_at(TESTNET3, 2, ancestors.as_slice());
    let mut easier = headers[3];
    easier.bits = 0x1d00_fffe;

    let refused = check_contextual_header(&easier, &context);

    assert!(
        matches!(
            refused,
            Err(HeaderCheckError::Invalid(
                HeaderRuleViolation::UnexpectedBits { .. }
            ))
        ),
        "{refused:?}"
    );
}

/// The numbers that a node takes on trust, copied by hand from what nodes publish.
#[test]
fn neutral_testnet3_is_joined_with_the_published_numbers() {
    let chain = ChainParameters::TESTNET3;
    let assumed_valid = chain.assumed_valid_block().unwrap();

    assert_eq!(chain.network(), Network::Testnet3);
    assert_eq!(chain.message_start(), [0x0b, 0x11, 0x09, 0x07]);
    assert_eq!(chain.default_port(), 18_333);
    assert_eq!(chain.dns_seeds().len(), 4);
    assert!(chain.dns_seeds().iter().all(|seed| seed.ends_with('.')));
    assert_eq!(
        chain.minimum_chain_work().to_string(),
        "0000000000000000000000000000000000000000000017f49f702147f10c0eb6"
    );
    assert_eq!(
        assumed_valid.block_hash,
        block_hash_from_display_hex(
            "00000000b318a3703d14a844c55ef507f4c2fc8f8766e24271fd43c180c51637"
        )
    );
    assert_eq!(assumed_valid.height.value(), 5_128_859);
    assert_eq!(chain.headers_sync().commitment_period_blocks.get(), 682);
    assert_eq!(chain.headers_sync().redownload_buffer_blocks, 14_613);
    assert_eq!(chain.prune_after_height().value(), 1_000);
    assert_eq!(chain.signet_challenge(), None);
}

/// Twenty minutes without a block, and the next one may be of the lowest difficulty; the one after it is as hard as before.
#[test]
fn inverse_a_block_twenty_minutes_late_is_easy_and_the_next_one_is_not() {
    let mut branch = steady_branch(10, 1_400_000_000, 600, HARD_BITS);
    let last_time = branch[9].time;
    let context = context_at(TESTNET3, 9, branch.as_slice());
    assert_eq!(expected_bits(last_time + 1_200, &context), Ok(HARD_BITS));
    assert_eq!(expected_bits(last_time + 1_201, &context), Ok(LIMIT_BITS));

    branch.push(AncestorHeader {
        time: last_time + 1_201,
        bits: LIMIT_BITS,
    });
    let context_after_it = context_at(TESTNET3, 10, branch.as_slice());

    assert_eq!(
        expected_bits(last_time + 1_801, &context_after_it),
        Ok(HARD_BITS)
    );
}

/// What testnet4 was made to end: when the last block of a period is an easy one, the whole next period is easy too.
#[test]
fn derived_an_easy_block_at_the_end_of_a_period_makes_the_next_one_easy() {
    let mut branch = steady_branch(PERIOD_BLOCKS, 1_400_000_000, 600, HARD_BITS);
    branch.last_mut().unwrap().bits = LIMIT_BITS;
    let next_time = branch.last().unwrap().time + 600;
    // The size of the target, the first byte of the bits.
    let target_size_on = |network| {
        let context = context_at(network, PERIOD_BLOCKS - 1, branch.as_slice());
        expected_bits(next_time, &context).unwrap() >> 24
    };

    assert_eq!(target_size_on(TESTNET3), LIMIT_BITS >> 24);
    assert_eq!(
        target_size_on(&NetworkParameters::TESTNET4),
        HARD_BITS >> 24
    );
}

/// Its rules came one by one, each at a height of its own.
#[test]
fn derived_the_rules_of_testnet3_begin_at_their_own_heights() {
    let heights = [
        TESTNET3.bip34_height(),
        TESTNET3.bip66_height(),
        TESTNET3.bip65_height(),
        TESTNET3.csv_height(),
        TESTNET3.segwit_height(),
    ];

    let expected = [21_111, 330_776, 581_885, 770_112, 834_624].map(BlockHeight::new);
    assert_eq!(heights, expected);
    assert_eq!(
        bip30_check(BlockHeight::new(21_110), TESTNET3),
        Bip30Check::Checked
    );
}
