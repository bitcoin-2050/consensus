// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The consensus rules of Bitcoin block headers, and what else depends on the height of a block:
//! the difficulty, the subsidy, the lock times.
//!
//! Use it when you receive headers from people you do not know. Start with [`check_header`]; for
//! a whole block, [`check_contextual_block`] adds the rules that depend on where it is in the
//! chain. `RULES.md` lists every rule, and [`HEADER_RULES`] and [`BLOCK_RULES`] hold the same
//! list.
//!
//! No input or output, no thread, no clock, no randomness: a rule reads what the caller gives and
//! returns a verdict. The one rule that depends on the time receives it.

#![warn(missing_debug_implementations)]
// A sum that wraps in silence once created coins out of nothing (CVE-2010-5139): plain
// arithmetic is refused here, checked everywhere. The tests use it on numbers they choose.
#![cfg_attr(not(test), warn(clippy::arithmetic_side_effects))]

mod bip30;
mod block;
mod chain_parameters;
mod compact;
#[cfg(test)]
mod drawn_cases;
mod header;
mod network;
mod own_rules;
pub mod rules;
mod subsidy;
mod tuned_regtest;
mod uint256;
mod units;

pub use bip30::{Bip30Check, bip30_check, is_bip30_repeat};
pub use block::{
    BLOCK_RULES, BlockCheckError, BlockContext, BlockRule, BlockRuleViolation, COINBASE_HEIGHT,
    LOCKTIME_THRESHOLD, SEQUENCE_FINAL, TRANSACTIONS_FINAL, check_coinbase_height,
    check_contextual_block, check_contextual_decoded_block, height_push, is_final_lock_time,
    is_final_transaction, starts_with_height,
};
pub use chain_parameters::{
    AssumedValidBlock, ChainParameters, HeadersSyncParameters, MESSAGE_START_SIZE_BYTES,
    own_message_start, signet_message_start,
};
pub use compact::{DecodedCompact, decode_compact, difficulty_of, encode_compact};
pub use header::ancestry::{AncestorHeader, HeaderAncestry};
pub use header::difficulty::{expected_bits, permitted_difficulty_transition};
pub use header::error::{ContextError, HeaderCheckError, HeaderRuleViolation};
pub use header::proof_of_work::{check_proof_of_work, check_proof_of_work_of_hash, derive_target};
pub use header::time::{
    MAX_FUTURE_BLOCK_TIME_SECONDS, MAX_TIMEWARP_SECONDS, MEDIAN_TIME_SPAN_BLOCKS,
    check_time_not_too_far_ahead, median_time_past,
};
pub use header::version::{
    BIP34_MINIMUM_VERSION, BIP65_MINIMUM_VERSION, BIP66_MINIMUM_VERSION, check_minimum_version,
};
pub use header::{HeaderContext, check_contextual_header, check_header};
pub use network::{Bip94, MinimumDifficultyBlocks, Network, NetworkParameters, Retargeting};
pub use own_rules::{FEWEST_BLOCKS_PER_PERIOD, OwnRules, OwnRulesError, SHORTEST_PERIOD_SECONDS};
pub use rules::{HEADER_RULES, HeaderRule, Refusal};
pub use subsidy::{HALVINGS_TO_ZERO_SUBSIDY, INITIAL_BLOCK_SUBSIDY_SATS, block_subsidy_sats};
pub use tuned_regtest::RegtestTuning;
pub use uint256::{U256, U256_SIZE_BYTES};
pub use units::{BlockHeight, UnixTimeSeconds};

/// Compiles the examples of the README with the doctests, so that they never go stale.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
