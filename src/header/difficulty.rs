// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The difficulty a header must carry, CONSENSUS-HEADER-006 (`bad-diffbits`).
//!
//! Three steps, the original rules and BIP94:
//!
//! - inside a period, the parent's bits, except under the minimum-difficulty rule
//!   (testnets): a header more than 20 minutes after its parent carries the limit, and
//!   any other the bits of the last block that did not use that exception;
//! - at a period's first block, the retarget: a base target scaled by the period's
//!   duration, clamped to a quarter and four times the target timespan, capped by the
//!   limit. The base is the period's last block, or its first under BIP94 (rule 2);
//! - the duration runs from the period's first block to its last: 2015 intervals, not
//!   2016, an off-by-one every node keeps.

use std::num::NonZeroU64;

use bitcoin2050_primitives::BlockHeader;

use crate::compact::{decode_compact, encode_compact};
use crate::header::HeaderContext;
use crate::header::ancestry::{AncestorHeader, HeaderAncestry, ancestor_at};
use crate::header::error::{ContextError, HeaderCheckError, HeaderRuleViolation};
use crate::network::{Bip94, MinimumDifficultyBlocks, NetworkParameters, Retargeting};
use crate::units::BlockHeight;

/// The retarget moves the target by at most this factor, up or down.
const RETARGET_FACTOR_LIMIT: NonZeroU64 = match NonZeroU64::new(4) {
    Some(factor) => factor,
    None => NonZeroU64::MIN,
};

/// A header this many target spacings after its parent may use the minimum difficulty (BIP94
/// rule 1, "20 minutes").
const MINIMUM_DIFFICULTY_DELAY_SPACINGS: u32 = 2;

/// The `nBits` a header at `context.parent_height + 1` must carry, given its time. The time
/// matters only to the minimum-difficulty rule.
///
/// # Errors
///
/// [`ContextError`] if the ancestry lacks a header the rules read, or holds a target no
/// valid chain holds.
pub fn expected_bits<Ancestry: HeaderAncestry + ?Sized>(
    header_time: u32,
    context: &HeaderContext<'_, Ancestry>,
) -> Result<u32, ContextError> {
    let parent_height = context.parent_height;
    let parent = ancestor_at(context.ancestry, parent_height)?;
    let height = parent_height
        .next()
        .ok_or(ContextError::HeightOverflow { parent_height })?;
    if is_period_start(height, context.network) {
        return retarget_bits(parent, context);
    }
    bits_inside_a_period(header_time, parent, context)
}

/// CONSENSUS-HEADER-006: the header's bits are the expected ones.
pub(crate) fn check_expected_bits<Ancestry: HeaderAncestry + ?Sized>(
    header: &BlockHeader,
    height: BlockHeight,
    context: &HeaderContext<'_, Ancestry>,
) -> Result<(), HeaderCheckError> {
    let expected_bits = expected_bits(header.time, context)?;
    if header.bits != expected_bits {
        return Err(HeaderCheckError::Invalid(
            HeaderRuleViolation::UnexpectedBits {
                height,
                bits: header.bits,
                expected_bits,
            },
        ));
    }
    Ok(())
}

/// Whether a header at `height` may carry `new_bits` after a parent of `old_bits`, without the
/// chain's other headers, which the two passes over low-work headers ask of every header. On a chain with minimum-difficulty blocks any
/// transition is permitted; elsewhere the bits stay the same inside a period, and at a period's
/// first block the new target lies between a quarter and four times the old one, each bound
/// capped by the limit and rounded through the compact form.
///
/// This is no consensus rule: a valid chain always passes it. It lets a node refuse early a
/// chain whose work is packed into too few headers. `old_bits` belongs to a header whose proof
/// of work was checked, so its target is at most the limit, and the products below fit in 256
/// bits; should one not, the bound is the limit, where a wrapped product would be capped anyway
/// for any target it can reach.
#[must_use]
pub fn permitted_difficulty_transition(
    network: &NetworkParameters,
    height: BlockHeight,
    old_bits: u32,
    new_bits: u32,
) -> bool {
    if network.minimum_difficulty_blocks() == MinimumDifficultyBlocks::AllowedAfterTwiceTheSpacing {
        return true;
    }
    if !is_period_start(height, network) {
        return old_bits == new_bits;
    }
    let old_target = decode_compact(old_bits).value;
    let observed_target = decode_compact(new_bits).value;
    let largest_target = scaled_bound(network, old_target, TransitionBound::Easiest);
    let smallest_target = scaled_bound(network, old_target, TransitionBound::Hardest);
    observed_target <= largest_target && observed_target >= smallest_target
}

/// Which end of the permitted retarget a bound is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransitionBound {
    /// Four times the old target: the easiest the new one may be.
    Easiest,
    /// A quarter of the old target: the hardest the new one may be.
    Hardest,
}

/// The old target scaled to one end of the permitted retarget, capped by the limit and rounded
/// through the compact form, as every node rounds it.
fn scaled_bound(
    network: &NetworkParameters,
    old_target: crate::uint256::U256,
    bound: TransitionBound,
) -> crate::uint256::U256 {
    let timespan_seconds = u64::from(network.target_timespan_seconds().get());
    let scaled_timespan_seconds = match bound {
        TransitionBound::Easiest => timespan_seconds.saturating_mul(RETARGET_FACTOR_LIMIT.get()),
        TransitionBound::Hardest => timespan_seconds / RETARGET_FACTOR_LIMIT,
    };
    let limit = network.proof_of_work_limit();
    let timespan_divisor = NonZeroU64::new(timespan_seconds).unwrap_or(NonZeroU64::MIN);
    let scaled = old_target
        .checked_mul_u64(scaled_timespan_seconds)
        .and_then(|product| product.checked_div_u64(timespan_divisor))
        .unwrap_or(limit);
    let capped = scaled.min(limit);
    decode_compact(encode_compact(capped)).value
}

/// Whether `height` opens a difficulty period.
pub(crate) fn is_period_start(height: BlockHeight, network: &NetworkParameters) -> bool {
    height.value() % network.difficulty_adjustment_interval_blocks() == 0
}

/// The bits off a period's first block.
fn bits_inside_a_period<Ancestry: HeaderAncestry + ?Sized>(
    header_time: u32,
    parent: AncestorHeader,
    context: &HeaderContext<'_, Ancestry>,
) -> Result<u32, ContextError> {
    match context.network.minimum_difficulty_blocks() {
        MinimumDifficultyBlocks::Forbidden => Ok(parent.bits),
        MinimumDifficultyBlocks::AllowedAfterTwiceTheSpacing => {
            if is_late_enough_for_minimum_difficulty(header_time, parent.time, context.network) {
                return Ok(context.network.proof_of_work_limit_bits());
            }
            last_bits_without_the_exception(context)
        }
    }
}

/// Whether the header comes strictly more than twice the target spacing after its parent.
fn is_late_enough_for_minimum_difficulty(
    header_time: u32,
    parent_time: u32,
    network: &NetworkParameters,
) -> bool {
    let spacing_seconds = i64::from(network.target_spacing_seconds().get());
    let delay_seconds =
        spacing_seconds.saturating_mul(i64::from(MINIMUM_DIFFICULTY_DELAY_SPACINGS));
    // Two `u32` and a delay below 2^34: an `i64` holds every sum exactly.
    let earliest_late_time = i64::from(parent_time).saturating_add(delay_seconds);
    i64::from(header_time) > earliest_late_time
}

/// The bits of the last block, from the parent back, that is a period's first block or does not
/// carry the limit. The genesis block opens the first period, so the walk always stops.
fn last_bits_without_the_exception<Ancestry: HeaderAncestry + ?Sized>(
    context: &HeaderContext<'_, Ancestry>,
) -> Result<u32, ContextError> {
    let limit_bits = context.network.proof_of_work_limit_bits();
    let mut height = context.parent_height;
    loop {
        let ancestor = ancestor_at(context.ancestry, height)?;
        let is_period_start = is_period_start(height, context.network);
        if is_period_start || ancestor.bits != limit_bits {
            return Ok(ancestor.bits);
        }
        let Some(previous_height) = height.checked_sub(1) else {
            return Ok(ancestor.bits);
        };
        height = previous_height;
    }
}

/// The bits at a period's first block.
fn retarget_bits<Ancestry: HeaderAncestry + ?Sized>(
    parent: AncestorHeader,
    context: &HeaderContext<'_, Ancestry>,
) -> Result<u32, ContextError> {
    let network = context.network;
    if network.retargeting() == Retargeting::Disabled {
        return Ok(parent.bits);
    }
    let period_first = first_block_of_the_closing_period(context)?;
    let base_bits = match network.bip94() {
        Bip94::NotEnforced => parent.bits,
        Bip94::Enforced => period_first.bits,
    };
    let timespan_seconds = clamped_timespan_seconds(period_first.time, parent.time, network);
    let base_target = decode_compact(base_bits).value;
    let target_timespan_seconds = NonZeroU64::from(network.target_timespan_seconds());
    let retarget_overflow = ContextError::RetargetOverflow { base_bits };
    let scaled_target = base_target
        .checked_mul_u64(timespan_seconds)
        .ok_or(retarget_overflow)?;
    let retargeted = scaled_target
        .checked_div_u64(target_timespan_seconds)
        .ok_or(retarget_overflow)?;
    let capped = retargeted.min(network.proof_of_work_limit());
    Ok(encode_compact(capped))
}

/// The first block of the period the parent closes, `interval - 1` blocks below it.
fn first_block_of_the_closing_period<Ancestry: HeaderAncestry + ?Sized>(
    context: &HeaderContext<'_, Ancestry>,
) -> Result<AncestorHeader, ContextError> {
    let interval_blocks = context
        .network
        .difficulty_adjustment_interval_blocks()
        .get();
    let blocks_back = interval_blocks.saturating_sub(1);
    // The parent of a period's first block is at `k * interval - 1` with `k >= 1`.
    let first_height =
        context
            .parent_height
            .checked_sub(blocks_back)
            .ok_or(ContextError::MissingAncestor {
                height: BlockHeight::GENESIS,
            })?;
    ancestor_at(context.ancestry, first_height)
}

/// The period's duration, from its first block's time to its last block's, clamped to a quarter
/// and four times the target timespan. A negative duration clamps to the quarter, as the
/// network's signed comparison does.
fn clamped_timespan_seconds(first_time: u32, last_time: u32, network: &NetworkParameters) -> u64 {
    let target_seconds = u64::from(network.target_timespan_seconds().get());
    let shortest_seconds = target_seconds / RETARGET_FACTOR_LIMIT;
    // A `u32` times four: far below `u64::MAX`.
    let longest_seconds = target_seconds.saturating_mul(RETARGET_FACTOR_LIMIT.get());
    let Some(actual_seconds) = last_time.checked_sub(first_time) else {
        return shortest_seconds;
    };
    u64::from(actual_seconds).clamp(shortest_seconds, longest_seconds)
}

#[cfg(test)]
mod tests {
    use super::{clamped_timespan_seconds, is_late_enough_for_minimum_difficulty};
    use crate::network::NetworkParameters;

    const TWO_WEEKS_SECONDS: u64 = 1_209_600;

    #[test]
    fn passing_a_two_week_period_keeps_its_duration() {
        let duration =
            clamped_timespan_seconds(1_000, 1_000 + 1_209_600, &NetworkParameters::MAINNET);
        assert_eq!(duration, TWO_WEEKS_SECONDS);
    }

    #[test]
    fn breaking_a_period_shorter_than_a_quarter_is_clamped_up() {
        let mainnet = NetworkParameters::MAINNET;
        assert_eq!(
            clamped_timespan_seconds(1_000, 1_000, &mainnet),
            TWO_WEEKS_SECONDS / 4
        );
        assert_eq!(
            clamped_timespan_seconds(1_000, 1_000 + 302_399, &mainnet),
            TWO_WEEKS_SECONDS / 4
        );
        // A last block before the first: the duration is negative.
        assert_eq!(
            clamped_timespan_seconds(u32::MAX, 0, &mainnet),
            TWO_WEEKS_SECONDS / 4
        );
    }

    #[test]
    fn breaking_a_period_longer_than_four_times_is_clamped_down() {
        let mainnet = NetworkParameters::MAINNET;
        assert_eq!(
            clamped_timespan_seconds(0, 4_838_401, &mainnet),
            TWO_WEEKS_SECONDS * 4
        );
        assert_eq!(
            clamped_timespan_seconds(0, u32::MAX, &mainnet),
            TWO_WEEKS_SECONDS * 4
        );
    }

    #[test]
    fn neutral_the_clamp_edges_are_kept_as_they_are() {
        let mainnet = NetworkParameters::MAINNET;
        assert_eq!(clamped_timespan_seconds(0, 302_400, &mainnet), 302_400);
        assert_eq!(clamped_timespan_seconds(0, 302_401, &mainnet), 302_401);
        assert_eq!(clamped_timespan_seconds(0, 4_838_400, &mainnet), 4_838_400);
        assert_eq!(clamped_timespan_seconds(0, 4_838_399, &mainnet), 4_838_399);
    }

    #[test]
    fn inverse_exactly_twenty_minutes_is_not_late_and_one_second_more_is() {
        let testnet4 = NetworkParameters::TESTNET4;
        assert!(!is_late_enough_for_minimum_difficulty(1_200, 0, &testnet4));
        assert!(is_late_enough_for_minimum_difficulty(1_201, 0, &testnet4));
    }

    #[test]
    fn derived_late_time_comparisons_hold_at_the_ends_of_u32() {
        let testnet4 = NetworkParameters::TESTNET4;
        assert!(!is_late_enough_for_minimum_difficulty(
            u32::MAX,
            u32::MAX,
            &testnet4
        ));
        assert!(!is_late_enough_for_minimum_difficulty(
            0,
            u32::MAX,
            &testnet4
        ));
        assert!(is_late_enough_for_minimum_difficulty(
            u32::MAX,
            0,
            &testnet4
        ));
    }
}

/// What a header may ask for without its branch, for two passes over low-work headers. The
/// bounds below were computed by hand from the compact form: a quarter and four times the old
/// target, rounded through it.
#[cfg(test)]
mod transition_tests {
    use super::permitted_difficulty_transition;
    use crate::network::NetworkParameters;
    use crate::units::BlockHeight;

    /// Mainnet's first retarget, at block 32,256: `1d00ffff` to `1d00d86a`.
    #[test]
    fn passing_mainnets_first_retarget_is_permitted() {
        let mainnet = NetworkParameters::MAINNET;
        assert!(permitted_difficulty_transition(
            &mainnet,
            BlockHeight::new(32_256),
            0x1d00_ffff,
            0x1d00_d86a
        ));
    }

    #[test]
    fn breaking_a_change_inside_a_period_or_past_the_bounds_is_refused() {
        let mainnet = NetworkParameters::MAINNET;
        let inside = BlockHeight::new(32_257);
        assert!(!permitted_difficulty_transition(
            &mainnet,
            inside,
            0x1b04_04cb,
            0x1b04_04ca
        ));
        let period_start = BlockHeight::new(2016 * 400);
        assert!(!permitted_difficulty_transition(
            &mainnet,
            period_start,
            0x1b04_04cb,
            0x1b01_0131
        ));
        assert!(!permitted_difficulty_transition(
            &mainnet,
            period_start,
            0x1b04_04cb,
            0x1b10_132d
        ));
    }

    #[test]
    fn neutral_chains_with_minimum_difficulty_blocks_permit_any_transition() {
        for network in [NetworkParameters::TESTNET4, NetworkParameters::REGTEST] {
            assert!(permitted_difficulty_transition(
                &network,
                BlockHeight::new(5),
                0x1d00_ffff,
                0x1903_a30c
            ));
        }
    }

    /// The bounds themselves are permitted, from both sides: a quarter and four times the
    /// old target, as rounded.
    #[test]
    fn inverse_both_rounded_bounds_are_permitted() {
        let mainnet = NetworkParameters::MAINNET;
        let period_start = BlockHeight::new(2016 * 400);
        assert!(permitted_difficulty_transition(
            &mainnet,
            period_start,
            0x1b04_04cb,
            0x1b01_0132
        ));
        assert!(permitted_difficulty_transition(
            &mainnet,
            period_start,
            0x1b04_04cb,
            0x1b10_132c
        ));
    }

    /// At the limit, four times the target is capped by the limit itself: a header at
    /// the limit may follow one at the limit, and one easier may not.
    #[test]
    fn derived_the_easiest_bound_is_capped_by_the_limit() {
        let mainnet = NetworkParameters::MAINNET;
        let period_start = BlockHeight::new(2016);
        assert!(permitted_difficulty_transition(
            &mainnet,
            period_start,
            0x1d00_ffff,
            0x1d00_ffff
        ));
        assert!(!permitted_difficulty_transition(
            &mainnet,
            period_start,
            0x1d00_ffff,
            0x1d03_fffc
        ));
        assert!(permitted_difficulty_transition(
            &mainnet,
            period_start,
            0x1d00_ffff,
            0x1c3f_ffc0
        ));
    }
}
