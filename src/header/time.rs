// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The time rules of a header: after the median time past (CONSENSUS-HEADER-007), no
//! timewarp at a period's first block under BIP94 (008), and not too far ahead of the
//! node's clock (009, the one rule that is not deterministic).

use bitcoin2050_primitives::BlockHeader;

use crate::header::HeaderContext;
use crate::header::ancestry::{HeaderAncestry, ancestor_at};
use crate::header::difficulty::is_period_start;
use crate::header::error::{ContextError, HeaderCheckError, HeaderRuleViolation};
use crate::network::Bip94;
use crate::units::{BlockHeight, UnixTimeSeconds};

/// The median time past reads this many blocks, the parent included.
pub const MEDIAN_TIME_SPAN_BLOCKS: usize = 11;

/// Under BIP94, a period's first block may be at most this far before its parent (BIP94 rule
/// 3).
pub const MAX_TIMEWARP_SECONDS: i64 = 600;

/// A header may be at most this far ahead of the node's clock.
pub const MAX_FUTURE_BLOCK_TIME_SECONDS: i64 = 2 * 60 * 60;

/// The median of the times of the parent and the ten blocks before it, fewer near the genesis
/// block: the times sorted, the middle one, the upper of the two middles for an even count.
///
/// Of the context, it reads the height of the parent and the ancestry alone: any `current_time` will do.
///
/// # Errors
///
/// [`ContextError::MissingAncestor`] if the ancestry lacks one of these headers.
pub fn median_time_past<Ancestry: HeaderAncestry + ?Sized>(
    context: &HeaderContext<'_, Ancestry>,
) -> Result<u32, ContextError> {
    let mut times = [0_u32; MEDIAN_TIME_SPAN_BLOCKS];
    let mut time_count = 0_usize;
    let mut height = Some(context.parent_height);
    for time_slot in &mut times {
        let Some(current_height) = height else {
            break;
        };
        *time_slot = ancestor_at(context.ancestry, current_height)?.time;
        time_count = time_count.saturating_add(1);
        height = current_height.checked_sub(1);
    }
    let read_times = times.get_mut(..time_count).unwrap_or_default();
    read_times.sort_unstable();
    read_times
        .get(time_count / 2)
        .copied()
        .ok_or(ContextError::MissingAncestor {
            height: context.parent_height,
        })
}

/// CONSENSUS-HEADER-007: the time is strictly after the median time past.
pub(crate) fn check_time_after_median_time_past<Ancestry: HeaderAncestry + ?Sized>(
    header: &BlockHeader,
    height: BlockHeight,
    context: &HeaderContext<'_, Ancestry>,
) -> Result<(), HeaderCheckError> {
    let median_time_past = median_time_past(context)?;
    if header.time <= median_time_past {
        return Err(HeaderCheckError::Invalid(
            HeaderRuleViolation::TimeNotAfterMedianTimePast {
                height,
                time: header.time,
                median_time_past,
            },
        ));
    }
    Ok(())
}

/// CONSENSUS-HEADER-008: under BIP94, a period's first block is not more than
/// [`MAX_TIMEWARP_SECONDS`] before its parent.
pub(crate) fn check_no_timewarp_at_period_start<Ancestry: HeaderAncestry + ?Sized>(
    header: &BlockHeader,
    height: BlockHeight,
    context: &HeaderContext<'_, Ancestry>,
) -> Result<(), HeaderCheckError> {
    match context.network.bip94() {
        Bip94::NotEnforced => return Ok(()),
        Bip94::Enforced => {}
    }
    if !is_period_start(height, context.network) {
        return Ok(());
    }
    let parent_time = ancestor_at(context.ancestry, context.parent_height)?.time;
    // A `u32` minus 600 never leaves the range of an `i64`.
    let earliest_time = i64::from(parent_time).saturating_sub(MAX_TIMEWARP_SECONDS);
    if i64::from(header.time) < earliest_time {
        return Err(HeaderCheckError::Invalid(
            HeaderRuleViolation::TimewarpAtPeriodStart {
                height,
                time: header.time,
                parent_time,
            },
        ));
    }
    Ok(())
}

/// CONSENSUS-HEADER-009: the time is at most [`MAX_FUTURE_BLOCK_TIME_SECONDS`] after
/// `current_time`. Not deterministic: the caller's clock decides.
///
/// # Errors
///
/// [`HeaderRuleViolation::TimeTooFarAhead`].
pub fn check_time_not_too_far_ahead(
    header: &BlockHeader,
    current_time: UnixTimeSeconds,
) -> Result<(), HeaderRuleViolation> {
    // Saturating at `i64::MAX` is exact here: no `u32` time lies beyond it.
    let latest_time = current_time
        .seconds()
        .saturating_add(MAX_FUTURE_BLOCK_TIME_SECONDS);
    if i64::from(header.time) > latest_time {
        return Err(HeaderRuleViolation::TimeTooFarAhead {
            time: header.time,
            current_time,
        });
    }
    Ok(())
}
