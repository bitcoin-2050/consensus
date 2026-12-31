// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The header rules, and the one call to make before accepting a header: [`check_header`].
//!
//! Nodes judge a header in two steps: the proof of work, which reads only the header; then,
//! once the parent is known, the contextual rules, which read the parent's branch and the
//! node's clock. [`check_header`] runs both in that order; [`check_proof_of_work`] and
//! [`check_contextual_header`] are each step alone.

pub(crate) mod ancestry;
pub(crate) mod difficulty;
pub(crate) mod error;
pub(crate) mod proof_of_work;
pub(crate) mod time;
pub(crate) mod version;

use bitcoin2050_primitives::BlockHeader;

use crate::network::NetworkParameters;
use crate::units::{BlockHeight, UnixTimeSeconds};

use self::ancestry::HeaderAncestry;
use self::difficulty::check_expected_bits;
use self::error::{ContextError, HeaderCheckError};
use self::proof_of_work::check_proof_of_work;
use self::time::{
    check_no_timewarp_at_period_start, check_time_after_median_time_past,
    check_time_not_too_far_ahead,
};
use self::version::check_minimum_version;

/// What the contextual rules read besides the header itself.
#[derive(Debug)]
pub struct HeaderContext<'chain, Ancestry: HeaderAncestry + ?Sized> {
    /// The network whose rules apply.
    pub network: &'chain NetworkParameters,
    /// The height of the header's parent; the header is one above.
    pub parent_height: BlockHeight,
    /// The headers of the parent's branch, the parent included, by height.
    pub ancestry: &'chain Ancestry,
    /// The node's clock, for the one rule that is not deterministic, CONSENSUS-HEADER-009.
    pub current_time: UnixTimeSeconds,
}

/// Checks `header`, whose parent is at `context.parent_height`, against every header rule
/// (CONSENSUS-HEADER-001 to 012): proof of work, then the contextual rules. The caller has
/// already checked that the header's previous-block hash is its parent's hash.
///
/// # Errors
///
/// [`HeaderCheckError::Invalid`] with the first rule broken, or
/// [`HeaderCheckError::Context`] if the ancestry cannot answer.
pub fn check_header<Ancestry: HeaderAncestry + ?Sized>(
    header: &BlockHeader,
    context: &HeaderContext<'_, Ancestry>,
) -> Result<(), HeaderCheckError> {
    check_proof_of_work(header, context.network)?;
    check_contextual_header(header, context)
}

/// Checks `header` against the contextual rules only (CONSENSUS-HEADER-006 to 012): bits,
/// median time past, timewarp, clock, versions.
///
/// # Errors
///
/// [`HeaderCheckError::Invalid`] with the first rule broken, or
/// [`HeaderCheckError::Context`] if the ancestry cannot answer.
pub fn check_contextual_header<Ancestry: HeaderAncestry + ?Sized>(
    header: &BlockHeader,
    context: &HeaderContext<'_, Ancestry>,
) -> Result<(), HeaderCheckError> {
    let parent_height = context.parent_height;
    let height = parent_height
        .next()
        .ok_or(ContextError::HeightOverflow { parent_height })?;
    check_expected_bits(header, height, context)?;
    check_time_after_median_time_past(header, height, context)?;
    check_no_timewarp_at_period_start(header, height, context)?;
    check_time_not_too_far_ahead(header, context.current_time)?;
    check_minimum_version(header, height, context.network)?;
    Ok(())
}
