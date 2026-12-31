// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Why a header is refused: a broken rule ([`HeaderRuleViolation`], one variant per
//! rule of [`crate::rules`]), or a context that cannot answer ([`ContextError`], which
//! says nothing about the header, nor about the block when it is one that is judged).

use std::error::Error;
use std::fmt;

use bitcoin2050_primitives::BlockHash;

use crate::rules::{
    EXPECTED_BITS, HASH_MEETS_TARGET, HeaderRule, NO_TIMEWARP_AT_PERIOD_START, TARGET_NOT_NEGATIVE,
    TARGET_NOT_OVERFLOWING, TARGET_NOT_ZERO, TARGET_WITHIN_LIMIT, TIME_AFTER_MEDIAN_TIME_PAST,
    TIME_NOT_TOO_FAR_AHEAD, VERSION_AT_LEAST_2_AFTER_BIP34, VERSION_AT_LEAST_3_AFTER_BIP66,
    VERSION_AT_LEAST_4_AFTER_BIP65,
};
use crate::units::{BlockHeight, UnixTimeSeconds};

/// A header rule the header breaks, with the values that break it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderRuleViolation {
    /// CONSENSUS-HEADER-001: `bits` sets the sign bit on a non-zero mantissa.
    NegativeTarget {
        /// The header's `nBits`.
        bits: u32,
    },
    /// CONSENSUS-HEADER-002: `bits` encodes zero.
    ZeroTarget {
        /// The header's `nBits`.
        bits: u32,
    },
    /// CONSENSUS-HEADER-003: `bits` encodes a number past 256 bits.
    OverflowingTarget {
        /// The header's `nBits`.
        bits: u32,
    },
    /// CONSENSUS-HEADER-004: the target is easier than the network allows.
    TargetAboveLimit {
        /// The header's `nBits`.
        bits: u32,
    },
    /// CONSENSUS-HEADER-005: the hash does not meet the target.
    HashAboveTarget {
        /// The header's hash.
        block_hash: BlockHash,
        /// The header's `nBits`.
        bits: u32,
    },
    /// CONSENSUS-HEADER-006: `bits` is not the expected difficulty.
    UnexpectedBits {
        /// The header's height.
        height: BlockHeight,
        /// The header's `nBits`.
        bits: u32,
        /// What the difficulty rules expect.
        expected_bits: u32,
    },
    /// CONSENSUS-HEADER-007: the time is not after the median time past.
    TimeNotAfterMedianTimePast {
        /// The header's height.
        height: BlockHeight,
        /// The header's time.
        time: u32,
        /// The median time of the 11 blocks before it.
        median_time_past: u32,
    },
    /// CONSENSUS-HEADER-008: a period's first header goes back more than 600 seconds.
    TimewarpAtPeriodStart {
        /// The header's height, a multiple of the period.
        height: BlockHeight,
        /// The header's time.
        time: u32,
        /// The parent's time.
        parent_time: u32,
    },
    /// CONSENSUS-HEADER-009: the time is more than two hours after the node's clock.
    TimeTooFarAhead {
        /// The header's time.
        time: u32,
        /// The node's clock, as given by the caller.
        current_time: UnixTimeSeconds,
    },
    /// CONSENSUS-HEADER-010: version below 2 from the BIP34 height on.
    VersionBelow2AfterBip34 {
        /// The header's height.
        height: BlockHeight,
        /// The header's version.
        version: i32,
    },
    /// CONSENSUS-HEADER-011: version below 3 from the BIP66 height on.
    VersionBelow3AfterBip66 {
        /// The header's height.
        height: BlockHeight,
        /// The header's version.
        version: i32,
    },
    /// CONSENSUS-HEADER-012: version below 4 from the BIP65 height on.
    VersionBelow4AfterBip65 {
        /// The header's height.
        height: BlockHeight,
        /// The header's version.
        version: i32,
    },
}

impl HeaderRuleViolation {
    /// The rule broken, with its identifier and sources.
    #[must_use]
    pub const fn rule(&self) -> &'static HeaderRule {
        match self {
            HeaderRuleViolation::NegativeTarget { .. } => &TARGET_NOT_NEGATIVE,
            HeaderRuleViolation::ZeroTarget { .. } => &TARGET_NOT_ZERO,
            HeaderRuleViolation::OverflowingTarget { .. } => &TARGET_NOT_OVERFLOWING,
            HeaderRuleViolation::TargetAboveLimit { .. } => &TARGET_WITHIN_LIMIT,
            HeaderRuleViolation::HashAboveTarget { .. } => &HASH_MEETS_TARGET,
            HeaderRuleViolation::UnexpectedBits { .. } => &EXPECTED_BITS,
            HeaderRuleViolation::TimeNotAfterMedianTimePast { .. } => &TIME_AFTER_MEDIAN_TIME_PAST,
            HeaderRuleViolation::TimewarpAtPeriodStart { .. } => &NO_TIMEWARP_AT_PERIOD_START,
            HeaderRuleViolation::TimeTooFarAhead { .. } => &TIME_NOT_TOO_FAR_AHEAD,
            HeaderRuleViolation::VersionBelow2AfterBip34 { .. } => &VERSION_AT_LEAST_2_AFTER_BIP34,
            HeaderRuleViolation::VersionBelow3AfterBip66 { .. } => &VERSION_AT_LEAST_3_AFTER_BIP66,
            HeaderRuleViolation::VersionBelow4AfterBip65 { .. } => &VERSION_AT_LEAST_4_AFTER_BIP65,
        }
    }

    /// The reason, exactly as nodes write it: `bad-version(0x%08x)` carries the version, the
    /// others are the rule's reason.
    #[must_use]
    pub fn reject_reason(&self) -> String {
        let reason = self.rule().reject_reason;
        match self {
            HeaderRuleViolation::VersionBelow2AfterBip34 { version, .. }
            | HeaderRuleViolation::VersionBelow3AfterBip66 { version, .. }
            | HeaderRuleViolation::VersionBelow4AfterBip65 { version, .. } => {
                // `%08x` of an `int` prints its two's complement, as `{:08x}` does.
                format!("{reason}(0x{version:08x})")
            }
            HeaderRuleViolation::NegativeTarget { .. }
            | HeaderRuleViolation::ZeroTarget { .. }
            | HeaderRuleViolation::OverflowingTarget { .. }
            | HeaderRuleViolation::TargetAboveLimit { .. }
            | HeaderRuleViolation::HashAboveTarget { .. }
            | HeaderRuleViolation::UnexpectedBits { .. }
            | HeaderRuleViolation::TimeNotAfterMedianTimePast { .. }
            | HeaderRuleViolation::TimewarpAtPeriodStart { .. }
            | HeaderRuleViolation::TimeTooFarAhead { .. } => reason.to_owned(),
        }
    }

    /// What is wrong with the header, in words and with its values, for the person who asks why it is refused.
    #[must_use]
    pub fn explanation(&self) -> String {
        match self {
            HeaderRuleViolation::NegativeTarget { bits } => {
                format!("its difficulty {bits:#010x} stands for a negative target")
            }
            HeaderRuleViolation::ZeroTarget { bits } => {
                format!("its difficulty {bits:#010x} stands for a target of zero")
            }
            HeaderRuleViolation::OverflowingTarget { bits } => {
                format!("its difficulty {bits:#010x} stands for a target of more than 256 bits")
            }
            HeaderRuleViolation::TargetAboveLimit { bits } => {
                format!("its difficulty {bits:#010x} is lower than this network allows")
            }
            HeaderRuleViolation::HashAboveTarget { block_hash, bits } => format!(
                "its hash {block_hash} is above the target of its difficulty {bits:#010x}: the work was \
                 not done"
            ),
            HeaderRuleViolation::UnexpectedBits {
                height,
                bits,
                expected_bits,
            } => format!(
                "its difficulty is {bits:#010x}, and {expected_bits:#010x} is expected at height {height}"
            ),
            HeaderRuleViolation::TimeNotAfterMedianTimePast {
                time,
                median_time_past,
                ..
            } => format!(
                "its time {time} is not after {median_time_past}, the median of the 11 blocks before it"
            ),
            HeaderRuleViolation::TimewarpAtPeriodStart {
                time, parent_time, ..
            } => format!(
                "it starts a period of difficulty, and its time {time} is more than 600 seconds before \
                 {parent_time}, that of the block before it"
            ),
            HeaderRuleViolation::TimeTooFarAhead { time, current_time } => format!(
                "its time {time} is more than two hours after the clock, {current_time}: it may be good \
                 later"
            ),
            HeaderRuleViolation::VersionBelow2AfterBip34 { height, version } => {
                version_explanation(*version, 2, *height)
            }
            HeaderRuleViolation::VersionBelow3AfterBip66 { height, version } => {
                version_explanation(*version, 3, *height)
            }
            HeaderRuleViolation::VersionBelow4AfterBip65 { height, version } => {
                version_explanation(*version, 4, *height)
            }
        }
    }

    /// Whether the verdict holds for good; `false` only for a header too far ahead of
    /// the clock, which may become valid later and must not be cached as invalid.
    #[must_use]
    pub const fn is_deterministic(&self) -> bool {
        self.rule().deterministic
    }
}

/// Why `version` is refused at `height`, where `minimum` is asked for.
fn version_explanation(version: i32, minimum: i32, height: BlockHeight) -> String {
    format!("its version is {version}, and {minimum} at least is expected at height {height}")
}

impl fmt::Display for HeaderRuleViolation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} ({}): {}",
            self.rule().identifier,
            self.reject_reason(),
            self.explanation()
        )
    }
}

impl Error for HeaderRuleViolation {}

/// The context given cannot answer a rule: the header, or the block, is neither valid nor invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextError {
    /// The ancestry does not hold the header at this height.
    MissingAncestor {
        /// The height asked for.
        height: BlockHeight,
    },
    /// The parent is at `u32::MAX`: no height is left for the header.
    HeightOverflow {
        /// The parent's height.
        parent_height: BlockHeight,
    },
    /// The retarget product needs more than 256 bits. A base target at most the
    /// network's limit never does (`derived_the_largest_retarget_product_fits_in_256_bits`),
    /// so the ancestry holds a header no valid chain holds.
    RetargetOverflow {
        /// The `nBits` the retarget started from.
        base_bits: u32,
    },
    /// The median time past of the block before is not given, and the lock times of this height are
    /// judged by it (BIP113).
    MissingParentMedianTime {
        /// The height of the block judged.
        height: BlockHeight,
    },
}

impl fmt::Display for ContextError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContextError::MissingAncestor { height } => {
                write!(formatter, "the ancestry holds no header at height {height}")
            }
            ContextError::HeightOverflow { parent_height } => {
                write!(formatter, "no height follows the parent's, {parent_height}")
            }
            ContextError::RetargetOverflow { base_bits } => write!(
                formatter,
                "the retarget from bits {base_bits:#010x} needs more than 256 bits"
            ),
            ContextError::MissingParentMedianTime { height } => write!(
                formatter,
                "the median time past of the block before height {height} is not given"
            ),
        }
    }
}

impl Error for ContextError {}

/// Why [`crate::check_header`] did not accept a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderCheckError {
    /// The header breaks a rule: it is invalid (or, for `time-too-new`, not yet valid).
    Invalid(HeaderRuleViolation),
    /// The context cannot answer: no verdict on the header.
    Context(ContextError),
}

impl HeaderCheckError {
    /// The reason nodes give when they refuse the header; `None` when the context could not answer, which says
    /// nothing about the header.
    #[must_use]
    pub fn reject_reason(&self) -> Option<String> {
        match self {
            HeaderCheckError::Invalid(violation) => Some(violation.reject_reason()),
            HeaderCheckError::Context(_) => None,
        }
    }

    /// The same in words alone, for a person: what is wrong with the header, or what is missing to judge it. The
    /// message of this error, `to_string`, adds the name of the rule, that a log keeps.
    #[must_use]
    pub fn explanation(&self) -> String {
        match self {
            HeaderCheckError::Invalid(violation) => violation.explanation(),
            HeaderCheckError::Context(context_error) => context_error.to_string(),
        }
    }
}

impl From<HeaderRuleViolation> for HeaderCheckError {
    fn from(violation: HeaderRuleViolation) -> Self {
        HeaderCheckError::Invalid(violation)
    }
}

impl From<ContextError> for HeaderCheckError {
    fn from(context_error: ContextError) -> Self {
        HeaderCheckError::Context(context_error)
    }
}

impl fmt::Display for HeaderCheckError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeaderCheckError::Invalid(violation) => {
                write!(formatter, "invalid header: {violation}")
            }
            HeaderCheckError::Context(context_error) => {
                write!(formatter, "no verdict: {context_error}")
            }
        }
    }
}

impl Error for HeaderCheckError {}
