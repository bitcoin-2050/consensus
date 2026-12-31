// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The minimum versions once BIP34, BIP66 and BIP65 are buried (CONSENSUS-HEADER-010 to
//! 012, `bad-version(0x%08x)`).
//!
//! A deployment is active for a header at height `h` when `h` is at least its height. The
//! version is signed: a version with its top bit set is negative, so below every minimum.

use bitcoin2050_primitives::BlockHeader;

use crate::header::error::HeaderRuleViolation;
use crate::network::NetworkParameters;
use crate::units::BlockHeight;

/// The lowest version once BIP34 (height in coinbase) is active.
pub const BIP34_MINIMUM_VERSION: i32 = 2;

/// The lowest version once BIP66 (strict DER signatures) is active.
pub const BIP66_MINIMUM_VERSION: i32 = 3;

/// The lowest version once BIP65 (`OP_CHECKLOCKTIMEVERIFY`) is active.
pub const BIP65_MINIMUM_VERSION: i32 = 4;

/// Checks the header's version against the deployments active at `height`: BIP34, then BIP66,
/// then BIP65. A version that is too old for several is refused by the first.
///
/// # Errors
///
/// [`HeaderRuleViolation::VersionBelow2AfterBip34`], `VersionBelow3AfterBip66` or
/// `VersionBelow4AfterBip65`.
pub fn check_minimum_version(
    header: &BlockHeader,
    height: BlockHeight,
    network: &NetworkParameters,
) -> Result<(), HeaderRuleViolation> {
    let version = header.version;
    if version < BIP34_MINIMUM_VERSION && height >= network.bip34_height() {
        return Err(HeaderRuleViolation::VersionBelow2AfterBip34 { height, version });
    }
    if version < BIP66_MINIMUM_VERSION && height >= network.bip66_height() {
        return Err(HeaderRuleViolation::VersionBelow3AfterBip66 { height, version });
    }
    if version < BIP65_MINIMUM_VERSION && height >= network.bip65_height() {
        return Err(HeaderRuleViolation::VersionBelow4AfterBip65 { height, version });
    }
    Ok(())
}
