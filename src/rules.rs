// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The list of the header rules: for each, its stable identifier, the reason a node gives when
//! it refuses, whether the verdict depends only on the chain, and the BIP it comes from.
//!
//! The list is in the order nodes evaluate them, the proof of work first. A header breaking
//! several rules is refused by the first one in this order.

/// Whether a refused header is refused for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The header is invalid for good.
    Permanent,
    /// The header may become valid later: do not remember it as invalid.
    UntilLater,
}

/// One header rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct HeaderRule {
    /// Stable identifier, `CONSENSUS-HEADER-NNN`.
    pub identifier: &'static str,
    /// What the rule requires, in one sentence.
    pub statement: &'static str,
    /// The reason nodes give. `bad-version` is followed by the version in hexadecimal,
    /// `bad-version(0x00000001)`: the violation gives the full string.
    pub reject_reason: &'static str,
    /// Whether the refusal is for good.
    pub refusal: Refusal,
    /// Whether the verdict depends only on the chain. `false` for the one rule that reads the
    /// node's clock.
    pub deterministic: bool,
    /// The BIP that brought the rule or changed it, for the rules that came after the first
    /// software.
    pub bip: Option<u16>,
}

/// CONSENSUS-HEADER-001: the compact target is not negative.
pub const TARGET_NOT_NEGATIVE: HeaderRule = HeaderRule {
    identifier: "CONSENSUS-HEADER-001",
    statement: "The header's nBits does not set the sign bit on a non-zero mantissa.",
    reject_reason: "high-hash",
    refusal: Refusal::Permanent,
    deterministic: true,
    bip: None,
};

/// CONSENSUS-HEADER-002: the compact target is not zero.
pub const TARGET_NOT_ZERO: HeaderRule = HeaderRule {
    identifier: "CONSENSUS-HEADER-002",
    statement: "The target the header's nBits encodes is not zero.",
    reject_reason: "high-hash",
    refusal: Refusal::Permanent,
    deterministic: true,
    bip: None,
};

/// CONSENSUS-HEADER-003: the compact target fits in 256 bits.
pub const TARGET_NOT_OVERFLOWING: HeaderRule = HeaderRule {
    identifier: "CONSENSUS-HEADER-003",
    statement: "The target the header's nBits encodes fits in 256 bits.",
    reject_reason: "high-hash",
    refusal: Refusal::Permanent,
    deterministic: true,
    bip: None,
};

/// CONSENSUS-HEADER-004: the target is at most the network's limit.
pub const TARGET_WITHIN_LIMIT: HeaderRule = HeaderRule {
    identifier: "CONSENSUS-HEADER-004",
    statement: "The header's target is at most the network's proof-of-work limit.",
    reject_reason: "high-hash",
    refusal: Refusal::Permanent,
    deterministic: true,
    bip: None,
};

/// CONSENSUS-HEADER-005: the header's hash meets its target.
pub const HASH_MEETS_TARGET: HeaderRule = HeaderRule {
    identifier: "CONSENSUS-HEADER-005",
    statement: "The header's hash, read as a little-endian number, is at most its target.",
    reject_reason: "high-hash",
    refusal: Refusal::Permanent,
    deterministic: true,
    bip: None,
};

/// CONSENSUS-HEADER-006: nBits is the expected difficulty.
pub const EXPECTED_BITS: HeaderRule = HeaderRule {
    identifier: "CONSENSUS-HEADER-006",
    statement: "The header's nBits is the one the difficulty rules expect at its height.",
    reject_reason: "bad-diffbits",
    refusal: Refusal::Permanent,
    deterministic: true,
    bip: Some(94),
};

/// CONSENSUS-HEADER-007: the time is after the median time past.
pub const TIME_AFTER_MEDIAN_TIME_PAST: HeaderRule = HeaderRule {
    identifier: "CONSENSUS-HEADER-007",
    statement: "The header's time is strictly after the median time of its 11 previous blocks.",
    reject_reason: "time-too-old",
    refusal: Refusal::Permanent,
    deterministic: true,
    bip: None,
};

/// CONSENSUS-HEADER-008: BIP94, no timewarp at a period's first block.
pub const NO_TIMEWARP_AT_PERIOD_START: HeaderRule = HeaderRule {
    identifier: "CONSENSUS-HEADER-008",
    statement: "With BIP94, a period's first header is at most 600 seconds before its parent.",
    reject_reason: "time-timewarp-attack",
    refusal: Refusal::Permanent,
    deterministic: true,
    bip: Some(94),
};

/// CONSENSUS-HEADER-009: the time is at most two hours ahead of the node's clock.
pub const TIME_NOT_TOO_FAR_AHEAD: HeaderRule = HeaderRule {
    identifier: "CONSENSUS-HEADER-009",
    statement: "The header's time is at most two hours after the node's clock.",
    reject_reason: "time-too-new",
    refusal: Refusal::UntilLater,
    deterministic: false,
    bip: None,
};

/// CONSENSUS-HEADER-010: version 2 or more once BIP34 is buried.
pub const VERSION_AT_LEAST_2_AFTER_BIP34: HeaderRule = HeaderRule {
    identifier: "CONSENSUS-HEADER-010",
    statement: "From the BIP34 height on, the header's version is at least 2.",
    reject_reason: "bad-version",
    refusal: Refusal::Permanent,
    deterministic: true,
    bip: Some(34),
};

/// CONSENSUS-HEADER-011: version 3 or more once BIP66 is buried.
pub const VERSION_AT_LEAST_3_AFTER_BIP66: HeaderRule = HeaderRule {
    identifier: "CONSENSUS-HEADER-011",
    statement: "From the BIP66 height on, the header's version is at least 3.",
    reject_reason: "bad-version",
    refusal: Refusal::Permanent,
    deterministic: true,
    bip: Some(66),
};

/// CONSENSUS-HEADER-012: version 4 or more once BIP65 is buried.
pub const VERSION_AT_LEAST_4_AFTER_BIP65: HeaderRule = HeaderRule {
    identifier: "CONSENSUS-HEADER-012",
    statement: "From the BIP65 height on, the header's version is at least 4.",
    reject_reason: "bad-version",
    refusal: Refusal::Permanent,
    deterministic: true,
    bip: Some(65),
};

/// Every header rule, in the order nodes evaluate them.
pub const HEADER_RULES: [&HeaderRule; 12] = [
    &TARGET_NOT_NEGATIVE,
    &TARGET_NOT_ZERO,
    &TARGET_NOT_OVERFLOWING,
    &TARGET_WITHIN_LIMIT,
    &HASH_MEETS_TARGET,
    &EXPECTED_BITS,
    &TIME_AFTER_MEDIAN_TIME_PAST,
    &NO_TIMEWARP_AT_PERIOD_START,
    &TIME_NOT_TOO_FAR_AHEAD,
    &VERSION_AT_LEAST_2_AFTER_BIP34,
    &VERSION_AT_LEAST_3_AFTER_BIP66,
    &VERSION_AT_LEAST_4_AFTER_BIP65,
];

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{HEADER_RULES, Refusal, TIME_NOT_TOO_FAR_AHEAD};

    #[test]
    fn passing_identifiers_are_numbered_in_order_of_evaluation() {
        for (position, rule) in HEADER_RULES.iter().enumerate() {
            assert_eq!(
                rule.identifier,
                format!("CONSENSUS-HEADER-{:03}", position + 1)
            );
        }
    }

    #[test]
    fn breaking_no_identifier_is_given_twice() {
        let identifiers: HashSet<&str> = HEADER_RULES.iter().map(|rule| rule.identifier).collect();
        assert_eq!(identifiers.len(), HEADER_RULES.len());
    }

    #[test]
    fn neutral_only_the_clock_rule_is_non_deterministic() {
        for rule in HEADER_RULES {
            let reads_the_clock = rule.identifier == TIME_NOT_TOO_FAR_AHEAD.identifier;
            assert_eq!(rule.deterministic, !reads_the_clock, "{}", rule.identifier);
        }
    }

    #[test]
    fn inverse_only_the_non_deterministic_rule_may_become_valid_later() {
        for rule in HEADER_RULES {
            let may_become_valid = rule.refusal == Refusal::UntilLater;
            assert_eq!(may_become_valid, !rule.deterministic, "{}", rule.identifier);
        }
    }

    /// The rules that came by a BIP name it; the others are as old as the network.
    #[test]
    fn derived_the_bips_named_are_those_of_the_rules() {
        let bips: Vec<Option<u16>> = HEADER_RULES.iter().map(|rule| rule.bip).collect();
        assert_eq!(bips[5], Some(94));
        assert_eq!(bips[7], Some(94));
        assert_eq!(&bips[9..], &[Some(34), Some(66), Some(65)]);
        assert_eq!(bips.iter().flatten().count(), 5);
    }
}
