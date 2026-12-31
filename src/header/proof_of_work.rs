// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Proof of work, the context-free header rules CONSENSUS-HEADER-001 to 005: the target
//! `nBits` encodes must be usable and within the network's limit, and the header's
//! hash must meet it.
//!
//! Nodes give the reason `high-hash` for every one of these five rules.

use bitcoin2050_primitives::{BlockHash, BlockHeader};

use crate::compact::decode_compact;
use crate::header::error::HeaderRuleViolation;
use crate::network::NetworkParameters;
use crate::uint256::U256;

/// The target `bits` encodes: the number that the hash of a header must not pass. Refused in the order nodes evaluate the
/// rules: negative, zero, larger than 256 bits, above the limit of the network.
///
/// For a chain or a puzzle of your own, take a target below that limit, and compare with [`check_proof_of_work_of_hash`]:
/// it needs a hash and `bits`, and no header.
///
/// # Errors
///
/// The [`HeaderRuleViolation`] of the first rule broken.
pub fn derive_target(bits: u32, network: &NetworkParameters) -> Result<U256, HeaderRuleViolation> {
    let decoded = decode_compact(bits);
    if decoded.is_negative {
        return Err(HeaderRuleViolation::NegativeTarget { bits });
    }
    if decoded.value.is_zero() {
        return Err(HeaderRuleViolation::ZeroTarget { bits });
    }
    if decoded.is_overflowing {
        return Err(HeaderRuleViolation::OverflowingTarget { bits });
    }
    if decoded.value > network.proof_of_work_limit() {
        return Err(HeaderRuleViolation::TargetAboveLimit { bits });
    }
    Ok(decoded.value)
}

/// Checks the proof of work of `header` (CONSENSUS-HEADER-001 to 005). It
/// reads nothing but the header and the network.
///
/// # Errors
///
/// The [`HeaderRuleViolation`] of the first rule broken.
pub fn check_proof_of_work(
    header: &BlockHeader,
    network: &NetworkParameters,
) -> Result<(), HeaderRuleViolation> {
    check_proof_of_work_of_hash(header.block_hash(), header.bits, network)
}

/// The same check for a header whose hash the caller already holds: the caller vouches that `block_hash` is the hash
/// of the header carrying `bits`.
///
/// # Errors
///
/// The [`HeaderRuleViolation`] of the first rule broken.
pub fn check_proof_of_work_of_hash(
    block_hash: BlockHash,
    bits: u32,
    network: &NetworkParameters,
) -> Result<(), HeaderRuleViolation> {
    let target = derive_target(bits, network)?;
    // The hash is a little-endian number.
    let hash_as_number = U256::from_little_endian_bytes(*block_hash.as_hash().as_bytes());
    if hash_as_number > target {
        return Err(HeaderRuleViolation::HashAboveTarget { block_hash, bits });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::derive_target;
    use crate::compact::decode_compact;
    use crate::drawn_cases::from_the_same_seed;
    use crate::header::error::HeaderRuleViolation;
    use crate::network::{Network, NetworkParameters};
    use crate::uint256::U256;

    #[test]
    fn passing_the_limit_bits_give_a_target_within_the_limit() {
        let target = derive_target(0x1d00_ffff, &NetworkParameters::MAINNET).unwrap();
        assert!(target <= NetworkParameters::MAINNET.proof_of_work_limit());
    }

    #[test]
    fn breaking_a_negative_and_overflowing_target_is_refused_as_negative_first() {
        // Negative and overflowing at once: the sign comes first.
        let bits = 0xff92_3456;
        assert_eq!(
            derive_target(bits, &NetworkParameters::MAINNET),
            Err(HeaderRuleViolation::NegativeTarget { bits })
        );
    }

    #[test]
    fn breaking_an_overflow_that_truncates_to_zero_is_refused_as_zero_first() {
        // The mantissa lands wholly past 256 bits: zero, and overflowing; the zero
        // is tested first.
        let bits = 0x2501_0000;
        assert_eq!(
            derive_target(bits, &NetworkParameters::MAINNET),
            Err(HeaderRuleViolation::ZeroTarget { bits })
        );
    }

    #[test]
    fn neutral_the_regtest_limit_accepts_what_mainnet_refuses() {
        let bits = 0x207f_ffff;
        assert_eq!(
            derive_target(bits, &NetworkParameters::MAINNET),
            Err(HeaderRuleViolation::TargetAboveLimit { bits })
        );
        assert!(derive_target(bits, &NetworkParameters::REGTEST).is_ok());
    }

    #[test]
    fn inverse_one_step_below_the_limit_passes_and_one_step_above_fails() {
        // 0x1d00ffff rounds the limit down; 0x1d010000 is one mantissa step above it.
        assert!(derive_target(0x1d00_ffff, &NetworkParameters::MAINNET).is_ok());
        assert_eq!(
            derive_target(0x1d01_0000, &NetworkParameters::MAINNET),
            Err(HeaderRuleViolation::TargetAboveLimit { bits: 0x1d01_0000 })
        );
    }

    /// No compact value equals a network's limit: each limit ends with a non-zero byte
    /// below its top three, and a compact value has only zeros there. So `>` and `>=`
    /// against the limit are the same function for every `nBits`.
    #[test]
    fn derived_no_network_limit_is_a_compact_value() {
        for network in [
            Network::Mainnet,
            Network::Testnet3,
            Network::Testnet4,
            Network::Regtest,
        ] {
            let limit = NetworkParameters::for_network(network).proof_of_work_limit();
            assert!(limit.significant_byte_count() > 3, "{network:?}");
            assert_ne!(limit.byte_at_position(0), 0, "{network:?}");
        }
    }

    /// Signet is the exception: its limit is a compact value, the one of its genesis block. The limit
    /// itself is allowed, and one step above it is not.
    #[test]
    fn inverse_the_limit_of_signet_is_met_exactly_and_allowed() {
        let signet = NetworkParameters::SIGNET;
        let limit_bits = 0x1e03_77ae;
        let one_step_above = limit_bits + 1;

        assert_eq!(
            derive_target(limit_bits, &signet),
            Ok(signet.proof_of_work_limit())
        );
        assert_eq!(
            derive_target(one_step_above, &signet),
            Err(HeaderRuleViolation::TargetAboveLimit {
                bits: one_step_above
            })
        );
    }

    proptest! {
        #![proptest_config(from_the_same_seed())]

        #[test]
        fn derived_a_compact_value_has_zeros_below_its_top_three_bytes(bits in any::<u32>()) {
            let value = decode_compact(bits).value;
            let low_byte_count = value.significant_byte_count().saturating_sub(3);
            for position in 0..low_byte_count {
                prop_assert_eq!(value.byte_at_position(position), 0);
            }
        }
    }

    #[test]
    fn derived_the_smallest_target_is_one() {
        assert_eq!(
            derive_target(0x0100_0001, &NetworkParameters::MAINNET),
            Err(HeaderRuleViolation::ZeroTarget { bits: 0x0100_0001 })
        );
        assert_eq!(
            derive_target(0x0101_0000, &NetworkParameters::MAINNET),
            Ok(U256::from_u64(1))
        );
    }
}
