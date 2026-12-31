// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! BIP30: no transaction may have the identifier of an earlier one whose coins are not all spent.
//!
//! The rule costs a lookup for each output of each block. BIP34 makes it useless for a while: a
//! coinbase that starts with its height is unique, and so is all that descends from it. It is
//! useless until the first height that an old coinbase, from before BIP34, happens to start with.

use std::ops::Range;

use bitcoin2050_primitives::BlockHash;

use crate::chain_parameters::pinned_block_hash;
use crate::network::{Network, NetworkParameters};
use crate::units::BlockHeight;

/// The first height that a coinbase from before BIP34 already starts with: from there on, a
/// coinbase could be repeated again.
const FIRST_REPEATABLE_HEIGHT: u32 = 1_983_702;

/// The two blocks of mainnet whose coinbase had the identifier of an earlier one, still unspent:
/// the new coins replaced the old ones. They came before the rule, which makes an exception for
/// them.
const MAINNET_REPEATS: [(u32, BlockHash); 2] = [
    (
        91_842,
        pinned_block_hash("00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec"),
    ),
    (
        91_880,
        pinned_block_hash("00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721"),
    ),
];

/// Whether a block is checked against BIP30.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bip30Check {
    /// None of the coins it creates may exist unspent before it.
    Checked,
    /// BIP34 makes its coinbase unique: nothing to look up.
    Spared,
}

/// Whether a block at `height` of `network` is checked against BIP30.
///
/// Only mainnet and testnet3 spare any block: the other networks enforced BIP34 from their first
/// block, and check BIP30 everywhere.
#[must_use]
pub fn bip30_check(height: BlockHeight, network: &NetworkParameters) -> Bip30Check {
    if spared_heights(network).contains(&height.value()) {
        return Bip30Check::Spared;
    }
    Bip30Check::Checked
}

/// The heights BIP34 protects: from the block after the one that activated it.
///
/// This holds on the chain of the network, where every later block descends from that one. The height
/// is all this rule looks at: a branch that left the chain before that block could repeat a coinbase
/// unseen. Such a branch would need more work than the chain of the network to matter, and comparing
/// work is up to the program that follows the chain.
fn spared_heights(network: &NetworkParameters) -> Range<u32> {
    let has_blocks_from_before_bip34 = matches!(
        network.known_network(),
        Some(Network::Mainnet | Network::Testnet3)
    );
    if !has_blocks_from_before_bip34 {
        return 0..0;
    }
    let first_spared = network.bip34_height().value().saturating_add(1);
    first_spared..FIRST_REPEATABLE_HEIGHT
}

/// True for the two blocks of mainnet whose coinbase replaced unspent coins. The height and the
/// hash must both match.
#[must_use]
pub fn is_bip30_repeat(
    height: BlockHeight,
    block_hash: &BlockHash,
    network: &NetworkParameters,
) -> bool {
    network.known_network() == Some(Network::Mainnet)
        && MAINNET_REPEATS.contains(&(height.value(), *block_hash))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Hash256;

    use super::{Bip30Check, MAINNET_REPEATS, bip30_check, is_bip30_repeat};
    use crate::network::NetworkParameters;
    use crate::units::BlockHeight;

    fn check_at(height: u32, network: &NetworkParameters) -> Bip30Check {
        bip30_check(BlockHeight::new(height), network)
    }

    #[test]
    fn passing_the_two_repeats_are_known_by_height_and_hash() {
        for (height, block_hash) in MAINNET_REPEATS {
            let height = BlockHeight::new(height);
            assert!(is_bip30_repeat(
                height,
                &block_hash,
                &NetworkParameters::MAINNET
            ));
        }
    }

    /// The hash alone is not enough, nor the height alone, nor another network.
    #[test]
    fn breaking_a_repeat_at_another_height_or_on_another_network_is_no_repeat() {
        let [(first_height, first_hash), (second_height, _)] = MAINNET_REPEATS;
        let first_height = BlockHeight::new(first_height);
        let second_height = BlockHeight::new(second_height);
        let ordinary =
            bitcoin2050_primitives::BlockHash::from_hash(Hash256::from_bytes([0x42; 32]));
        let mainnet = &NetworkParameters::MAINNET;

        assert!(!is_bip30_repeat(second_height, &first_hash, mainnet));
        assert!(!is_bip30_repeat(first_height, &ordinary, mainnet));
        for network in [
            NetworkParameters::TESTNET3,
            NetworkParameters::TESTNET4,
            NetworkParameters::REGTEST,
        ] {
            assert!(!is_bip30_repeat(first_height, &first_hash, &network));
        }
    }

    #[test]
    fn neutral_the_networks_born_with_bip34_check_every_block() {
        for network in [
            NetworkParameters::TESTNET4,
            NetworkParameters::SIGNET,
            NetworkParameters::REGTEST,
        ] {
            for height in [0, 1, 2, 500_000, 1_983_702, u32::MAX] {
                assert_eq!(check_at(height, &network), Bip30Check::Checked);
            }
        }
    }

    /// Checked up to the block that activates BIP34, and again from the first height that an old
    /// coinbase starts with.
    #[test]
    fn derived_the_check_stops_after_bip34_and_starts_again() {
        for (network, activation_height) in [
            (NetworkParameters::MAINNET, 227_931),
            (NetworkParameters::TESTNET3, 21_111),
        ] {
            assert_eq!(check_at(1, &network), Bip30Check::Checked);
            assert_eq!(check_at(activation_height, &network), Bip30Check::Checked);
            assert_eq!(
                check_at(activation_height + 1, &network),
                Bip30Check::Spared
            );
            assert_eq!(check_at(1_983_701, &network), Bip30Check::Spared);
            assert_eq!(check_at(1_983_702, &network), Bip30Check::Checked);
        }
    }

    /// Every height past the end of the protection, against the rule written another way: a block is
    /// spared when its parent has the block that activated BIP34 among its ancestors, itself
    /// included, and when it comes before the limit.
    #[test]
    fn derived_every_height_is_checked_where_the_rule_read_from_its_parent_says() {
        for (network, activation_height) in [
            (NetworkParameters::MAINNET, Some(227_931)),
            (NetworkParameters::TESTNET3, Some(21_111)),
            (NetworkParameters::TESTNET4, None),
            (NetworkParameters::SIGNET, None),
            (NetworkParameters::REGTEST, None),
        ] {
            for height in 0..2_050_000_u32 {
                let parent_descends_from_activation = height
                    .checked_sub(1)
                    .zip(activation_height)
                    .is_some_and(|(parent, activation)| parent >= activation);
                let is_spared = parent_descends_from_activation && height < 1_983_702;
                let expected = if is_spared {
                    Bip30Check::Spared
                } else {
                    Bip30Check::Checked
                };
                assert_eq!(check_at(height, &network), expected, "{height}");
            }
        }
    }
}
