// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The block subsidy: the new coins a coinbase may claim at a height, on top of the fees.

use crate::network::NetworkParameters;
use crate::units::BlockHeight;

/// The subsidy of the first halving period on every network but one's own, 50 bitcoins (`50 * COIN`).
pub const INITIAL_BLOCK_SUBSIDY_SATS: u64 = 5_000_000_000;

/// From this many halvings on, the subsidy is zero (`if (halvings >= 64) return 0;`).
pub const HALVINGS_TO_ZERO_SUBSIDY: u32 = 64;

/// The subsidy of the block at `height` on `network`, in satoshis.
#[must_use]
pub fn block_subsidy_sats(height: BlockHeight, network: &NetworkParameters) -> u64 {
    let halvings = height.value() / network.subsidy_halving_interval_blocks();
    if halvings >= HALVINGS_TO_ZERO_SUBSIDY {
        return 0;
    }
    network.first_subsidy_sats() >> halvings
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAST_HEIGHT_BEFORE_FIRST_HALVING: u32 = 209_999;

    #[test]
    fn passing_mainnet_subsidy_is_fifty_bitcoins_then_halves_at_210000() {
        let mainnet = &NetworkParameters::MAINNET;

        assert_eq!(
            block_subsidy_sats(BlockHeight::GENESIS, mainnet),
            5_000_000_000
        );
        assert_eq!(
            block_subsidy_sats(BlockHeight::new(LAST_HEIGHT_BEFORE_FIRST_HALVING), mainnet),
            5_000_000_000
        );
        assert_eq!(
            block_subsidy_sats(BlockHeight::new(210_000), mainnet),
            2_500_000_000
        );
        assert_eq!(
            block_subsidy_sats(BlockHeight::new(840_000), mainnet),
            312_500_000
        );
    }

    #[test]
    fn breaking_subsidy_is_zero_from_the_64th_halving_without_an_undefined_shift() {
        let mainnet = &NetworkParameters::MAINNET;
        let first_zero_height = 64 * 210_000;

        assert_eq!(
            block_subsidy_sats(BlockHeight::new(first_zero_height), mainnet),
            0
        );
        assert_eq!(block_subsidy_sats(BlockHeight::new(u32::MAX), mainnet), 0);
        assert_eq!(
            block_subsidy_sats(BlockHeight::new(first_zero_height - 1), mainnet),
            5_000_000_000 >> 63
        );
    }

    #[test]
    fn neutral_public_networks_share_the_same_schedule() {
        for height in [0, 1, 209_999, 210_000, 420_000, 13_440_000] {
            let block_height = BlockHeight::new(height);
            let mainnet_subsidy = block_subsidy_sats(block_height, &NetworkParameters::MAINNET);

            assert_eq!(
                block_subsidy_sats(block_height, &NetworkParameters::TESTNET3),
                mainnet_subsidy
            );
            assert_eq!(
                block_subsidy_sats(block_height, &NetworkParameters::TESTNET4),
                mainnet_subsidy
            );
        }
    }

    #[test]
    fn inverse_regtest_halves_every_150_blocks() {
        let regtest = &NetworkParameters::REGTEST;

        assert_eq!(
            block_subsidy_sats(BlockHeight::new(149), regtest),
            5_000_000_000
        );
        assert_eq!(
            block_subsidy_sats(BlockHeight::new(150), regtest),
            2_500_000_000
        );
        assert_eq!(
            block_subsidy_sats(BlockHeight::new(299), regtest),
            2_500_000_000
        );
        assert_eq!(
            block_subsidy_sats(BlockHeight::new(300), regtest),
            1_250_000_000
        );
    }

    #[test]
    fn derived_total_issuance_stays_below_twenty_one_million_bitcoins() {
        let mainnet = &NetworkParameters::MAINNET;
        let interval = mainnet.subsidy_halving_interval_blocks().get();
        let mut total_sats: u64 = 0;
        for halving in 0..HALVINGS_TO_ZERO_SUBSIDY {
            let period_start = BlockHeight::new(halving * interval);
            total_sats += block_subsidy_sats(period_start, mainnet) * u64::from(interval);
        }
        let twenty_one_million_bitcoins_sats = 2_100_000_000_000_000;

        assert!(total_sats < twenty_one_million_bitcoins_sats);
        assert_eq!(total_sats, 2_099_999_997_690_000);
    }
}
