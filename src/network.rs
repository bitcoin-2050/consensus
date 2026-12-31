// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The consensus parameters the header rules read, for each network.
//!
//! The fields are private: a network is one of these constants, whose tests below check what must hold between their
//! values, or a chain of one's own, whose rules are checked as they are given ([`crate::OwnRules`]).

use std::num::NonZeroU32;

use crate::compact::encode_compact;
use crate::own_rules::CheckedRules;
use crate::subsidy::INITIAL_BLOCK_SUBSIDY_SATS;
use crate::tuned_regtest::RegtestTuning;
use crate::uint256::U256;
use crate::units::BlockHeight;

/// A network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    /// The main network.
    Mainnet,
    /// Testnet3, kept for its difficulty rules without BIP94.
    Testnet3,
    /// Testnet4 (BIP94).
    Testnet4,
    /// The default signet (BIP325): blocks signed by a known challenge.
    Signet,
    /// A local test network.
    Regtest,
    /// A chain of one's own, by its rules ([`NetworkParameters::of_own_rules`]).
    Own(&'static NetworkParameters),
}

/// Whether a block may fall back to the minimum difficulty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MinimumDifficultyBlocks {
    /// Every block carries the network's difficulty.
    Forbidden,
    /// A block more than twice the target spacing after its parent, off a period's
    /// first block, carries the minimum difficulty (the 20-minute rule, BIP94 rule 1).
    AllowedAfterTwiceTheSpacing,
}

/// Whether BIP94's two header rules apply: the retarget reads the period's first block, and a
/// period's first block may not go back in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bip94 {
    /// The retarget reads the period's last block; no timewarp rule.
    NotEnforced,
    /// BIP94 rules 2 and 3.
    Enforced,
}

/// Whether the difficulty is ever adjusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Retargeting {
    /// The target moves at each period's first block.
    Enabled,
    /// The target never moves (regtest).
    Disabled,
}

/// The consensus parameters of one network that the header rules read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NetworkParameters {
    /// Which of the known networks; `None` for a chain of one's own, which its rules alone name.
    known_network: Option<Network>,
    proof_of_work_limit: U256,
    target_spacing_seconds: NonZeroU32,
    target_timespan_seconds: NonZeroU32,
    difficulty_adjustment_interval_blocks: NonZeroU32,
    minimum_difficulty_blocks: MinimumDifficultyBlocks,
    bip94: Bip94,
    retargeting: Retargeting,
    bip34_height: BlockHeight,
    bip66_height: BlockHeight,
    bip65_height: BlockHeight,
    first_subsidy_sats: u64,
    subsidy_halving_interval_blocks: NonZeroU32,
    csv_height: BlockHeight,
    segwit_height: BlockHeight,
}

/// `value` as a non-zero number, for the constants of this module. A zero would give
/// one, which `derived_each_interval_is_the_timespan_over_the_spacing` refuses.
const fn non_zero(value: u32) -> NonZeroU32 {
    match NonZeroU32::new(value) {
        Some(non_zero_value) => non_zero_value,
        None => NonZeroU32::MIN,
    }
}

/// `00000000ffff…ff`: the proof-of-work limit of mainnet, testnet3 and testnet4.
const PROOF_OF_WORK_LIMIT_OF_PUBLIC_NETWORKS: U256 = U256::from_big_endian_bytes([
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
]);

/// `00000377ae00…00`: the proof-of-work limit of signet.
const PROOF_OF_WORK_LIMIT_OF_SIGNET: U256 = U256::from_big_endian_bytes([
    0x00, 0x00, 0x03, 0x77, 0xae, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

/// `7fffff…ff`: the proof-of-work limit of regtest.
const PROOF_OF_WORK_LIMIT_OF_REGTEST: U256 = U256::from_big_endian_bytes([
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
]);

/// Ten minutes between blocks, on every network.
const TARGET_SPACING_SECONDS: NonZeroU32 = non_zero(10 * 60);

/// Two weeks per difficulty period.
const TWO_WEEKS_SECONDS: NonZeroU32 = non_zero(14 * 24 * 60 * 60);

/// Blocks per difficulty period on the public networks: two weeks over ten minutes.
const TWO_WEEKS_OF_BLOCKS: NonZeroU32 = non_zero(2016);

/// Regtest's period: one day.
const ONE_DAY_SECONDS: NonZeroU32 = non_zero(24 * 60 * 60);

/// Blocks per day at ten minutes each: regtest's period in blocks.
const ONE_DAY_OF_BLOCKS: NonZeroU32 = non_zero(144);

/// Blocks between two halvings of the subsidy on the public networks.
const PUBLIC_SUBSIDY_HALVING_INTERVAL_BLOCKS: NonZeroU32 = non_zero(210_000);

/// Blocks between two halvings on regtest.
const REGTEST_SUBSIDY_HALVING_INTERVAL_BLOCKS: NonZeroU32 = non_zero(150);

impl NetworkParameters {
    /// Mainnet.
    pub const MAINNET: NetworkParameters = NetworkParameters {
        known_network: Some(Network::Mainnet),
        proof_of_work_limit: PROOF_OF_WORK_LIMIT_OF_PUBLIC_NETWORKS,
        target_spacing_seconds: TARGET_SPACING_SECONDS,
        target_timespan_seconds: TWO_WEEKS_SECONDS,
        difficulty_adjustment_interval_blocks: TWO_WEEKS_OF_BLOCKS,
        minimum_difficulty_blocks: MinimumDifficultyBlocks::Forbidden,
        bip94: Bip94::NotEnforced,
        retargeting: Retargeting::Enabled,
        bip34_height: BlockHeight::new(227_931),
        bip66_height: BlockHeight::new(363_725),
        bip65_height: BlockHeight::new(388_381),
        first_subsidy_sats: INITIAL_BLOCK_SUBSIDY_SATS,
        subsidy_halving_interval_blocks: PUBLIC_SUBSIDY_HALVING_INTERVAL_BLOCKS,
        csv_height: BlockHeight::new(419_328),
        segwit_height: BlockHeight::new(481_824),
    };

    /// Testnet3.
    pub const TESTNET3: NetworkParameters = NetworkParameters {
        known_network: Some(Network::Testnet3),
        proof_of_work_limit: PROOF_OF_WORK_LIMIT_OF_PUBLIC_NETWORKS,
        target_spacing_seconds: TARGET_SPACING_SECONDS,
        target_timespan_seconds: TWO_WEEKS_SECONDS,
        difficulty_adjustment_interval_blocks: TWO_WEEKS_OF_BLOCKS,
        minimum_difficulty_blocks: MinimumDifficultyBlocks::AllowedAfterTwiceTheSpacing,
        bip94: Bip94::NotEnforced,
        retargeting: Retargeting::Enabled,
        bip34_height: BlockHeight::new(21_111),
        bip66_height: BlockHeight::new(330_776),
        bip65_height: BlockHeight::new(581_885),
        first_subsidy_sats: INITIAL_BLOCK_SUBSIDY_SATS,
        subsidy_halving_interval_blocks: PUBLIC_SUBSIDY_HALVING_INTERVAL_BLOCKS,
        csv_height: BlockHeight::new(770_112),
        segwit_height: BlockHeight::new(834_624),
    };

    /// Testnet4 (BIP94): every soft fork from block 1.
    pub const TESTNET4: NetworkParameters = NetworkParameters {
        known_network: Some(Network::Testnet4),
        proof_of_work_limit: PROOF_OF_WORK_LIMIT_OF_PUBLIC_NETWORKS,
        target_spacing_seconds: TARGET_SPACING_SECONDS,
        target_timespan_seconds: TWO_WEEKS_SECONDS,
        difficulty_adjustment_interval_blocks: TWO_WEEKS_OF_BLOCKS,
        minimum_difficulty_blocks: MinimumDifficultyBlocks::AllowedAfterTwiceTheSpacing,
        bip94: Bip94::Enforced,
        retargeting: Retargeting::Enabled,
        bip34_height: BlockHeight::new(1),
        bip66_height: BlockHeight::new(1),
        bip65_height: BlockHeight::new(1),
        first_subsidy_sats: INITIAL_BLOCK_SUBSIDY_SATS,
        subsidy_halving_interval_blocks: PUBLIC_SUBSIDY_HALVING_INTERVAL_BLOCKS,
        csv_height: BlockHeight::new(1),
        segwit_height: BlockHeight::new(1),
    };

    /// The default signet (BIP325): every soft fork from block 1, no minimum-difficulty blocks,
    /// no BIP94.
    pub const SIGNET: NetworkParameters = NetworkParameters {
        known_network: Some(Network::Signet),
        proof_of_work_limit: PROOF_OF_WORK_LIMIT_OF_SIGNET,
        target_spacing_seconds: TARGET_SPACING_SECONDS,
        target_timespan_seconds: TWO_WEEKS_SECONDS,
        difficulty_adjustment_interval_blocks: TWO_WEEKS_OF_BLOCKS,
        minimum_difficulty_blocks: MinimumDifficultyBlocks::Forbidden,
        bip94: Bip94::NotEnforced,
        retargeting: Retargeting::Enabled,
        bip34_height: BlockHeight::new(1),
        bip66_height: BlockHeight::new(1),
        bip65_height: BlockHeight::new(1),
        first_subsidy_sats: INITIAL_BLOCK_SUBSIDY_SATS,
        subsidy_halving_interval_blocks: PUBLIC_SUBSIDY_HALVING_INTERVAL_BLOCKS,
        csv_height: BlockHeight::new(1),
        segwit_height: BlockHeight::new(1),
    };

    /// Regtest as it is by default, without BIP94; see [`NetworkParameters::with_bip94`].
    pub const REGTEST: NetworkParameters = NetworkParameters {
        known_network: Some(Network::Regtest),
        proof_of_work_limit: PROOF_OF_WORK_LIMIT_OF_REGTEST,
        target_spacing_seconds: TARGET_SPACING_SECONDS,
        target_timespan_seconds: ONE_DAY_SECONDS,
        difficulty_adjustment_interval_blocks: ONE_DAY_OF_BLOCKS,
        minimum_difficulty_blocks: MinimumDifficultyBlocks::AllowedAfterTwiceTheSpacing,
        bip94: Bip94::NotEnforced,
        retargeting: Retargeting::Disabled,
        bip34_height: BlockHeight::new(1),
        bip66_height: BlockHeight::new(1),
        bip65_height: BlockHeight::new(1),
        first_subsidy_sats: INITIAL_BLOCK_SUBSIDY_SATS,
        subsidy_halving_interval_blocks: REGTEST_SUBSIDY_HALVING_INTERVAL_BLOCKS,
        csv_height: BlockHeight::new(1),
        segwit_height: BlockHeight::new(0),
    };

    /// The parameters of `network`.
    #[must_use]
    pub const fn for_network(network: Network) -> &'static NetworkParameters {
        match network {
            Network::Mainnet => &NetworkParameters::MAINNET,
            Network::Testnet3 => &NetworkParameters::TESTNET3,
            Network::Testnet4 => &NetworkParameters::TESTNET4,
            Network::Signet => &NetworkParameters::SIGNET,
            Network::Regtest => &NetworkParameters::REGTEST,
            Network::Own(parameters) => parameters,
        }
    }

    /// Regtest with BIP94 on or off. The other networks are returned unchanged: they have no
    /// choice.
    #[must_use]
    pub const fn with_bip94(self, bip94: Bip94) -> NetworkParameters {
        match self.known_network {
            Some(Network::Regtest) => NetworkParameters { bip94, ..self },
            Some(_) | None => self,
        }
    }

    /// Regtest under `tuning`. No known network is this one: [`NetworkParameters::network`] gives these
    /// parameters back, so that no reader falls back on the usual regtest.
    #[must_use]
    pub const fn of_tuned_regtest(tuning: &RegtestTuning) -> NetworkParameters {
        NetworkParameters {
            known_network: None,
            bip34_height: tuning.bip34_height,
            bip66_height: tuning.bip66_height,
            bip65_height: tuning.bip65_height,
            csv_height: tuning.csv_height,
            segwit_height: tuning.segwit_height,
            bip94: tuning.bip94,
            ..NetworkParameters::REGTEST
        }
    }

    /// The parameters of a chain of one's own, whose rules are checked.
    pub(crate) fn of_checked_rules(rules: &CheckedRules) -> NetworkParameters {
        NetworkParameters {
            known_network: None,
            proof_of_work_limit: rules.proof_of_work_limit,
            target_spacing_seconds: rules.target_spacing_seconds,
            target_timespan_seconds: rules.target_timespan_seconds,
            difficulty_adjustment_interval_blocks: rules.blocks_per_period,
            first_subsidy_sats: rules.first_subsidy_sats,
            subsidy_halving_interval_blocks: rules.halving_interval_blocks,
            ..NetworkParameters::SIGNET
        }
    }

    /// The network.
    #[must_use]
    pub const fn network(&'static self) -> Network {
        match self.known_network {
            Some(network) => network,
            None => Network::Own(self),
        }
    }

    /// Which of the known networks; `None` for a chain of one's own.
    #[must_use]
    pub const fn known_network(&self) -> Option<Network> {
        self.known_network
    }

    /// The easiest target a block may have.
    #[must_use]
    pub const fn proof_of_work_limit(&self) -> U256 {
        self.proof_of_work_limit
    }

    /// The compact form of the limit: the bits of a minimum-difficulty block.
    #[must_use]
    pub fn proof_of_work_limit_bits(&self) -> u32 {
        encode_compact(self.proof_of_work_limit)
    }

    /// The target time between two blocks.
    #[must_use]
    pub const fn target_spacing_seconds(&self) -> NonZeroU32 {
        self.target_spacing_seconds
    }

    /// The target duration of a difficulty period.
    #[must_use]
    pub const fn target_timespan_seconds(&self) -> NonZeroU32 {
        self.target_timespan_seconds
    }

    /// Blocks per difficulty period (the timespan over the spacing).
    #[must_use]
    pub const fn difficulty_adjustment_interval_blocks(&self) -> NonZeroU32 {
        self.difficulty_adjustment_interval_blocks
    }

    /// The minimum-difficulty rule.
    #[must_use]
    pub const fn minimum_difficulty_blocks(&self) -> MinimumDifficultyBlocks {
        self.minimum_difficulty_blocks
    }

    /// BIP94.
    #[must_use]
    pub const fn bip94(&self) -> Bip94 {
        self.bip94
    }

    /// Whether the difficulty is adjusted.
    #[must_use]
    pub const fn retargeting(&self) -> Retargeting {
        self.retargeting
    }

    /// The new coins of a block before the first halving.
    #[must_use]
    pub const fn first_subsidy_sats(&self) -> u64 {
        self.first_subsidy_sats
    }

    /// Blocks between two halvings of the block subsidy.
    #[must_use]
    pub const fn subsidy_halving_interval_blocks(&self) -> NonZeroU32 {
        self.subsidy_halving_interval_blocks
    }

    /// The first height where BIP34 is buried: blocks there need version 2 or more.
    #[must_use]
    pub const fn bip34_height(&self) -> BlockHeight {
        self.bip34_height
    }

    /// The first height where CSV (BIP68, BIP112, BIP113) is buried: from there, a
    /// transaction's lock time is judged against the median time past of the previous block.
    #[must_use]
    pub const fn csv_height(&self) -> BlockHeight {
        self.csv_height
    }

    /// The first height where segwit (BIP141, BIP143, BIP147) is buried: from there, a block that
    /// carries witnesses commits to them in its coinbase.
    #[must_use]
    pub const fn segwit_height(&self) -> BlockHeight {
        self.segwit_height
    }

    /// The first height where BIP66 is buried: blocks there need version 3 or more.
    #[must_use]
    pub const fn bip66_height(&self) -> BlockHeight {
        self.bip66_height
    }

    /// The first height where BIP65 is buried: blocks there need version 4 or more.
    #[must_use]
    pub const fn bip65_height(&self) -> BlockHeight {
        self.bip65_height
    }
}

#[cfg(test)]
mod tests {
    use super::{Bip94, Network, NetworkParameters, Retargeting};
    use crate::compact::decode_compact;
    use crate::uint256::U256;

    const ALL_NETWORKS: [Network; 4] = [
        Network::Mainnet,
        Network::Testnet3,
        Network::Testnet4,
        Network::Regtest,
    ];

    #[test]
    fn passing_the_public_networks_have_the_minimum_difficulty_bits_of_the_first_block() {
        for network in [Network::Mainnet, Network::Testnet3, Network::Testnet4] {
            assert_eq!(
                NetworkParameters::for_network(network).proof_of_work_limit_bits(),
                0x1d00_ffff
            );
        }
        assert_eq!(
            NetworkParameters::REGTEST.proof_of_work_limit_bits(),
            0x207f_ffff
        );
    }

    #[test]
    fn breaking_bip94_cannot_be_switched_on_a_public_network() {
        let mainnet = NetworkParameters::MAINNET.with_bip94(Bip94::Enforced);
        assert_eq!(mainnet.bip94(), Bip94::NotEnforced);
        let testnet4 = NetworkParameters::TESTNET4.with_bip94(Bip94::NotEnforced);
        assert_eq!(testnet4.bip94(), Bip94::Enforced);
    }

    #[test]
    fn neutral_regtest_with_bip94_changes_only_bip94() {
        let enforced = NetworkParameters::REGTEST.with_bip94(Bip94::Enforced);
        assert_eq!(enforced.bip94(), Bip94::Enforced);
        assert_eq!(
            enforced.with_bip94(Bip94::NotEnforced),
            NetworkParameters::REGTEST
        );
        assert_eq!(enforced.retargeting(), Retargeting::Disabled);
    }

    #[test]
    fn inverse_each_network_finds_its_own_parameters() {
        for network in ALL_NETWORKS {
            assert_eq!(NetworkParameters::for_network(network).network(), network);
        }
    }

    /// The timespan is a multiple of the spacing, and the interval is their quotient.
    #[test]
    fn derived_each_interval_is_the_timespan_over_the_spacing() {
        for network in ALL_NETWORKS {
            let parameters = NetworkParameters::for_network(network);
            let timespan = parameters.target_timespan_seconds().get();
            let spacing = parameters.target_spacing_seconds().get();
            assert_eq!(timespan % spacing, 0, "{network:?}");
            assert_eq!(
                parameters.difficulty_adjustment_interval_blocks().get(),
                timespan / spacing,
                "{network:?}"
            );
        }
    }

    /// The limit times four timespans fits in 256 bits: a retarget from a valid target never
    /// overflows.
    #[test]
    fn derived_the_largest_retarget_product_fits_in_256_bits() {
        for network in ALL_NETWORKS {
            let parameters = NetworkParameters::for_network(network);
            if parameters.retargeting() == Retargeting::Disabled {
                continue;
            }
            let largest_factor = u64::from(parameters.target_timespan_seconds().get()) * 4;
            assert!(
                parameters
                    .proof_of_work_limit()
                    .checked_mul_u64(largest_factor)
                    .is_some(),
                "{network:?}"
            );
        }
    }

    #[test]
    fn derived_each_limit_decodes_from_its_own_bits_or_below() {
        for network in ALL_NETWORKS {
            let parameters = NetworkParameters::for_network(network);
            let limit_target = decode_compact(parameters.proof_of_work_limit_bits()).value;
            assert!(limit_target <= parameters.proof_of_work_limit());
            assert!(limit_target > U256::ZERO);
        }
    }

    #[test]
    fn derived_each_soft_fork_is_buried_at_its_height() {
        let mainnet = NetworkParameters::MAINNET;
        assert_eq!(mainnet.bip34_height().value(), 227_931);
        assert_eq!(mainnet.bip66_height().value(), 363_725);
        assert_eq!(mainnet.bip65_height().value(), 388_381);
        assert_eq!(mainnet.csv_height().value(), 419_328);
        assert_eq!(mainnet.segwit_height().value(), 481_824);
    }

    #[test]
    fn derived_the_test_networks_bury_the_soft_forks_at_their_own_heights() {
        let testnet3 = NetworkParameters::TESTNET3;
        assert_eq!(testnet3.bip34_height().value(), 21_111);
        assert_eq!(testnet3.bip66_height().value(), 330_776);
        assert_eq!(testnet3.bip65_height().value(), 581_885);
        assert_eq!(testnet3.csv_height().value(), 770_112);
        assert_eq!(testnet3.segwit_height().value(), 834_624);
        for parameters in [NetworkParameters::TESTNET4, NetworkParameters::REGTEST] {
            assert_eq!(parameters.bip34_height().value(), 1);
            assert_eq!(parameters.bip66_height().value(), 1);
            assert_eq!(parameters.bip65_height().value(), 1);
            assert_eq!(parameters.csv_height().value(), 1);
        }
        assert_eq!(NetworkParameters::TESTNET4.segwit_height().value(), 1);
        assert_eq!(NetworkParameters::REGTEST.segwit_height().value(), 0);
    }
}

/// Signet's parameters.
#[cfg(test)]
mod signet_tests {
    use super::{Bip94, MinimumDifficultyBlocks, Network, NetworkParameters, Retargeting};
    use crate::compact::decode_compact;

    /// The genesis block of signet carries the limit's own bits.
    #[test]
    fn passing_signets_minimum_difficulty_bits_are_its_genesis_bits() {
        assert_eq!(
            NetworkParameters::SIGNET.proof_of_work_limit_bits(),
            0x1e03_77ae
        );
        let limit_target = decode_compact(0x1e03_77ae).value;
        assert_eq!(
            limit_target,
            NetworkParameters::SIGNET.proof_of_work_limit()
        );
    }

    #[test]
    fn breaking_signet_never_falls_back_to_the_minimum_difficulty() {
        let signet = NetworkParameters::SIGNET;
        assert_eq!(
            signet.minimum_difficulty_blocks(),
            MinimumDifficultyBlocks::Forbidden
        );
        assert_eq!(
            signet.with_bip94(Bip94::Enforced).bip94(),
            Bip94::NotEnforced
        );
    }

    #[test]
    fn neutral_signet_retargets_as_mainnet_does() {
        let signet = NetworkParameters::SIGNET;
        let mainnet = NetworkParameters::MAINNET;
        assert_eq!(signet.retargeting(), Retargeting::Enabled);
        assert_eq!(
            signet.difficulty_adjustment_interval_blocks(),
            mainnet.difficulty_adjustment_interval_blocks()
        );
        assert_eq!(
            signet.target_timespan_seconds(),
            mainnet.target_timespan_seconds()
        );
    }

    #[test]
    fn inverse_signet_finds_its_own_parameters() {
        assert_eq!(
            NetworkParameters::for_network(Network::Signet).network(),
            Network::Signet
        );
    }

    #[test]
    fn derived_signet_buries_every_soft_fork_at_block_one_and_its_retarget_fits() {
        let signet = NetworkParameters::SIGNET;
        for height in [
            signet.bip34_height(),
            signet.bip65_height(),
            signet.bip66_height(),
            signet.csv_height(),
            signet.segwit_height(),
        ] {
            assert_eq!(height.value(), 1);
        }
        let largest_factor = u64::from(signet.target_timespan_seconds().get()) * 4;
        assert!(
            signet
                .proof_of_work_limit()
                .checked_mul_u64(largest_factor)
                .is_some()
        );
    }
}

/// Every number of the known networks, written a second time: a chain of one's own must never move one of them.
#[cfg(test)]
mod known_numbers_tests {
    use super::{Bip94, MinimumDifficultyBlocks, Network, NetworkParameters, Retargeting};

    /// The limit in compact form, the spacing, the period in seconds and in blocks, the halving interval, then the
    /// heights of BIP34, BIP66, BIP65, CSV and segwit.
    type Numbers = [u32; 10];

    const KNOWN: [(Network, Numbers); 5] = [
        (
            Network::Mainnet,
            [
                0x1d00_ffff,
                600,
                1_209_600,
                2_016,
                210_000,
                227_931,
                363_725,
                388_381,
                419_328,
                481_824,
            ],
        ),
        (
            Network::Testnet3,
            [
                0x1d00_ffff,
                600,
                1_209_600,
                2_016,
                210_000,
                21_111,
                330_776,
                581_885,
                770_112,
                834_624,
            ],
        ),
        (
            Network::Testnet4,
            [0x1d00_ffff, 600, 1_209_600, 2_016, 210_000, 1, 1, 1, 1, 1],
        ),
        (
            Network::Signet,
            [0x1e03_77ae, 600, 1_209_600, 2_016, 210_000, 1, 1, 1, 1, 1],
        ),
        (
            Network::Regtest,
            [0x207f_ffff, 600, 86_400, 144, 150, 1, 1, 1, 1, 0],
        ),
    ];

    fn numbers_of(network: Network) -> Numbers {
        let parameters = NetworkParameters::for_network(network);
        [
            parameters.proof_of_work_limit_bits(),
            parameters.target_spacing_seconds().get(),
            parameters.target_timespan_seconds().get(),
            parameters.difficulty_adjustment_interval_blocks().get(),
            parameters.subsidy_halving_interval_blocks().get(),
            parameters.bip34_height().value(),
            parameters.bip66_height().value(),
            parameters.bip65_height().value(),
            parameters.csv_height().value(),
            parameters.segwit_height().value(),
        ]
    }

    #[test]
    fn neutral_the_numbers_of_the_known_networks_have_not_moved() {
        for (network, numbers) in KNOWN {
            assert_eq!(numbers_of(network), numbers, "{network:?}");
            let parameters = NetworkParameters::for_network(network);
            assert_eq!(
                parameters.first_subsidy_sats(),
                5_000_000_000,
                "{network:?}"
            );
            assert_eq!(parameters.network(), network);
            assert_eq!(parameters.known_network(), Some(network));
        }
    }

    #[test]
    fn neutral_the_choices_of_the_known_networks_have_not_moved() {
        use MinimumDifficultyBlocks::{AllowedAfterTwiceTheSpacing, Forbidden};
        let choices = [
            (
                Network::Mainnet,
                Forbidden,
                Bip94::NotEnforced,
                Retargeting::Enabled,
            ),
            (
                Network::Testnet3,
                AllowedAfterTwiceTheSpacing,
                Bip94::NotEnforced,
                Retargeting::Enabled,
            ),
            (
                Network::Testnet4,
                AllowedAfterTwiceTheSpacing,
                Bip94::Enforced,
                Retargeting::Enabled,
            ),
            (
                Network::Signet,
                Forbidden,
                Bip94::NotEnforced,
                Retargeting::Enabled,
            ),
            (
                Network::Regtest,
                AllowedAfterTwiceTheSpacing,
                Bip94::NotEnforced,
                Retargeting::Disabled,
            ),
        ];
        for (network, minimum_difficulty, bip94, retargeting) in choices {
            let parameters = NetworkParameters::for_network(network);
            assert_eq!(
                parameters.minimum_difficulty_blocks(),
                minimum_difficulty,
                "{network:?}"
            );
            assert_eq!(parameters.bip94(), bip94, "{network:?}");
            assert_eq!(parameters.retargeting(), retargeting, "{network:?}");
        }
    }
}
