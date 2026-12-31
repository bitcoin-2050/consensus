// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules of a chain of one's own: the numbers that its maker chooses, checked together before any block is judged
//! by them. Every other rule is that of Bitcoin, from the first block.

use std::fmt;
use std::num::NonZeroU32;

use bitcoin2050_primitives::constants::MAX_MONEY_SATS;

use crate::compact::decode_compact;
use crate::network::NetworkParameters;
use crate::subsidy::HALVINGS_TO_ZERO_SUBSIDY;
use crate::uint256::U256;

/// The fewest blocks of a period: the time a period took is read between its first block and its last.
pub const FEWEST_BLOCKS_PER_PERIOD: u32 = 2;
/// The shortest period, in seconds: a period counts for a quarter of its target at least, and a quarter of less than
/// four seconds is no second at all, which would leave a target of zero.
pub const SHORTEST_PERIOD_SECONDS: u32 = 4;
/// The most a target grows between two periods.
const LARGEST_TARGET_GROWTH: u64 = 4;

/// The numbers of a chain of one's own.
///
/// ```
/// use bitcoin2050_consensus::{BlockHeight, NetworkParameters, OwnRules, block_subsidy_sats};
///
/// // A block every eight seconds, the difficulty of a new signet, ten coins a block.
/// let rules = OwnRules {
///     proof_of_work_limit_bits: 0x1e03_77ae,
///     target_spacing_seconds: 8,
///     blocks_per_period: 2_016,
///     first_subsidy_sats: 1_000_000_000,
///     halving_interval_blocks: 1_000_000,
/// };
/// let parameters = NetworkParameters::of_own_rules(rules)?;
/// assert_eq!(block_subsidy_sats(BlockHeight::new(1), &parameters), 1_000_000_000);
/// # Ok::<(), bitcoin2050_consensus::OwnRulesError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OwnRules {
    /// The easiest target of a block, as a header writes it; the first block has it, and the first period.
    pub proof_of_work_limit_bits: u32,
    /// The time between two blocks that the difficulty aims at.
    pub target_spacing_seconds: u32,
    /// The blocks between two adjustments of the difficulty.
    pub blocks_per_period: u32,
    /// The new coins of a block before the first halving.
    pub first_subsidy_sats: u64,
    /// The blocks between two halvings.
    pub halving_interval_blocks: u32,
}

/// Why rules cannot be those of a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnRulesError {
    /// The easiest target is not a target: zero, negative, or past 256 bits; or it has a shorter form.
    NotATarget {
        /// The bits given.
        bits: u32,
    },
    /// The easiest target is so easy that an adjustment would overflow.
    TargetTooEasy {
        /// The bits given.
        bits: u32,
    },
    /// No time between two blocks.
    NoSpacing,
    /// Too few blocks between two adjustments.
    PeriodTooShort {
        /// The blocks given.
        blocks_per_period: u32,
    },
    /// A period of less than [`SHORTEST_PERIOD_SECONDS`], or of more seconds than 32 bits hold.
    PeriodOutOfRange {
        /// The seconds between two blocks.
        target_spacing_seconds: u32,
        /// The blocks of the period.
        blocks_per_period: u32,
    },
    /// No block between two halvings.
    NoHalvingInterval,
    /// All the coins together would pass the most that an amount may be.
    TooManyCoins {
        /// The coins of all the blocks, in satoshis.
        total_sats: u128,
    },
}

impl fmt::Display for OwnRulesError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OwnRulesError::NotATarget { bits } => {
                write!(
                    formatter,
                    "the first difficulty, {bits:08x}, is not a target"
                )
            }
            OwnRulesError::TargetTooEasy { bits } => write!(
                formatter,
                "the first difficulty, {bits:08x}, is too easy to be adjusted over such a period"
            ),
            OwnRulesError::NoSpacing => {
                formatter.write_str("the time between two blocks is zero seconds")
            }
            OwnRulesError::PeriodTooShort { blocks_per_period } => write!(
                formatter,
                "blocks between two adjustments of the difficulty: {blocks_per_period}, and {FEWEST_BLOCKS_PER_PERIOD} at least are needed"
            ),
            OwnRulesError::PeriodOutOfRange {
                target_spacing_seconds,
                blocks_per_period,
            } => write!(
                formatter,
                "{blocks_per_period} blocks of {target_spacing_seconds} seconds between two adjustments: from {SHORTEST_PERIOD_SECONDS} to {} seconds in all",
                u32::MAX
            ),
            OwnRulesError::NoHalvingInterval => {
                formatter.write_str("the reward is halved every zero blocks")
            }
            OwnRulesError::TooManyCoins { total_sats } => write!(
                formatter,
                "the rewards add up to {total_sats} satoshis, past the {MAX_MONEY_SATS} that an amount may be"
            ),
        }
    }
}

impl std::error::Error for OwnRulesError {}

/// Rules checked, in the forms that the parameters of a network keep.
pub(crate) struct CheckedRules {
    pub(crate) proof_of_work_limit: U256,
    pub(crate) target_spacing_seconds: NonZeroU32,
    pub(crate) target_timespan_seconds: NonZeroU32,
    pub(crate) blocks_per_period: NonZeroU32,
    pub(crate) halving_interval_blocks: NonZeroU32,
    pub(crate) first_subsidy_sats: u64,
}

impl OwnRules {
    /// The rules, each checked alone, then with the others.
    pub(crate) fn check(self) -> Result<CheckedRules, OwnRulesError> {
        let target_spacing_seconds =
            NonZeroU32::new(self.target_spacing_seconds).ok_or(OwnRulesError::NoSpacing)?;
        let halving_interval_blocks = NonZeroU32::new(self.halving_interval_blocks)
            .ok_or(OwnRulesError::NoHalvingInterval)?;
        let blocks_per_period = self.period_blocks()?;
        let target_timespan_seconds = self.period_seconds()?;
        let proof_of_work_limit = self.limit(target_timespan_seconds)?;
        self.check_coins()?;
        Ok(CheckedRules {
            proof_of_work_limit,
            target_spacing_seconds,
            target_timespan_seconds,
            blocks_per_period,
            halving_interval_blocks,
            first_subsidy_sats: self.first_subsidy_sats,
        })
    }

    fn period_blocks(self) -> Result<NonZeroU32, OwnRulesError> {
        NonZeroU32::new(self.blocks_per_period)
            .filter(|blocks| blocks.get() >= FEWEST_BLOCKS_PER_PERIOD)
            .ok_or(OwnRulesError::PeriodTooShort {
                blocks_per_period: self.blocks_per_period,
            })
    }

    fn period_seconds(self) -> Result<NonZeroU32, OwnRulesError> {
        self.blocks_per_period
            .checked_mul(self.target_spacing_seconds)
            .filter(|seconds| *seconds >= SHORTEST_PERIOD_SECONDS)
            .and_then(NonZeroU32::new)
            .ok_or(OwnRulesError::PeriodOutOfRange {
                target_spacing_seconds: self.target_spacing_seconds,
                blocks_per_period: self.blocks_per_period,
            })
    }

    /// The easiest target, which an adjustment multiplies by up to four periods before it divides.
    fn limit(self, target_timespan_seconds: NonZeroU32) -> Result<U256, OwnRulesError> {
        let bits = self.proof_of_work_limit_bits;
        let decoded = decode_compact(bits);
        let is_a_target =
            !decoded.is_negative && !decoded.is_overflowing && !decoded.value.is_zero();
        // The bits of a header are compared one by one: a target has one form only.
        if !is_a_target || crate::compact::encode_compact(decoded.value) != bits {
            return Err(OwnRulesError::NotATarget { bits });
        }
        let longest_timespan_seconds =
            u64::from(target_timespan_seconds.get()).saturating_mul(LARGEST_TARGET_GROWTH);
        match decoded.value.checked_mul_u64(longest_timespan_seconds) {
            Some(_) => Ok(decoded.value),
            None => Err(OwnRulesError::TargetTooEasy { bits }),
        }
    }

    /// Every amount is held to the most money there is in Bitcoin, the sum of all the coins too.
    fn check_coins(self) -> Result<(), OwnRulesError> {
        let mut total_sats: u128 = 0;
        for halvings in 0..HALVINGS_TO_ZERO_SUBSIDY {
            let subsidy_sats = u128::from(self.first_subsidy_sats >> halvings);
            let period_sats = subsidy_sats.saturating_mul(self.halving_interval_blocks.into());
            total_sats = total_sats.saturating_add(period_sats);
        }
        let is_within_the_most =
            u128::try_from(MAX_MONEY_SATS).is_ok_and(|most| total_sats <= most);
        if is_within_the_most {
            Ok(())
        } else {
            Err(OwnRulesError::TooManyCoins { total_sats })
        }
    }
}

impl NetworkParameters {
    /// The parameters of a chain of one's own under `rules`: every soft fork from block 1, no block of minimum
    /// difficulty, no BIP94, as on a signet. For [`crate::Network::Own`], they must live as long as the program.
    ///
    /// # Errors
    ///
    /// [`OwnRulesError`]: rules under which no chain could go on, or whose coins could not be written.
    pub fn of_own_rules(rules: OwnRules) -> Result<NetworkParameters, OwnRulesError> {
        rules
            .check()
            .map(|checked| NetworkParameters::of_checked_rules(&checked))
    }
}

#[cfg(test)]
mod tests {
    use super::{OwnRules, OwnRulesError};
    use crate::bip30::{Bip30Check, bip30_check};
    use crate::network::{Network, NetworkParameters};
    use crate::subsidy::block_subsidy_sats;
    use crate::units::BlockHeight;

    /// A block every eight seconds, the first difficulty of a signet, the coins of Bitcoin.
    const FAST_CHAIN: OwnRules = OwnRules {
        proof_of_work_limit_bits: 0x1e03_77ae,
        target_spacing_seconds: 8,
        blocks_per_period: 2_016,
        first_subsidy_sats: 5_000_000_000,
        halving_interval_blocks: 210_000,
    };

    fn refusal_of(rules: OwnRules) -> OwnRulesError {
        NetworkParameters::of_own_rules(rules).unwrap_err()
    }

    #[test]
    fn passing_the_parameters_are_the_rules_given() {
        let parameters = NetworkParameters::of_own_rules(FAST_CHAIN).unwrap();

        assert_eq!(parameters.proof_of_work_limit_bits(), 0x1e03_77ae);
        assert_eq!(parameters.target_spacing_seconds().get(), 8);
        assert_eq!(parameters.target_timespan_seconds().get(), 8 * 2_016);
        assert_eq!(
            block_subsidy_sats(BlockHeight::new(210_000), &parameters),
            2_500_000_000
        );
        assert_eq!(parameters.segwit_height(), BlockHeight::new(1));
        assert_eq!(
            bip30_check(BlockHeight::new(300_000), &parameters),
            Bip30Check::Checked
        );
    }

    #[test]
    fn breaking_rules_under_which_no_chain_goes_on_are_refused_with_the_reason() {
        let no_spacing = OwnRules {
            target_spacing_seconds: 0,
            ..FAST_CHAIN
        };
        assert_eq!(refusal_of(no_spacing), OwnRulesError::NoSpacing);
        let no_halving = OwnRules {
            halving_interval_blocks: 0,
            ..FAST_CHAIN
        };
        assert_eq!(refusal_of(no_halving), OwnRulesError::NoHalvingInterval);
        for blocks_per_period in [0, 1] {
            let one_block = OwnRules {
                blocks_per_period,
                ..FAST_CHAIN
            };
            assert_eq!(
                refusal_of(one_block),
                OwnRulesError::PeriodTooShort { blocks_per_period }
            );
        }
        for (blocks_per_period, target_spacing_seconds) in [(3, 1), (u32::MAX, 2)] {
            let out_of_range = OwnRules {
                target_spacing_seconds,
                blocks_per_period,
                ..FAST_CHAIN
            };
            let refusal = OwnRulesError::PeriodOutOfRange {
                target_spacing_seconds,
                blocks_per_period,
            };
            assert_eq!(refusal_of(out_of_range), refusal);
        }
    }

    /// The first difficulty of the signets is the easiest that two weeks allow: one second more a block, and the
    /// adjustment overflows.
    #[test]
    fn derived_the_first_difficulty_of_the_signets_is_the_easiest_for_two_weeks() {
        let two_weeks = OwnRules {
            target_spacing_seconds: 600,
            ..FAST_CHAIN
        };
        assert!(NetworkParameters::of_own_rules(two_weeks).is_ok());
        let longer = OwnRules {
            target_spacing_seconds: 601,
            ..FAST_CHAIN
        };
        let bits = FAST_CHAIN.proof_of_work_limit_bits;
        assert_eq!(refusal_of(longer), OwnRulesError::TargetTooEasy { bits });
    }

    /// Zero, negative, past 256 bits, or written in a longer form than it has.
    #[test]
    fn breaking_a_first_difficulty_that_is_no_target_is_refused() {
        for bits in [0, 0x1e00_0000, 0x1e83_77ae, 0x2300_ffff, 0x1f00_0377] {
            let rules = OwnRules {
                proof_of_work_limit_bits: bits,
                ..FAST_CHAIN
            };
            assert_eq!(
                refusal_of(rules),
                OwnRulesError::NotATarget { bits },
                "{bits:08x}"
            );
        }
        let bits = 0x207f_ffff;
        let as_easy_as_regtest = OwnRules {
            proof_of_work_limit_bits: bits,
            ..FAST_CHAIN
        };
        assert_eq!(
            refusal_of(as_easy_as_regtest),
            OwnRulesError::TargetTooEasy { bits }
        );
    }

    /// The most that fits, then one satoshi a block more.
    #[test]
    fn breaking_more_coins_than_an_amount_may_be_are_refused() {
        let one_period = OwnRules {
            first_subsidy_sats: 1,
            halving_interval_blocks: u32::MAX,
            ..FAST_CHAIN
        };
        assert!(NetworkParameters::of_own_rules(one_period).is_ok());
        let twice_the_coins = OwnRules {
            first_subsidy_sats: 10_000_000_001,
            ..FAST_CHAIN
        };
        assert!(matches!(
            refusal_of(twice_the_coins),
            OwnRulesError::TooManyCoins { .. }
        ));
        let far_past = OwnRules {
            first_subsidy_sats: u64::MAX,
            ..FAST_CHAIN
        };
        assert!(matches!(
            refusal_of(far_past),
            OwnRulesError::TooManyCoins { .. }
        ));
    }

    /// Rules that say what those of the signet say judge as they do.
    #[test]
    fn neutral_the_rules_of_a_signet_written_as_ones_own_are_those_of_the_signet() {
        let as_signet = OwnRules {
            target_spacing_seconds: 600,
            ..FAST_CHAIN
        };
        let own = NetworkParameters::of_own_rules(as_signet).unwrap();
        let signet = NetworkParameters::SIGNET;

        assert_eq!(own.proof_of_work_limit(), signet.proof_of_work_limit());
        assert_eq!(
            own.target_timespan_seconds(),
            signet.target_timespan_seconds()
        );
        assert_eq!(
            own.minimum_difficulty_blocks(),
            signet.minimum_difficulty_blocks()
        );
        assert_eq!(own.bip94(), signet.bip94());
        assert_eq!(own.retargeting(), signet.retargeting());
        for height in [0, 1, 209_999, 210_000, 6_930_000, u32::MAX] {
            let height = BlockHeight::new(height);
            assert_eq!(
                block_subsidy_sats(height, &own),
                block_subsidy_sats(height, &signet)
            );
        }
    }

    /// From the network to its rules, and back.
    #[test]
    fn inverse_the_rules_name_the_network_that_names_them() {
        let parameters: &'static NetworkParameters = Box::leak(Box::new(
            NetworkParameters::of_own_rules(FAST_CHAIN).unwrap(),
        ));
        let network = parameters.network();

        assert_eq!(network, Network::Own(parameters));
        assert_eq!(NetworkParameters::for_network(network), parameters);
        assert_ne!(network, Network::Signet);
    }

    #[test]
    fn derived_each_refusal_says_the_number_it_refuses() {
        let bits = 0x207f_ffff;
        assert_eq!(
            OwnRulesError::TargetTooEasy { bits }.to_string(),
            "the first difficulty, 207fffff, is too easy to be adjusted over such a period"
        );
        let blocks_per_period = 1;
        assert_eq!(
            OwnRulesError::PeriodTooShort { blocks_per_period }.to_string(),
            "blocks between two adjustments of the difficulty: 1, and 2 at least are needed"
        );
    }
}
