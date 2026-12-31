// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Regtest with rules that start at chosen heights: a private chain for tests, on which a rule can be
//! watched on both sides of its first block.

use crate::network::{Bip94, NetworkParameters};
use crate::units::BlockHeight;

/// What may be chosen on regtest; [`RegtestTuning::default`] is regtest as everybody knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RegtestTuning {
    /// The first block whose coinbase must start with its height (BIP34).
    pub bip34_height: BlockHeight,
    /// The first block whose signatures must be in strict DER (BIP66).
    pub bip66_height: BlockHeight,
    /// The first block where `OP_CHECKLOCKTIMEVERIFY` counts (BIP65).
    pub bip65_height: BlockHeight,
    /// The first block where the relative lock times count (BIP68, BIP112 and BIP113).
    pub csv_height: BlockHeight,
    /// The first block that may carry witnesses (BIP141, BIP143 and BIP147).
    pub segwit_height: BlockHeight,
    /// Whether the rules of testnet4 on time and difficulty hold (BIP94).
    pub bip94: Bip94,
}

impl Default for RegtestTuning {
    fn default() -> RegtestTuning {
        let regtest = NetworkParameters::REGTEST;
        RegtestTuning {
            bip34_height: regtest.bip34_height(),
            bip66_height: regtest.bip66_height(),
            bip65_height: regtest.bip65_height(),
            csv_height: regtest.csv_height(),
            segwit_height: regtest.segwit_height(),
            bip94: regtest.bip94(),
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, MerkleRoot};

    use super::RegtestTuning;
    use crate::block_subsidy_sats;
    use crate::header::error::HeaderRuleViolation;
    use crate::header::version::check_minimum_version;
    use crate::network::{Bip94, Network, NetworkParameters};
    use crate::units::BlockHeight;

    /// A height past those of regtest, all at 1 or 0.
    const LATE: BlockHeight = BlockHeight::new(500);

    fn late_bip34() -> NetworkParameters {
        NetworkParameters::of_tuned_regtest(&RegtestTuning {
            bip34_height: LATE,
            ..RegtestTuning::default()
        })
    }

    #[test]
    fn passing_each_rule_starts_at_the_height_chosen_for_it() {
        let tuning = RegtestTuning {
            bip34_height: BlockHeight::new(2),
            bip66_height: BlockHeight::new(3),
            bip65_height: BlockHeight::new(4),
            csv_height: BlockHeight::new(5),
            segwit_height: BlockHeight::new(6),
            bip94: Bip94::Enforced,
        };
        let parameters = NetworkParameters::of_tuned_regtest(&tuning);
        assert_eq!(parameters.bip34_height(), tuning.bip34_height);
        assert_eq!(parameters.bip66_height(), tuning.bip66_height);
        assert_eq!(parameters.bip65_height(), tuning.bip65_height);
        assert_eq!(parameters.csv_height(), tuning.csv_height);
        assert_eq!(parameters.segwit_height(), tuning.segwit_height);
        assert_eq!(parameters.bip94(), Bip94::Enforced);
    }

    #[test]
    fn breaking_the_first_version_is_refused_from_the_chosen_height_and_not_before() {
        let old_version = BlockHeader {
            version: 1,
            previous_block_hash: BlockHash::default(),
            merkle_root: MerkleRoot::default(),
            time: 0,
            bits: 0,
            nonce: 0,
        };
        let last_free = BlockHeight::new(LATE.value() - 1);
        let later_still = BlockHeight::new(LATE.value() + 1);
        let parameters = NetworkParameters::of_tuned_regtest(&RegtestTuning {
            bip34_height: LATE,
            bip66_height: later_still,
            bip65_height: later_still,
            ..RegtestTuning::default()
        });
        assert_eq!(
            check_minimum_version(&old_version, last_free, &parameters),
            Ok(())
        );
        assert_eq!(
            check_minimum_version(&old_version, LATE, &parameters),
            Err(HeaderRuleViolation::VersionBelow2AfterBip34 {
                height: LATE,
                version: old_version.version,
            })
        );
    }

    #[test]
    fn neutral_what_is_not_chosen_stays_as_on_regtest() {
        let untouched = NetworkParameters::of_tuned_regtest(&RegtestTuning::default());
        let regtest = NetworkParameters::REGTEST;
        assert_eq!(untouched.bip34_height(), regtest.bip34_height());
        assert_eq!(untouched.segwit_height(), regtest.segwit_height());
        assert_eq!(untouched.bip94(), regtest.bip94());
        assert_eq!(untouched.retargeting(), regtest.retargeting());
        assert_eq!(
            untouched.proof_of_work_limit(),
            regtest.proof_of_work_limit()
        );
        for height in [1, 149, 150, 151, 9_600] {
            let height = BlockHeight::new(height);
            let tuned_subsidy = block_subsidy_sats(height, &untouched);
            assert_eq!(tuned_subsidy, block_subsidy_sats(height, &regtest));
        }
    }

    #[test]
    fn inverse_the_tuning_reads_back_from_the_network_that_carries_it() {
        let parameters: &'static NetworkParameters = Box::leak(Box::new(late_bip34()));
        let network = parameters.network();
        let read_back = NetworkParameters::for_network(network);
        assert_eq!(read_back.bip34_height(), LATE);
    }

    #[test]
    fn derived_no_known_network_is_a_tuned_one() {
        let parameters: &'static NetworkParameters = Box::leak(Box::new(late_bip34()));
        assert_eq!(parameters.known_network(), None);
        for network in [
            Network::Mainnet,
            Network::Testnet3,
            Network::Testnet4,
            Network::Signet,
            Network::Regtest,
        ] {
            assert_ne!(parameters.network(), network);
        }
        assert_eq!(NetworkParameters::REGTEST.bip34_height().value(), 1);
    }
}
