// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Read access to the headers before a candidate, by height: what the contextual rules
//! read of them is their time and their bits.

use bitcoin2050_primitives::BlockHeader;

use crate::header::error::ContextError;
use crate::units::BlockHeight;

/// What the contextual rules read of an ancestor header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AncestorHeader {
    /// The header's time (`nTime`).
    pub time: u32,
    /// The header's compact target (`nBits`).
    pub bits: u32,
}

impl AncestorHeader {
    /// The fields of `header` the rules read.
    #[must_use]
    pub const fn from_header(header: &BlockHeader) -> AncestorHeader {
        AncestorHeader {
            time: header.time,
            bits: header.bits,
        }
    }
}

impl From<&BlockHeader> for AncestorHeader {
    fn from(header: &BlockHeader) -> AncestorHeader {
        AncestorHeader::from_header(header)
    }
}

/// The headers of the branch a candidate header extends, by height.
///
/// The rules ask only for heights from the genesis block to the candidate's parent,
/// never above (`neutral_the_rules_never_read_above_the_parent`); on a fork, the
/// implementation answers for the fork's branch, not for its own best chain. The
/// difficulty rules may walk back up to a period (2016 headers on testnet4): an
/// implementation should answer in constant time.
pub trait HeaderAncestry {
    /// The header at `height` on the candidate's branch, `None` if not held.
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader>;
}

/// A whole branch from the genesis block, the header at height `h` at index `h`.
impl HeaderAncestry for [AncestorHeader] {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let index = usize::try_from(height.value()).ok()?;
        self.get(index).copied()
    }
}

/// The same branch, in the list that grows with it.
impl HeaderAncestry for Vec<AncestorHeader> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        self.as_slice().header_at(height)
    }
}

/// The header at `height`, or the context error that says it is missing.
pub(crate) fn ancestor_at<Ancestry: HeaderAncestry + ?Sized>(
    ancestry: &Ancestry,
    height: BlockHeight,
) -> Result<AncestorHeader, ContextError> {
    ancestry
        .header_at(height)
        .ok_or(ContextError::MissingAncestor { height })
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::BlockHeader;

    use super::{AncestorHeader, HeaderAncestry, ancestor_at};
    use crate::header::error::ContextError;
    use crate::units::BlockHeight;

    fn branch() -> Vec<AncestorHeader> {
        vec![
            AncestorHeader {
                time: 100,
                bits: 0x1d00_ffff,
            },
            AncestorHeader {
                time: 700,
                bits: 0x1c00_ffff,
            },
        ]
    }

    #[test]
    fn passing_a_slice_answers_by_height() {
        let branch = branch();
        assert_eq!(
            branch.header_at(BlockHeight::new(1)),
            Some(AncestorHeader {
                time: 700,
                bits: 0x1c00_ffff
            })
        );
    }

    #[test]
    fn breaking_a_height_past_the_slice_is_a_missing_ancestor() {
        let branch = branch();
        assert_eq!(
            ancestor_at(branch.as_slice(), BlockHeight::new(2)),
            Err(ContextError::MissingAncestor {
                height: BlockHeight::new(2)
            })
        );
    }

    #[test]
    fn neutral_the_header_fields_other_than_time_and_bits_are_not_read() {
        let header = BlockHeader {
            version: 4,
            previous_block_hash: bitcoin2050_primitives::BlockHash::default(),
            merkle_root: bitcoin2050_primitives::MerkleRoot::default(),
            time: 1_714_777_860,
            bits: 0x1d00_ffff,
            nonce: 393_743_547,
        };
        let other_header = BlockHeader {
            version: 1,
            nonce: 0,
            ..header
        };
        assert_eq!(
            AncestorHeader::from_header(&header),
            AncestorHeader::from_header(&other_header)
        );
    }

    #[test]
    fn inverse_ancestor_at_returns_what_header_at_holds() {
        let branch = branch();
        for height in [BlockHeight::GENESIS, BlockHeight::new(1)] {
            assert_eq!(
                ancestor_at(branch.as_slice(), height).ok(),
                branch.header_at(height)
            );
        }
    }

    #[test]
    fn derived_an_ancestor_keeps_the_headers_time_and_bits() {
        let header = BlockHeader {
            version: 1,
            previous_block_hash: bitcoin2050_primitives::BlockHash::default(),
            merkle_root: bitcoin2050_primitives::MerkleRoot::default(),
            time: u32::MAX,
            bits: 0x207f_ffff,
            nonce: 2,
        };
        assert_eq!(
            AncestorHeader::from_header(&header),
            AncestorHeader {
                time: u32::MAX,
                bits: 0x207f_ffff
            }
        );
    }
}
