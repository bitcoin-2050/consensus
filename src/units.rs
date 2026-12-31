// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The quantities the rules count in: block heights and Unix times.

use std::fmt;

/// A block height: the number of blocks between a block and the genesis block, which is at
/// height 0. Nodes count it in an `int`; a valid chain stays far below `2^31`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BlockHeight(u32);

impl BlockHeight {
    /// The genesis block's height.
    pub const GENESIS: BlockHeight = BlockHeight(0);

    /// The height `value`.
    #[must_use]
    pub const fn new(value: u32) -> BlockHeight {
        BlockHeight(value)
    }

    /// The height as a number.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }

    /// The height of the next block, `None` past `u32::MAX`.
    #[must_use]
    pub fn next(self) -> Option<BlockHeight> {
        self.0.checked_add(1).map(BlockHeight)
    }

    /// The height `block_count` blocks below, `None` below the genesis block.
    #[must_use]
    pub fn checked_sub(self, block_count: u32) -> Option<BlockHeight> {
        self.0.checked_sub(block_count).map(BlockHeight)
    }
}

impl fmt::Display for BlockHeight {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// A Unix time in seconds: the rules never read a clock, the caller gives the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTimeSeconds(i64);

impl UnixTimeSeconds {
    /// The time `seconds` after 1970-01-01T00:00:00Z.
    #[must_use]
    pub const fn new(seconds: i64) -> UnixTimeSeconds {
        UnixTimeSeconds(seconds)
    }

    /// The seconds since 1970-01-01T00:00:00Z.
    #[must_use]
    pub const fn seconds(self) -> i64 {
        self.0
    }
}

impl fmt::Display for UnixTimeSeconds {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{BlockHeight, UnixTimeSeconds};

    #[test]
    fn passing_next_and_checked_sub_step_by_blocks() {
        assert_eq!(BlockHeight::new(2015).next(), Some(BlockHeight::new(2016)));
        assert_eq!(
            BlockHeight::new(4031).checked_sub(2015),
            Some(BlockHeight::new(2016))
        );
    }

    #[test]
    fn breaking_heights_past_the_ends_are_refused() {
        assert_eq!(BlockHeight::new(u32::MAX).next(), None);
        assert_eq!(BlockHeight::GENESIS.checked_sub(1), None);
    }

    #[test]
    fn neutral_subtracting_nothing_keeps_the_height() {
        assert_eq!(
            BlockHeight::new(7).checked_sub(0),
            Some(BlockHeight::new(7))
        );
        assert_eq!(BlockHeight::default(), BlockHeight::GENESIS);
    }

    #[test]
    fn inverse_next_then_back_one_gives_the_height() {
        let height = BlockHeight::new(166_861);
        assert_eq!(height.next().unwrap().checked_sub(1), Some(height));
    }

    #[test]
    fn derived_values_display_as_numbers() {
        assert_eq!(BlockHeight::new(42).to_string(), "42");
        assert_eq!(BlockHeight::new(42).value(), 42);
        assert_eq!(UnixTimeSeconds::new(-5).to_string(), "-5");
        assert_eq!(UnixTimeSeconds::new(1_714_777_860).seconds(), 1_714_777_860);
    }
}
