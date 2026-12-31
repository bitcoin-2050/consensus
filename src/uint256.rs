// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A 256-bit unsigned number with only the operations the header rules need: the
//! targets of proof of work and their retarget.
//!
//! Every operation that could lose bits is checked and says so with `None`: a consensus
//! computation either is exact or fails closed. The number is kept as 32 big-endian bytes, so
//! that the order derived on the arrays is the order of the numbers.

use std::fmt;
use std::num::{NonZeroU64, NonZeroU128};

use bitcoin2050_primitives::ChainWork;

/// Bytes of a 256-bit number.
pub const U256_SIZE_BYTES: usize = 32;

/// Bytes of a `u64`.
const U64_SIZE_BYTES: usize = 8;

/// Where the low `u64` starts in the big-endian bytes.
const LOW_U64_OFFSET_BYTES: usize = U256_SIZE_BYTES - U64_SIZE_BYTES;

/// Where the low `u128` starts in the big-endian bytes.
const LOW_U128_OFFSET_BYTES: usize = U256_SIZE_BYTES - size_of::<u128>();

/// Bits shifted per byte.
const BITS_PER_BYTE: u32 = 8;

/// The value of one byte position: the base of the byte-by-byte arithmetic.
const BYTE_BASE: u128 = 256;

/// A 256-bit unsigned number.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct U256([u8; U256_SIZE_BYTES]);

impl U256 {
    /// Zero.
    pub const ZERO: U256 = U256([0; U256_SIZE_BYTES]);

    /// The largest number, `2^256 - 1`.
    pub const MAX: U256 = U256([u8::MAX; U256_SIZE_BYTES]);

    /// The number whose big-endian bytes are `bytes` (most significant first).
    #[must_use]
    pub const fn from_big_endian_bytes(bytes: [u8; U256_SIZE_BYTES]) -> U256 {
        U256(bytes)
    }

    /// The number read from little-endian bytes, as a block hash is read.
    #[must_use]
    pub fn from_little_endian_bytes(bytes: [u8; U256_SIZE_BYTES]) -> U256 {
        let mut big_endian_bytes = bytes;
        big_endian_bytes.reverse();
        U256(big_endian_bytes)
    }

    /// A number below `2^64`.
    #[must_use]
    pub fn from_u64(value: u64) -> U256 {
        let mut bytes = [0_u8; U256_SIZE_BYTES];
        let (_, low_bytes) = bytes.split_at_mut(LOW_U64_OFFSET_BYTES);
        low_bytes.copy_from_slice(&value.to_be_bytes());
        U256(bytes)
    }

    /// The big-endian bytes (most significant first).
    #[must_use]
    pub const fn to_big_endian_bytes(self) -> [u8; U256_SIZE_BYTES] {
        self.0
    }

    /// Whether the number is zero.
    #[must_use]
    pub fn is_zero(self) -> bool {
        self == U256::ZERO
    }

    /// The byte that weighs `256^position`, zero past the top of the number.
    #[must_use]
    pub fn byte_at_position(self, position: usize) -> u8 {
        let Some(index) = (U256_SIZE_BYTES - 1).checked_sub(position) else {
            return 0;
        };
        self.0.get(index).copied().unwrap_or(0)
    }

    /// The number of bytes from the lowest to the highest non-zero one: the exponent of the
    /// compact form. Zero has none.
    #[must_use]
    pub fn significant_byte_count(self) -> usize {
        let leading_zero_bytes = self.0.iter().take_while(|byte| **byte == 0).count();
        U256_SIZE_BYTES.saturating_sub(leading_zero_bytes)
    }

    /// `self * factor`, or `None` when the product needs more than 256 bits.
    #[must_use]
    pub fn checked_mul_u64(self, factor: u64) -> Option<U256> {
        let mut product = [0_u8; U256_SIZE_BYTES];
        let mut carry: u128 = 0;
        for (product_byte, byte) in product.iter_mut().zip(self.0).rev() {
            // At most 255 * (2^64 - 1) plus a carry below 2^64: far below 2^128.
            let partial = u128::from(byte)
                .checked_mul(u128::from(factor))?
                .checked_add(carry)?;
            let [low_byte, ..] = partial.to_le_bytes();
            *product_byte = low_byte;
            carry = partial.checked_shr(BITS_PER_BYTE)?;
        }
        if carry != 0 {
            return None;
        }
        Some(U256(product))
    }

    /// `self / divisor`, rounded down. `None` is never returned for a divisor below `2^64`; it
    /// would only mean a carry was lost.
    #[must_use]
    pub fn checked_div_u64(self, divisor: NonZeroU64) -> Option<U256> {
        let wide_divisor = NonZeroU128::from(divisor);
        let mut quotient = [0_u8; U256_SIZE_BYTES];
        let mut remainder: u128 = 0;
        for (quotient_byte, byte) in quotient.iter_mut().zip(self.0) {
            // The remainder stays below the divisor, so below 2^64: the partial
            // dividend is below 2^72 and its quotient digit below 256.
            let partial_dividend = remainder
                .checked_mul(BYTE_BASE)?
                .checked_add(u128::from(byte))?;
            let digit = partial_dividend / wide_divisor;
            let [low_byte, ..] = digit.to_le_bytes();
            *quotient_byte = low_byte;
            remainder = partial_dividend % wide_divisor;
        }
        Some(U256(quotient))
    }
}

/// To compare the work of a chain with the least that a network asks for,
/// [`minimum_chain_work`](crate::ChainParameters::minimum_chain_work).
impl From<ChainWork> for U256 {
    fn from(work: ChainWork) -> U256 {
        let mut bytes = [0_u8; U256_SIZE_BYTES];
        let (_, low_bytes) = bytes.split_at_mut(LOW_U128_OFFSET_BYTES);
        low_bytes.copy_from_slice(&work.hashes().to_be_bytes());
        U256(bytes)
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "U256({self})")
    }
}

/// Hexadecimal, most significant digit first, 64 digits.
impl fmt::Display for U256 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{ChainWork, U256, U256_SIZE_BYTES};
    use crate::ChainParameters;
    use crate::drawn_cases::from_the_same_seed;

    fn divisor(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    /// `2^bit`.
    fn power_of_two(bit: usize) -> U256 {
        let mut bytes = [0_u8; U256_SIZE_BYTES];
        bytes[U256_SIZE_BYTES - 1 - bit / 8] = 1 << (bit % 8);
        U256::from_big_endian_bytes(bytes)
    }

    /// `2^bit - 1`, for a whole number of bytes.
    fn below_power_of_two(bit: usize) -> U256 {
        let mut bytes = [0_u8; U256_SIZE_BYTES];
        bytes[U256_SIZE_BYTES - bit / 8..].fill(u8::MAX);
        U256::from_big_endian_bytes(bytes)
    }

    #[test]
    fn passing_small_products_and_quotients_are_those_of_u64() {
        let value = U256::from_u64(1_000_003);
        assert_eq!(
            value.checked_mul_u64(4_838_400),
            Some(U256::from_u64(4_838_414_515_200))
        );
        assert_eq!(
            U256::from_u64(4_838_414_515_200).checked_div_u64(divisor(1_209_600)),
            Some(U256::from_u64(4_000_012))
        );
    }

    #[test]
    fn breaking_a_product_past_256_bits_is_refused() {
        assert_eq!(U256::MAX.checked_mul_u64(2), None);
        assert_eq!(power_of_two(255).checked_mul_u64(2), None);
        assert_eq!(power_of_two(200).checked_mul_u64(u64::MAX), None);
    }

    #[test]
    fn passing_the_largest_product_that_fits_is_exact() {
        assert_eq!(
            power_of_two(254).checked_mul_u64(2),
            Some(power_of_two(255))
        );
        assert_eq!(U256::MAX.checked_mul_u64(1), Some(U256::MAX));
        assert_eq!(U256::MAX.checked_mul_u64(0), Some(U256::ZERO));
    }

    #[test]
    fn neutral_dividing_by_one_and_multiplying_by_one_change_nothing() {
        for value in [U256::ZERO, U256::from_u64(1), power_of_two(223), U256::MAX] {
            assert_eq!(value.checked_mul_u64(1), Some(value));
            assert_eq!(value.checked_div_u64(divisor(1)), Some(value));
        }
    }

    #[test]
    fn passing_division_rounds_down() {
        assert_eq!(
            U256::from_u64(7).checked_div_u64(divisor(2)),
            Some(U256::from_u64(3))
        );
        assert_eq!(
            U256::MAX.checked_div_u64(divisor(u64::MAX)),
            Some(U256::from_big_endian_bytes({
                // (2^256 - 1) / (2^64 - 1) = 2^192 + 2^128 + 2^64 + 1.
                let mut bytes = [0_u8; U256_SIZE_BYTES];
                bytes[7] = 1;
                bytes[15] = 1;
                bytes[23] = 1;
                bytes[31] = 1;
                bytes
            }))
        );
    }

    /// Two numbers divided by the same one of 36 bits, as nodes check their own division.
    #[test]
    fn passing_every_known_number_is_divided_exactly() {
        let known = [
            (
                "7d1de5eaf9b156d53208f033b5aa8122d2d2355d5e12292b121156cfdb4a529c",
                "000000000873ce8efec5b67150bad3aa8c5fcb70e947586153bf2cec7c37c57a",
            ),
            (
                "d781cab4f072134971da2d19a3473013bfb69ca6c30a7e26406ba5477c1d3270",
                "000000000e8f0abe753bb0afe2e9437ee85d280be60882cf0bd1aaf7fa3cc2c4",
            ),
        ];
        for (number, quotient) in known {
            let number = number_of(number);
            let divided = number.checked_div_u64(divisor(0x000e_cd75_1716));
            assert_eq!(divided, Some(number_of(quotient)));
            assert_eq!(number.checked_div_u64(divisor(1)), Some(number));
        }
    }

    fn number_of(digits: &str) -> U256 {
        let mut bytes = [0; U256_SIZE_BYTES];
        for (byte, pair) in bytes.iter_mut().zip(digits.as_bytes().chunks(2)) {
            *byte = u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        U256::from_big_endian_bytes(bytes)
    }

    #[test]
    fn derived_byte_positions_and_significant_bytes_follow_the_number() {
        assert_eq!(U256::ZERO.significant_byte_count(), 0);
        assert_eq!(U256::from_u64(1).significant_byte_count(), 1);
        assert_eq!(U256::from_u64(0x100).significant_byte_count(), 2);
        assert_eq!(power_of_two(255).significant_byte_count(), 32);
        let value = U256::from_u64(0x0102_0304);
        assert_eq!(value.byte_at_position(0), 0x04);
        assert_eq!(value.byte_at_position(3), 0x01);
        assert_eq!(value.byte_at_position(4), 0);
        assert_eq!(U256::MAX.byte_at_position(31), 0xff);
        assert_eq!(U256::MAX.byte_at_position(32), 0);
        assert_eq!(U256::MAX.byte_at_position(usize::MAX), 0);
    }

    #[test]
    fn passing_the_work_of_a_chain_is_compared_with_the_least_of_a_network() {
        let first_block = ChainWork::of_target(0x1d00_ffff);
        assert_eq!(U256::from(first_block), U256::from_u64(0x0001_0001_0001));
        let endless = ChainWork::of_target(1 << 24 | 1 << 16);
        assert_eq!(U256::from(endless), below_power_of_two(128));

        let least = ChainParameters::MAINNET.minimum_chain_work();
        assert!(U256::from(first_block) < least);
        assert!(U256::from(endless) > least);
    }

    #[test]
    fn inverse_little_endian_bytes_read_back_reversed() {
        let mut little_endian = [0_u8; U256_SIZE_BYTES];
        little_endian[0] = 0x01;
        little_endian[31] = 0x80;
        let value = U256::from_little_endian_bytes(little_endian);
        let big_endian = value.to_big_endian_bytes();
        assert_eq!(big_endian[0], 0x80);
        assert_eq!(big_endian[31], 0x01);
        assert_eq!(value.byte_at_position(0), 0x01);
    }

    #[test]
    fn derived_order_and_hexadecimal_follow_the_number() {
        assert!(power_of_two(8) > U256::from_u64(0xff));
        assert!(U256::ZERO < U256::from_u64(1));
        assert!(U256::ZERO.is_zero());
        assert!(!U256::from_u64(1).is_zero());
        assert_eq!(
            U256::from_u64(0x1234).to_string(),
            format!("{:0>64}", "1234")
        );
        assert_eq!(
            format!("{:?}", U256::from_u64(1)),
            format!("U256({:0>64})", "1")
        );
    }

    proptest! {
        #![proptest_config(from_the_same_seed())]

        #[test]
        fn inverse_multiplying_then_dividing_gives_the_number_back(
            value in proptest::prelude::any::<u128>(),
            factor in 1_u64..,
        ) {
            let number = U256::from_big_endian_bytes({
                let mut bytes = [0_u8; U256_SIZE_BYTES];
                bytes[16..].copy_from_slice(&value.to_be_bytes());
                bytes
            });
            let product = number.checked_mul_u64(factor).unwrap();
            prop_assert_eq!(product.checked_div_u64(divisor(factor)), Some(number));
        }

        #[test]
        fn derived_arithmetic_agrees_with_u128_on_small_numbers(
            value in proptest::prelude::any::<u64>(),
            factor in proptest::prelude::any::<u64>(),
            divided_by in 1_u64..,
        ) {
            let expected_product = u128::from(value) * u128::from(factor);
            let product = U256::from_u64(value).checked_mul_u64(factor).unwrap();
            let product_bytes = product.to_big_endian_bytes();
            prop_assert_eq!(&product_bytes[..16], &[0_u8; 16][..]);
            prop_assert_eq!(&product_bytes[16..], &expected_product.to_be_bytes()[..]);
            let quotient = U256::from_u64(value).checked_div_u64(divisor(divided_by)).unwrap();
            prop_assert_eq!(quotient, U256::from_u64(value / divided_by));
        }
    }
}
