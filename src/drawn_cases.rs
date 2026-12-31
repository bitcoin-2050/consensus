// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! How the tests on drawn numbers draw them: from a seed that never changes. A test that passed yesterday and fails today
//! says that the code has changed, not the numbers. `PROPTEST_RNG_SEED=<number>` draws others.

use proptest::test_runner::{Config, RngSeed};

const SEED: u64 = 0x2050;
/// The same numbers come back every time: more of them than the 256 of a test that draws anew.
const CASE_COUNT: u32 = 4_096;

/// What each `proptest!` of the crate starts with.
pub(crate) fn from_the_same_seed() -> Config {
    let environment = Config::default();
    let rng_seed = match environment.rng_seed {
        RngSeed::Random => RngSeed::Fixed(SEED),
        RngSeed::Fixed(chosen_seed) => RngSeed::Fixed(chosen_seed),
    };
    Config {
        cases: CASE_COUNT,
        rng_seed,
        ..environment
    }
}
