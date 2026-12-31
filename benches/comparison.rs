// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The proof of work of a header, checked by this crate and by `bitcoin`: `cargo bench`, a few
//! seconds, on one thread.

#![expect(
    clippy::unwrap_used,
    reason = "a benchmark whose fixed headers do not read must stop, not measure nothing"
)]

#[path = "support/alternated.rs"]
mod alternated;
#[path = "support/operations.rs"]
mod operations;

use std::hint::black_box;

use alternated::{compare, print_table_header};

fn main() {
    print_table_header();
    let ours = operations::our_headers();
    let theirs = operations::their_headers();
    compare(
        "Check the proof of work of 1,000 headers",
        || operations::check_with_ours(black_box(&ours)),
        "bitcoin",
        || operations::check_with_rust_bitcoin(black_box(&theirs)),
    );
}
