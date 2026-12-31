// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the benchmark times gives the same answer on both sides.

#[path = "../benches/support/operations.rs"]
mod operations;

#[test]
fn passing_both_sides_accept_every_real_header() {
    assert_eq!(
        operations::check_with_ours(&operations::our_headers()),
        1_000
    );
    assert_eq!(
        operations::check_with_rust_bitcoin(&operations::their_headers()),
        1_000
    );
}

#[test]
fn breaking_both_sides_refuse_the_headers_with_a_changed_nonce() {
    let mut ours = operations::our_headers();
    let mut theirs = operations::their_headers();
    for header in &mut ours {
        header.nonce ^= 1;
    }
    for header in &mut theirs {
        header.nonce ^= 1;
    }
    assert_eq!(operations::check_with_ours(&ours), 0);
    assert_eq!(operations::check_with_rust_bitcoin(&theirs), 0);
}
