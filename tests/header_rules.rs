// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The header rules on real testnet4 headers (the sample in `tests/data/`, one header per
//! difficulty path, read from the dataset) and on chains built by hand: each accepted header
//! passes, each altered header is refused by the exact rule, with its reason.

#[path = "../src/drawn_cases.rs"]
mod drawn_cases;
mod support;

use std::collections::BTreeSet;

use bitcoin2050_consensus::{
    AncestorHeader, Bip94, BlockHeight, ContextError, HEADER_RULES, HeaderCheckError,
    HeaderContext, HeaderRuleViolation, NetworkParameters, UnixTimeSeconds,
    check_contextual_header, check_header, expected_bits, median_time_past,
};
use bitcoin2050_primitives::{BlockHeader, Hash256};
use drawn_cases::from_the_same_seed;
use proptest::prelude::{prop_assert_eq, proptest};
use support::{
    ComputedAncestry, DATASET_SYNC_TIME, LIMIT_BITS, RecordingAncestry, SampleCase, SampleHeader,
    SparseAncestry, Testnet4Sample, context_at, header_with, steady_branch,
};

const TESTNET4: &NetworkParameters = &NetworkParameters::TESTNET4;
const MAINNET: &NetworkParameters = &NetworkParameters::MAINNET;

fn sample() -> Testnet4Sample {
    Testnet4Sample::read()
}

fn sample_context<'sample>(
    candidate: &SampleHeader,
    ancestors: &'sample SparseAncestry,
) -> HeaderContext<'sample, SparseAncestry> {
    context_at(TESTNET4, candidate.height - 1, ancestors)
}

/// The violation inside a refusal, after checking it is one.
fn violation_of(result: Result<(), HeaderCheckError>) -> HeaderRuleViolation {
    match result {
        Err(HeaderCheckError::Invalid(violation)) => violation,
        other => panic!("expected a rule violation, got {other:?}"),
    }
}

#[test]
fn passing_every_sample_header_passes_every_rule() {
    let sample = sample();
    assert_eq!(sample.candidates.len(), 8);
    for candidate in &sample.candidates {
        let context = sample_context(candidate, &sample.ancestors);
        assert_eq!(
            check_header(&candidate.header, &context),
            Ok(()),
            "{} at {}",
            candidate.case.name(),
            candidate.height
        );
    }
}

#[test]
fn breaking_wrong_bits_off_a_retarget_are_refused_as_bad_diffbits() {
    let sample = sample();
    for case in [
        SampleCase::InsidePeriod,
        SampleCase::MinimumDifficulty,
        SampleCase::AfterMinimumDifficulty,
    ] {
        let candidate = sample.candidate(case);
        let mut altered = candidate.header;
        altered.bits = altered.bits.wrapping_add(1);
        let violation = violation_of(check_contextual_header(
            &altered,
            &sample_context(&candidate, &sample.ancestors),
        ));
        assert_eq!(
            violation,
            HeaderRuleViolation::UnexpectedBits {
                height: BlockHeight::new(candidate.height),
                bits: altered.bits,
                expected_bits: candidate.header.bits,
            },
            "{}",
            case.name()
        );
        assert_eq!(violation.reject_reason(), "bad-diffbits");
        assert_eq!(violation.rule().identifier, "CONSENSUS-HEADER-006");
    }
}

#[test]
fn breaking_wrong_bits_at_a_retarget_are_refused_as_bad_diffbits() {
    let sample = sample();
    for case in [
        SampleCase::Retarget,
        SampleCase::RetargetAfterMinimumDifficulty,
        SampleCase::RetargetClampedUp,
        SampleCase::RetargetEarlierThanParent,
    ] {
        let candidate = sample.candidate(case);
        assert_eq!(candidate.height % 2016, 0, "{}", case.name());
        let mut altered = candidate.header;
        altered.bits = LIMIT_BITS;
        let violation = violation_of(check_contextual_header(
            &altered,
            &sample_context(&candidate, &sample.ancestors),
        ));
        assert_eq!(
            violation,
            HeaderRuleViolation::UnexpectedBits {
                height: BlockHeight::new(candidate.height),
                bits: LIMIT_BITS,
                expected_bits: candidate.header.bits,
            },
            "{}",
            case.name()
        );
    }
}

#[test]
fn breaking_a_header_at_its_median_time_past_is_refused_as_too_old() {
    let sample = sample();
    let candidate = sample.candidate(SampleCase::InsidePeriod);
    let context = sample_context(&candidate, &sample.ancestors);
    let median_time_past = median_time_past(&context).unwrap();
    let mut altered = candidate.header;
    altered.time = median_time_past;
    let violation = violation_of(check_contextual_header(&altered, &context));
    assert_eq!(
        violation,
        HeaderRuleViolation::TimeNotAfterMedianTimePast {
            height: BlockHeight::new(candidate.height),
            time: median_time_past,
            median_time_past,
        }
    );
    assert_eq!(violation.reject_reason(), "time-too-old");
    altered.time = median_time_past + 1;
    assert_eq!(check_contextual_header(&altered, &context), Ok(()));
}

#[test]
fn breaking_a_period_start_601_seconds_before_its_parent_is_a_timewarp() {
    let sample = sample();
    let candidate = sample.candidate(SampleCase::RetargetEarlierThanParent);
    let context = sample_context(&candidate, &sample.ancestors);
    let parent_time = sample.ancestors.headers[&(candidate.height - 1)].time;
    assert!(
        candidate.header.time < parent_time,
        "the real header is already earlier"
    );
    assert!(parent_time - 601 > median_time_past(&context).unwrap());
    let mut altered = candidate.header;
    altered.time = parent_time - 601;
    let violation = violation_of(check_contextual_header(&altered, &context));
    assert_eq!(
        violation,
        HeaderRuleViolation::TimewarpAtPeriodStart {
            height: BlockHeight::new(candidate.height),
            time: parent_time - 601,
            parent_time,
        }
    );
    assert_eq!(violation.reject_reason(), "time-timewarp-attack");
    altered.time = parent_time - 600;
    assert_eq!(check_contextual_header(&altered, &context), Ok(()));
}

#[test]
fn breaking_a_header_two_hours_and_one_second_ahead_is_refused_as_too_new() {
    let sample = sample();
    let candidate = sample.candidate(SampleCase::InsidePeriod);
    let mut context = sample_context(&candidate, &sample.ancestors);
    context.current_time = UnixTimeSeconds::new(i64::from(candidate.header.time) - 7_201);
    let violation = violation_of(check_header(&candidate.header, &context));
    assert_eq!(
        violation,
        HeaderRuleViolation::TimeTooFarAhead {
            time: candidate.header.time,
            current_time: context.current_time,
        }
    );
    assert_eq!(violation.reject_reason(), "time-too-new");
    assert!(!violation.is_deterministic());
    context.current_time = UnixTimeSeconds::new(i64::from(candidate.header.time) - 7_200);
    assert_eq!(check_header(&candidate.header, &context), Ok(()));
}

#[test]
fn breaking_old_versions_on_testnet4_are_refused_by_each_deployment() {
    let sample = sample();
    let candidate = sample.candidate(SampleCase::InsidePeriod);
    let context = sample_context(&candidate, &sample.ancestors);
    let height = BlockHeight::new(candidate.height);
    let expectations = [
        (
            1,
            HeaderRuleViolation::VersionBelow2AfterBip34 { height, version: 1 },
            "bad-version(0x00000001)",
        ),
        (
            2,
            HeaderRuleViolation::VersionBelow3AfterBip66 { height, version: 2 },
            "bad-version(0x00000002)",
        ),
        (
            3,
            HeaderRuleViolation::VersionBelow4AfterBip65 { height, version: 3 },
            "bad-version(0x00000003)",
        ),
    ];
    for (version, expected_violation, reason) in expectations {
        let mut altered = candidate.header;
        altered.version = version;
        let violation = violation_of(check_contextual_header(&altered, &context));
        assert_eq!(violation, expected_violation);
        assert_eq!(violation.reject_reason(), reason);
    }
}

/// A mainnet branch at the minimum difficulty, twenty minutes between blocks: every
/// retarget asks for twice the limit and is capped back to it, so every header carries
/// the limit's bits whatever its height.
fn mainnet_branch_at_the_limit() -> ComputedAncestry<impl Fn(u32) -> AncestorHeader> {
    ComputedAncestry {
        header_at_height: |height: u32| AncestorHeader {
            time: 1_231_006_505 + height * 1_200,
            bits: LIMIT_BITS,
        },
    }
}

/// The header at `height` of [`mainnet_branch_at_the_limit`], with `version`.
fn mainnet_header_at(height: u32, version: i32) -> BlockHeader {
    header_with(1_231_006_505 + height * 1_200, LIMIT_BITS, version)
}

#[test]
fn breaking_old_versions_from_each_mainnet_height_are_refused() {
    let branch = mainnet_branch_at_the_limit();
    let deployments = [
        (MAINNET.bip34_height().value(), 1, "CONSENSUS-HEADER-010"),
        (MAINNET.bip66_height().value(), 2, "CONSENSUS-HEADER-011"),
        (MAINNET.bip65_height().value(), 3, "CONSENSUS-HEADER-012"),
    ];
    for (deployment_height, old_version, rule_identifier) in deployments {
        let before = context_at(MAINNET, deployment_height - 2, &branch);
        let old_header_before = mainnet_header_at(deployment_height - 1, old_version);
        assert_eq!(check_contextual_header(&old_header_before, &before), Ok(()));
        let at_deployment = context_at(MAINNET, deployment_height - 1, &branch);
        let old_header_at = mainnet_header_at(deployment_height, old_version);
        let violation = violation_of(check_contextual_header(&old_header_at, &at_deployment));
        assert_eq!(violation.rule().identifier, rule_identifier);
        assert_eq!(
            violation.reject_reason(),
            format!("bad-version(0x{old_version:08x})")
        );
        let new_header_at = mainnet_header_at(deployment_height, old_version + 1);
        assert_eq!(
            check_contextual_header(&new_header_at, &at_deployment),
            Ok(())
        );
    }
}

#[test]
fn breaking_a_negative_version_is_refused_with_its_twos_complement() {
    let branch = mainnet_branch_at_the_limit();
    let height = MAINNET.bip65_height().value();
    let context = context_at(MAINNET, height - 1, &branch);
    let header = mainnet_header_at(height, i32::MIN);
    let violation = violation_of(check_contextual_header(&header, &context));
    assert_eq!(
        violation,
        HeaderRuleViolation::VersionBelow2AfterBip34 {
            height: BlockHeight::new(height),
            version: i32::MIN,
        }
    );
    assert_eq!(violation.reject_reason(), "bad-version(0x80000000)");
    let version_4 = mainnet_header_at(height, 4);
    assert_eq!(check_contextual_header(&version_4, &context), Ok(()));
}

#[test]
fn breaking_a_changed_nonce_fails_the_proof_of_work_before_any_other_rule() {
    let sample = sample();
    let candidate = sample.candidate(SampleCase::InsidePeriod);
    let mut altered = candidate.header;
    altered.nonce = altered.nonce.wrapping_add(1);
    altered.version = 1;
    let violation = violation_of(check_header(
        &altered,
        &sample_context(&candidate, &sample.ancestors),
    ));
    assert_eq!(
        violation,
        HeaderRuleViolation::HashAboveTarget {
            block_hash: altered.block_hash(),
            bits: altered.bits,
        }
    );
    assert_eq!(violation.reject_reason(), "high-hash");
}

/// The order of `RULES.md`, rule by rule: a header that breaks two that follow each other is refused by the first. The clock
/// comes before the version: the other way round, a header that may be good later is refused for good.
#[test]
fn derived_a_header_that_breaks_two_rules_is_refused_by_the_first() {
    const PERIOD_START: u32 = 2_016;
    const MEDIAN_TIME: u32 = 1_715_000_000;
    const PARENT_TIME: u32 = MEDIAN_TIME + 1_000;
    let mut branch = steady_branch(PERIOD_START, MEDIAN_TIME, 0, LIMIT_BITS);
    branch[2_015].time = PARENT_TIME;
    let good_bits = expected_bits(
        PARENT_TIME,
        &context_at(TESTNET4, PERIOD_START - 1, branch.as_slice()),
    )
    .unwrap();
    let refused_by = |time: u32, bits: u32, version: i32, clock_seconds: i64| {
        let mut context = context_at(TESTNET4, PERIOD_START - 1, branch.as_slice());
        context.current_time = UnixTimeSeconds::new(clock_seconds);
        let header = header_with(time, bits, version);
        let violation = violation_of(check_contextual_header(&header, &context));
        violation.rule().identifier
    };
    let after_everything = i64::from(PARENT_TIME);
    let before_everything = 0;

    // The time of the median is also more than 600 seconds before the parent's.
    let bits_and_median = refused_by(MEDIAN_TIME, good_bits + 1, 4, after_everything);
    let median_and_timewarp = refused_by(MEDIAN_TIME, good_bits, 4, after_everything);
    let timewarp_and_clock = refused_by(MEDIAN_TIME + 1, good_bits, 4, before_everything);
    let clock_and_version = refused_by(PARENT_TIME, good_bits, 1, before_everything);

    assert_eq!(bits_and_median, "CONSENSUS-HEADER-006");
    assert_eq!(median_and_timewarp, "CONSENSUS-HEADER-007");
    assert_eq!(timewarp_and_clock, "CONSENSUS-HEADER-008");
    assert_eq!(clock_and_version, "CONSENSUS-HEADER-009");
}

#[test]
fn breaking_a_missing_ancestor_is_a_context_error_not_a_verdict() {
    let sample = sample();
    let candidate = sample.candidate(SampleCase::InsidePeriod);
    let empty = SparseAncestry::default();
    let context = sample_context(&candidate, &empty);
    assert_eq!(
        check_header(&candidate.header, &context),
        Err(HeaderCheckError::Context(ContextError::MissingAncestor {
            height: BlockHeight::new(candidate.height - 1),
        }))
    );
}

#[test]
fn breaking_a_parent_at_the_last_height_leaves_no_height_for_the_header() {
    let branch = mainnet_branch_at_the_limit();
    let context = context_at(MAINNET, u32::MAX, &branch);
    let header = header_with(0, LIMIT_BITS, 4);
    let parent_height = BlockHeight::new(u32::MAX);
    assert_eq!(
        check_contextual_header(&header, &context),
        Err(HeaderCheckError::Context(ContextError::HeightOverflow {
            parent_height
        }))
    );
}

#[test]
fn neutral_the_rules_never_read_above_the_parent() {
    let sample = sample();
    for candidate in &sample.candidates {
        let recording = RecordingAncestry::new(&sample.ancestors);
        let context = context_at(TESTNET4, candidate.height - 1, &recording);
        assert_eq!(check_header(&candidate.header, &context), Ok(()));
        let highest_read = recording.heights_read.borrow().last().copied();
        assert_eq!(
            highest_read,
            Some(candidate.height - 1),
            "{}",
            candidate.case.name()
        );
    }
}

#[test]
fn neutral_the_clock_decides_only_the_time_rule() {
    let sample = sample();
    let candidate = sample.candidate(SampleCase::AfterMinimumDifficulty);
    let mut altered = candidate.header;
    altered.bits = LIMIT_BITS;
    for current_seconds in [
        i64::from(candidate.header.time),
        DATASET_SYNC_TIME.seconds(),
        i64::MAX,
    ] {
        let mut context = sample_context(&candidate, &sample.ancestors);
        context.current_time = UnixTimeSeconds::new(current_seconds);
        assert_eq!(check_header(&candidate.header, &context), Ok(()));
        let violation = violation_of(check_contextual_header(&altered, &context));
        assert_eq!(violation.rule().identifier, "CONSENSUS-HEADER-006");
    }
    let mut context = sample_context(&candidate, &sample.ancestors);
    context.current_time = UnixTimeSeconds::new(i64::MIN);
    let violation = violation_of(check_header(&candidate.header, &context));
    assert_eq!(violation.rule().identifier, "CONSENSUS-HEADER-009");
}

#[test]
fn neutral_mainnet_has_no_twenty_minute_exception() {
    let branch = steady_branch(100, 1_300_000_000, 600, 0x1c05_a3f4);
    let context = context_at(MAINNET, 99, branch.as_slice());
    let one_hour_late = branch[99].time + 3_600;
    assert_eq!(expected_bits(one_hour_late, &context), Ok(0x1c05_a3f4));
}

#[test]
fn neutral_regtest_never_retargets() {
    let branch = steady_branch(144, 1_296_688_602, 1, 0x207f_ffff);
    let context = context_at(&NetworkParameters::REGTEST, 143, branch.as_slice());
    assert_eq!(
        expected_bits(branch[143].time + 1, &context),
        Ok(0x207f_ffff)
    );
}

/// The same real header, with testnet3's rules: without BIP94 the retarget reads the
/// period's last block, a minimum-difficulty block, and asks for the block storm's
/// easy target instead of the real difficulty.
#[test]
fn inverse_bip94_and_testnet3_disagree_on_a_retarget_after_minimum_difficulty() {
    let sample = sample();
    let candidate = sample.candidate(SampleCase::RetargetAfterMinimumDifficulty);
    let testnet3_context = context_at(
        &NetworkParameters::TESTNET3,
        candidate.height - 1,
        &sample.ancestors,
    );
    let testnet3_bits = expected_bits(candidate.header.time, &testnet3_context).unwrap();
    assert_ne!(testnet3_bits, candidate.header.bits);
    let testnet3_target = bitcoin2050_consensus::decode_compact(testnet3_bits).value;
    let testnet4_target = bitcoin2050_consensus::decode_compact(candidate.header.bits).value;
    assert!(
        testnet3_target > testnet4_target,
        "the block storm's target is easier"
    );
    let testnet4_context = sample_context(&candidate, &sample.ancestors);
    assert_eq!(
        expected_bits(candidate.header.time, &testnet4_context),
        Ok(candidate.header.bits)
    );
}

/// Regtest without and with `-test=bip94`: the same period start, 601 seconds before
/// its parent, passes, then is a timewarp.
#[test]
fn inverse_the_timewarp_rule_follows_bip94() {
    let branch = steady_branch(144, 1_296_688_602, 1_000, 0x207f_ffff);
    let header = header_with(branch[143].time - 601, 0x207f_ffff, 4);
    let without_bip94 = NetworkParameters::REGTEST;
    let context_without_bip94 = context_at(&without_bip94, 143, branch.as_slice());
    assert_eq!(
        check_contextual_header(&header, &context_without_bip94),
        Ok(())
    );
    let with_bip94 = NetworkParameters::REGTEST.with_bip94(Bip94::Enforced);
    let context_with_bip94 = context_at(&with_bip94, 143, branch.as_slice());
    assert_eq!(
        violation_of(check_contextual_header(&header, &context_with_bip94))
            .rule()
            .identifier,
        "CONSENSUS-HEADER-008"
    );
}

#[test]
fn inverse_twenty_minutes_keeps_the_difficulty_and_one_second_more_drops_it() {
    let real_bits = 0x1c03_fffc;
    let branch = steady_branch(10, 1_715_000_000, 600, real_bits);
    let context = context_at(TESTNET4, 9, branch.as_slice());
    assert_eq!(
        expected_bits(branch[9].time + 1_200, &context),
        Ok(real_bits)
    );
    assert_eq!(
        expected_bits(branch[9].time + 1_201, &context),
        Ok(LIMIT_BITS)
    );
}

/// The walk back stops at a period's first block even when it carries the limit: it
/// never reaches into the period before.
#[test]
fn inverse_the_walk_back_stops_at_a_period_start_that_carries_the_limit() {
    let real_bits = 0x1c03_fffc;
    let mut branch = steady_branch(2020, 1_715_000_000, 600, real_bits);
    for ancestor in &mut branch[2016..] {
        ancestor.bits = LIMIT_BITS;
    }
    for network in [&NetworkParameters::TESTNET3, TESTNET4] {
        let context = context_at(network, 2019, branch.as_slice());
        assert_eq!(
            expected_bits(branch[2019].time + 600, &context),
            Ok(LIMIT_BITS)
        );
    }
    branch[2016].bits = real_bits;
    let context = context_at(TESTNET4, 2019, branch.as_slice());
    assert_eq!(
        expected_bits(branch[2019].time + 600, &context),
        Ok(real_bits)
    );
}

/// One violation of each rule, in the registry's order.
fn one_violation_per_rule() -> [HeaderRuleViolation; 12] {
    let height = BlockHeight::new(1);
    [
        HeaderRuleViolation::NegativeTarget { bits: 0 },
        HeaderRuleViolation::ZeroTarget { bits: 0 },
        HeaderRuleViolation::OverflowingTarget { bits: 0 },
        HeaderRuleViolation::TargetAboveLimit { bits: 0 },
        HeaderRuleViolation::HashAboveTarget {
            block_hash: bitcoin2050_primitives::BlockHash::default(),
            bits: 0,
        },
        HeaderRuleViolation::UnexpectedBits {
            height,
            bits: 0,
            expected_bits: 1,
        },
        HeaderRuleViolation::TimeNotAfterMedianTimePast {
            height,
            time: 0,
            median_time_past: 0,
        },
        HeaderRuleViolation::TimewarpAtPeriodStart {
            height,
            time: 0,
            parent_time: 601,
        },
        HeaderRuleViolation::TimeTooFarAhead {
            time: 7_201,
            current_time: UnixTimeSeconds::new(0),
        },
        HeaderRuleViolation::VersionBelow2AfterBip34 {
            height,
            version: -1,
        },
        HeaderRuleViolation::VersionBelow3AfterBip66 { height, version: 2 },
        HeaderRuleViolation::VersionBelow4AfterBip65 { height, version: 3 },
    ]
}

#[test]
fn derived_each_violation_names_its_rule_and_its_reason() {
    let violations = one_violation_per_rule();
    let expected_reasons = [
        "high-hash",
        "high-hash",
        "high-hash",
        "high-hash",
        "high-hash",
        "bad-diffbits",
        "time-too-old",
        "time-timewarp-attack",
        "time-too-new",
        "bad-version(0xffffffff)",
        "bad-version(0x00000002)",
        "bad-version(0x00000003)",
    ];
    for ((violation, rule), reason) in violations.iter().zip(HEADER_RULES).zip(expected_reasons) {
        assert_eq!(violation.rule(), rule);
        assert_eq!(violation.reject_reason(), reason);
        assert!(violation.reject_reason().starts_with(rule.reject_reason));
        assert!(violation.to_string().contains(rule.identifier));
        assert_eq!(violation.is_deterministic(), rule.deterministic);
    }
    let identifiers: BTreeSet<&str> = violations
        .iter()
        .map(|violation| violation.rule().identifier)
        .collect();
    assert_eq!(identifiers.len(), HEADER_RULES.len());
}

#[test]
fn derived_the_list_of_rules_names_each_with_its_reason() {
    let rules = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/RULES.md")).unwrap();
    for rule in HEADER_RULES {
        let row_start = format!("| `{}` |", rule.identifier);
        let row = rules
            .lines()
            .find(|line| line.starts_with(&row_start))
            .unwrap_or_else(|| panic!("RULES.md has no row for {}", rule.identifier));
        assert!(row.contains(&format!("`{}", rule.reject_reason)), "{row}");
    }
}

/// The last representable time: a header at `u32::MAX` is too new until the clock is
/// within two hours of it, and after eleven such blocks no header can follow, since
/// none can be later than the median.
#[test]
fn breaking_the_last_u32_time_ends_the_chain() {
    let branch = steady_branch(20, u32::MAX - 19, 1, LIMIT_BITS);
    let header = header_with(u32::MAX, LIMIT_BITS, 4);
    let mut context = context_at(MAINNET, 18, branch.as_slice());
    context.current_time = UnixTimeSeconds::new(i64::from(u32::MAX) - 7_201);
    assert_eq!(
        violation_of(check_contextual_header(&header, &context)),
        HeaderRuleViolation::TimeTooFarAhead {
            time: u32::MAX,
            current_time: context.current_time,
        }
    );
    context.current_time = UnixTimeSeconds::new(i64::from(u32::MAX) - 7_200);
    assert_eq!(check_contextual_header(&header, &context), Ok(()));
    let stuck = steady_branch(11, u32::MAX, 0, LIMIT_BITS);
    let stuck_context = context_at(MAINNET, 10, stuck.as_slice());
    assert_eq!(median_time_past(&stuck_context), Ok(u32::MAX));
    assert_eq!(
        violation_of(check_contextual_header(&header, &stuck_context)),
        HeaderRuleViolation::TimeNotAfterMedianTimePast {
            height: BlockHeight::new(11),
            time: u32::MAX,
            median_time_past: u32::MAX,
        }
    );
}

/// Near the genesis block the median reads fewer than eleven blocks: the upper middle of what
/// there is.
#[test]
fn derived_the_median_near_the_genesis_block_reads_what_there_is() {
    let branch = [
        AncestorHeader {
            time: 100,
            bits: LIMIT_BITS,
        },
        AncestorHeader {
            time: 50,
            bits: LIMIT_BITS,
        },
        AncestorHeader {
            time: 70,
            bits: LIMIT_BITS,
        },
    ];
    assert_eq!(
        median_time_past(&context_at(MAINNET, 0, &branch[..1])),
        Ok(100)
    );
    assert_eq!(
        median_time_past(&context_at(MAINNET, 1, &branch[..2])),
        Ok(100)
    );
    assert_eq!(
        median_time_past(&context_at(MAINNET, 2, &branch[..])),
        Ok(70)
    );
}

/// The list that a program fills as the headers come answers like the slice of it.
#[test]
fn derived_a_list_of_headers_answers_as_its_slice() {
    use bitcoin2050_consensus::HeaderAncestry;

    let list: Vec<AncestorHeader> = (0..3)
        .map(|time| AncestorHeader {
            time,
            bits: 0x207f_ffff,
        })
        .collect();
    for height in 0..4 {
        let height = BlockHeight::new(height);
        assert_eq!(list.header_at(height), list.as_slice().header_at(height));
    }
}

/// The messages say what failed and where, for the node's log.
#[test]
fn derived_error_messages_name_the_rule_or_the_missing_context() {
    let height = BlockHeight::new(2016);
    let violation = HeaderRuleViolation::UnexpectedBits {
        height,
        bits: 0x1d00_ffff,
        expected_bits: 0x1c03_fffc,
    };
    let invalid_message = HeaderCheckError::Invalid(violation).to_string();
    assert!(invalid_message.starts_with("invalid header: CONSENSUS-HEADER-006 (bad-diffbits)"));
    assert!(
        invalid_message.contains("0x1c03fffc is expected at height 2016"),
        "{invalid_message}"
    );
    let missing = ContextError::MissingAncestor { height };
    assert_eq!(
        HeaderCheckError::Context(missing).to_string(),
        "no verdict: the ancestry holds no header at height 2016"
    );
    let overflow = ContextError::HeightOverflow {
        parent_height: BlockHeight::new(u32::MAX),
    };
    assert_eq!(
        overflow.to_string(),
        "no height follows the parent's, 4294967295"
    );
    let retarget = ContextError::RetargetOverflow {
        base_bits: 0x2100_ffff,
    };
    assert_eq!(
        retarget.to_string(),
        "the retarget from bits 0x2100ffff needs more than 256 bits"
    );
}

/// Whoever asks why reads the fault and its values: numbers as everybody writes them, and nothing of Rust.
fn assert_explained(violation: HeaderRuleViolation, explanation: &str) {
    assert_eq!(violation.explanation(), explanation);
    let start = format!(
        "{} ({}): {explanation}",
        violation.rule().identifier,
        violation.reject_reason()
    );
    let message = violation.to_string();
    assert!(message.starts_with(&start), "{message}");
    assert_eq!(
        HeaderCheckError::Invalid(violation).explanation(),
        explanation
    );
}

/// A person reads it: each number once, and nothing written as Rust keeps it.
#[test]
fn derived_the_message_of_a_refusal_ends_with_its_explanation() {
    let violation = HeaderRuleViolation::UnexpectedBits {
        height: BlockHeight::new(2016),
        bits: 0x1d00_ffff,
        expected_bits: 0x1c03_fffc,
    };
    assert_eq!(
        HeaderCheckError::Invalid(violation).to_string(),
        "invalid header: CONSENSUS-HEADER-006 (bad-diffbits): its difficulty is 0x1d00ffff, and \
         0x1c03fffc is expected at height 2016"
    );
}

#[test]
fn derived_what_is_missing_to_judge_a_header_is_said_in_words() {
    let missing = ContextError::MissingAncestor {
        height: BlockHeight::new(2016),
    };
    assert_eq!(
        HeaderCheckError::Context(missing).explanation(),
        "the ancestry holds no header at height 2016"
    );
}

#[test]
fn derived_each_fault_of_a_difficulty_is_explained_in_words() {
    assert_explained(
        HeaderRuleViolation::NegativeTarget { bits: 0x0180_0001 },
        "its difficulty 0x01800001 stands for a negative target",
    );
    assert_explained(
        HeaderRuleViolation::ZeroTarget { bits: 0 },
        "its difficulty 0x00000000 stands for a target of zero",
    );
    assert_explained(
        HeaderRuleViolation::OverflowingTarget { bits: 0xff00_ffff },
        "its difficulty 0xff00ffff stands for a target of more than 256 bits",
    );
    assert_explained(
        HeaderRuleViolation::TargetAboveLimit { bits: 0x207f_ffff },
        "its difficulty 0x207fffff is lower than this network allows",
    );
    assert_explained(
        HeaderRuleViolation::HashAboveTarget {
            block_hash: bitcoin2050_primitives::BlockHash::from_hash(Hash256::from_bytes(
                [0x11; 32],
            )),
            bits: 0x1d00_ffff,
        },
        "its hash 1111111111111111111111111111111111111111111111111111111111111111 is above the \
         target of its difficulty 0x1d00ffff: the work was not done",
    );
    assert_explained(
        HeaderRuleViolation::UnexpectedBits {
            height: BlockHeight::new(840_000),
            bits: 0x1d00_ffff,
            expected_bits: 0x1703_4219,
        },
        "its difficulty is 0x1d00ffff, and 0x17034219 is expected at height 840000",
    );
}

#[test]
fn derived_each_fault_of_a_time_is_explained_in_words() {
    let height = BlockHeight::new(840_000);
    let time = 1_700_000_000;
    assert_explained(
        HeaderRuleViolation::TimeNotAfterMedianTimePast {
            height,
            time,
            median_time_past: 1_700_000_001,
        },
        "its time 1700000000 is not after 1700000001, the median of the 11 blocks before it",
    );
    assert_explained(
        HeaderRuleViolation::TimewarpAtPeriodStart {
            height,
            time,
            parent_time: 1_700_000_601,
        },
        "it starts a period of difficulty, and its time 1700000000 is more than 600 seconds before \
         1700000601, that of the block before it",
    );
    assert_explained(
        HeaderRuleViolation::TimeTooFarAhead {
            time,
            current_time: UnixTimeSeconds::new(1_699_992_799),
        },
        "its time 1700000000 is more than two hours after the clock, 1699992799: it may be good later",
    );
}

#[test]
fn derived_each_fault_of_a_version_is_explained_in_words() {
    let height = BlockHeight::new(840_000);
    let faults = [
        HeaderRuleViolation::VersionBelow2AfterBip34 { height, version: 1 },
        HeaderRuleViolation::VersionBelow3AfterBip66 { height, version: 2 },
        HeaderRuleViolation::VersionBelow4AfterBip65 { height, version: 3 },
    ];
    for (version, violation) in (1..).zip(faults) {
        let expected = version + 1;
        assert_explained(
            violation,
            &format!(
                "its version is {version}, and {expected} at least is expected at height 840000"
            ),
        );
    }
}

/// A header refused has a reason; one that could not be judged has none.
#[test]
fn neutral_a_context_that_cannot_answer_gives_no_reason() {
    let refused = HeaderCheckError::Invalid(HeaderRuleViolation::ZeroTarget { bits: 0 });
    let not_judged = HeaderCheckError::Context(ContextError::MissingAncestor {
        height: BlockHeight::new(7),
    });

    assert_eq!(refused.reject_reason().as_deref(), Some("high-hash"));
    assert_eq!(not_judged.reject_reason(), None);
}

/// A base target no valid chain holds (above 2^256 / (4 * two weeks)) makes the retarget
/// overflow: refused as a context error, and never wrapped.
#[test]
fn breaking_a_retarget_from_an_impossible_base_fails_closed() {
    let impossible_bits = 0x2100_ffff;
    let mut branch = steady_branch(2016, 1_715_000_000, 600, impossible_bits);
    branch[2015].time = branch[0].time + 5_000_000;
    let context = context_at(MAINNET, 2015, branch.as_slice());
    assert_eq!(
        expected_bits(branch[2015].time + 600, &context),
        Err(ContextError::RetargetOverflow {
            base_bits: impossible_bits
        })
    );
}

#[test]
fn derived_the_sample_holds_one_header_per_difficulty_path() {
    let sample = sample();
    let cases: BTreeSet<SampleCase> = sample
        .candidates
        .iter()
        .map(|candidate| candidate.case)
        .collect();
    assert_eq!(cases.len(), sample.candidates.len());
    assert!(cases.contains(&SampleCase::RetargetAfterMinimumDifficulty));
    assert!(cases.contains(&SampleCase::AfterMinimumDifficulty));
}

/// The sample holds a real header for each path but one: testnet4 never had a period of more than eight weeks. That path is
/// played here on a chain built by hand: the target grows four times, and no more.
#[test]
fn derived_the_one_path_without_a_real_header_grows_the_target_four_times() {
    const FOUR_TIMES_TWO_WEEKS_SECONDS: u32 = 4 * 14 * 24 * 60 * 60;
    let sampled: BTreeSet<SampleCase> = sample()
        .candidates
        .iter()
        .map(|candidate| candidate.case)
        .collect();
    assert_eq!(
        sampled,
        BTreeSet::from([
            SampleCase::FirstBlock,
            SampleCase::InsidePeriod,
            SampleCase::MinimumDifficulty,
            SampleCase::AfterMinimumDifficulty,
            SampleCase::RetargetAfterMinimumDifficulty,
            SampleCase::Retarget,
            SampleCase::RetargetClampedUp,
            SampleCase::RetargetEarlierThanParent,
        ])
    );

    let mut branch = steady_branch(2_016, 1_715_000_000, 600, 0x1b01_0000);
    for period_seconds in [
        FOUR_TIMES_TWO_WEEKS_SECONDS,
        FOUR_TIMES_TWO_WEEKS_SECONDS + 1,
        10 * FOUR_TIMES_TWO_WEEKS_SECONDS,
    ] {
        branch[2_015].time = branch[0].time + period_seconds;
        let context = context_at(TESTNET4, 2_015, branch.as_slice());
        assert_eq!(
            expected_bits(branch[2_015].time + 600, &context),
            Ok(0x1b04_0000),
            "{period_seconds}"
        );
    }
}

proptest! {
    #![proptest_config(from_the_same_seed())]

    /// A second reference for the mainnet retarget: rust-bitcoin's
    /// `CompactTarget::from_next_work_required`, on any valid base and any duration.
    #[test]
    fn derived_mainnet_retargets_agree_with_rust_bitcoin(
        base_exponent in 3_u32..=0x1d,
        base_mantissa in 0x8000_u32..=0x7f_ffff,
        first_time in proptest::prelude::any::<u32>(),
        last_time in proptest::prelude::any::<u32>(),
    ) {
        let base_bits = (base_exponent << 24) | base_mantissa;
        let base_target = bitcoin2050_consensus::decode_compact(base_bits).value;
        proptest::prop_assume!(!base_target.is_zero() && base_target <= MAINNET.proof_of_work_limit());
        let mut ancestry = SparseAncestry::default();
        ancestry.headers.insert(0, AncestorHeader { time: first_time, bits: base_bits });
        ancestry.headers.insert(2015, AncestorHeader { time: last_time, bits: base_bits });
        let context = context_at(MAINNET, 2015, &ancestry);
        let ours = expected_bits(last_time, &context).unwrap();
        let duration = i64::from(last_time) - i64::from(first_time);
        let duration_or_quarter = u64::try_from(duration).unwrap_or(302_400);
        let reference = bitcoin::pow::CompactTarget::from_next_work_required(
            bitcoin::pow::CompactTarget::from_consensus(base_bits),
            duration_or_quarter,
            bitcoin::params::Params::MAINNET,
        );
        prop_assert_eq!(ours, reference.to_consensus());
    }
}
