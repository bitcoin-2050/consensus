// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules of a block that depend on where it is in the chain:
//!
//! - `CONSENSUS-BLOCK-006`: every transaction is final at the block's height and at the
//!   median time past of the previous block (BIP113), `bad-txns-nonfinal`;
//! - `CONSENSUS-BLOCK-004`: the coinbase's script starts with the block's height
//!   (BIP34), `bad-cb-height`.
//!
//! The witness commitment and the weight of a block are not checked here.

use std::fmt;

use bitcoin2050_primitives::{Block, BlockView, InputView, Transaction, TransactionView};

use crate::header::error::ContextError;
use crate::network::NetworkParameters;
use crate::units::{BlockHeight, UnixTimeSeconds};

/// A lock time below this is a height, at or above it a time: Tue Nov 5 00:53:20 1985 UTC.
pub const LOCKTIME_THRESHOLD: u32 = 500_000_000;
/// An input with this sequence opts out of the lock time.
pub const SEQUENCE_FINAL: u32 = 0xffff_ffff;
/// The lock time that never locks.
const NO_LOCK_TIME: u32 = 0;
/// `OP_0`, which pushes the number zero.
const OP_0: u8 = 0x00;
/// `OP_1`; `OP_1` to `OP_16` push the numbers 1 to 16.
const OP_1: u8 = 0x51;
/// The largest number a single opcode pushes (`OP_16`).
const LARGEST_SMALL_NUMBER: u32 = 16;
/// The sign bit of the last byte of a script number.
const SCRIPT_NUMBER_SIGN_BIT: u8 = 0x80;

/// One contextual block rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BlockRule {
    /// Stable identifier, `CONSENSUS-BLOCK-NNN`.
    pub identifier: &'static str,
    /// What the rule requires, in one sentence.
    pub statement: &'static str,
    /// The network's reject reason.
    pub reject_reason: &'static str,
    /// The BIP that brought the rule or changed it, for the rules that came after the first
    /// software.
    pub bip: Option<u16>,
}

/// CONSENSUS-BLOCK-006: every transaction is final (BIP113).
pub const TRANSACTIONS_FINAL: BlockRule = BlockRule {
    identifier: "CONSENSUS-BLOCK-006",
    statement: "Every transaction of the block is final at its height and at the median time \
                past of the previous block once CSV is buried, at the block's time before.",
    reject_reason: "bad-txns-nonfinal",
    bip: Some(113),
};

/// CONSENSUS-BLOCK-004: the coinbase starts with the block's height (BIP34).
pub const COINBASE_HEIGHT: BlockRule = BlockRule {
    identifier: "CONSENSUS-BLOCK-004",
    statement: "Once BIP34 is buried, the coinbase's script starts with the block's height \
                pushed as a script number.",
    reject_reason: "bad-cb-height",
    bip: Some(34),
};

/// The contextual block rules, in the order nodes evaluate them.
pub const BLOCK_RULES: [&BlockRule; 2] = [&TRANSACTIONS_FINAL, &COINBASE_HEIGHT];

/// A contextual block rule broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockRuleViolation {
    /// A transaction is not final.
    NonFinalTransaction {
        /// Its position in the block.
        transaction_position: usize,
    },
    /// The coinbase does not start with the block's height, or the block has no coinbase
    /// input to carry it.
    CoinbaseHeightMismatch,
}

impl BlockRuleViolation {
    /// The rule broken.
    #[must_use]
    pub const fn rule(&self) -> &'static BlockRule {
        match self {
            BlockRuleViolation::NonFinalTransaction { .. } => &TRANSACTIONS_FINAL,
            BlockRuleViolation::CoinbaseHeightMismatch => &COINBASE_HEIGHT,
        }
    }

    /// The network's reject reason.
    #[must_use]
    pub const fn reject_reason(&self) -> &'static str {
        self.rule().reject_reason
    }
}

impl fmt::Display for BlockRuleViolation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockRuleViolation::NonFinalTransaction {
                transaction_position,
            } => write!(
                formatter,
                "the lock time of transaction {transaction_position} has not passed"
            ),
            BlockRuleViolation::CoinbaseHeightMismatch => {
                write!(
                    formatter,
                    "the coinbase does not start with the height of the block"
                )
            }
        }
    }
}

impl std::error::Error for BlockRuleViolation {}

/// Why [`check_contextual_block`] did not accept a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockCheckError {
    /// The block breaks a rule: it is invalid.
    Invalid(BlockRuleViolation),
    /// The context cannot answer: no verdict on the block.
    Context(ContextError),
}

impl BlockCheckError {
    /// The reason nodes give when they refuse the block; `None` when the context could not answer, which says nothing
    /// about the block.
    #[must_use]
    pub const fn reject_reason(&self) -> Option<&'static str> {
        match self {
            BlockCheckError::Invalid(violation) => Some(violation.reject_reason()),
            BlockCheckError::Context(_) => None,
        }
    }
}

impl From<BlockRuleViolation> for BlockCheckError {
    fn from(violation: BlockRuleViolation) -> Self {
        BlockCheckError::Invalid(violation)
    }
}

impl From<ContextError> for BlockCheckError {
    fn from(context_error: ContextError) -> Self {
        BlockCheckError::Context(context_error)
    }
}

impl fmt::Display for BlockCheckError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockCheckError::Invalid(violation) => write!(formatter, "invalid block: {violation}"),
            BlockCheckError::Context(context_error) => {
                write!(formatter, "no verdict: {context_error}")
            }
        }
    }
}

impl std::error::Error for BlockCheckError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BlockCheckError::Invalid(violation) => Some(violation),
            BlockCheckError::Context(context_error) => Some(context_error),
        }
    }
}

/// What the contextual block rules read beside the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockContext<'network> {
    /// The network's parameters.
    pub network: &'network NetworkParameters,
    /// The block's height.
    pub height: BlockHeight,
    /// The block's own header time.
    pub block_time: UnixTimeSeconds,
    /// The median time past of the previous block; `None` for the genesis block, and only for it:
    /// once CSV is buried, a block is not judged without it.
    pub parent_median_time_past: Option<UnixTimeSeconds>,
}

impl BlockContext<'_> {
    /// The time a lock time is judged against: the previous block's median time past
    /// once CSV is buried (BIP113), the block's own time before.
    ///
    /// # Errors
    ///
    /// [`ContextError::MissingParentMedianTime`] when that median is needed and not given. The
    /// block's own time, later, would let in a payment that is still locked.
    pub fn lock_time_cutoff(&self) -> Result<UnixTimeSeconds, ContextError> {
        let is_csv_buried = self.height.value() >= self.network.csv_height().value();
        if !is_csv_buried {
            return Ok(self.block_time);
        }
        self.parent_median_time_past
            .ok_or(ContextError::MissingParentMedianTime {
                height: self.height,
            })
    }
}

/// Applies the contextual block rules to `block`, in the order nodes evaluate them.
///
/// # Errors
///
/// [`BlockCheckError::Invalid`] with the first rule broken, or [`BlockCheckError::Context`] if the
/// context lacks the median time past of the previous block.
pub fn check_contextual_block(
    block: &BlockView<'_>,
    context: &BlockContext<'_>,
) -> Result<(), BlockCheckError> {
    let lock_time_cutoff = context.lock_time_cutoff()?;
    let is_final = |transaction: &TransactionView<'_>| {
        is_final_transaction(transaction, context.height, lock_time_cutoff)
    };
    check_all_final(block.transactions.iter().map(is_final))?;
    if is_bip34_buried(context) {
        check_coinbase_height(block, context.height)?;
    }
    Ok(())
}

/// [`check_contextual_block`] for a block held decoded, whose bytes need not be read again.
///
/// # Errors
///
/// [`BlockCheckError::Invalid`] with the first rule broken, or [`BlockCheckError::Context`] if the
/// context lacks the median time past of the previous block.
pub fn check_contextual_decoded_block(
    block: &Block,
    context: &BlockContext<'_>,
) -> Result<(), BlockCheckError> {
    let lock_time_cutoff = context.lock_time_cutoff()?;
    let is_final = |transaction: &Transaction| {
        let sequences = transaction.inputs.iter().map(|input| input.sequence);
        let lock_time = transaction.lock_time;
        is_final_lock_time(lock_time, sequences, context.height, lock_time_cutoff)
    };
    check_all_final(block.transactions.iter().map(is_final))?;
    if is_bip34_buried(context) {
        let coinbase_input = block
            .transactions
            .first()
            .and_then(|coinbase| coinbase.inputs.first());
        let coinbase_script = coinbase_input.map(|input| input.script_sig.as_slice());
        check_height_written(coinbase_script, context.height)?;
    }
    Ok(())
}

/// Refuses the first transaction that is not final; `are_final` is in block order.
fn check_all_final(are_final: impl Iterator<Item = bool>) -> Result<(), BlockRuleViolation> {
    let mut positions = are_final.enumerate();
    match positions.find(|(_position, is_final)| !is_final) {
        None => Ok(()),
        Some((transaction_position, _is_final)) => Err(BlockRuleViolation::NonFinalTransaction {
            transaction_position,
        }),
    }
}

fn is_bip34_buried(context: &BlockContext<'_>) -> bool {
    context.height.value() >= context.network.bip34_height().value()
}

/// Whether `transaction` is final in a block at `height` whose lock times are judged against
/// `lock_time_cutoff` (`CONSENSUS-BLOCK-006`): no lock time, a lock time already passed, or
/// every input opting out.
#[must_use]
pub fn is_final_transaction(
    transaction: &TransactionView<'_>,
    height: BlockHeight,
    lock_time_cutoff: UnixTimeSeconds,
) -> bool {
    let sequences = transaction.inputs().iter().map(InputView::sequence);
    is_final_lock_time(transaction.lock_time(), sequences, height, lock_time_cutoff)
}

/// [`is_final_transaction`] for a transaction held in another form: its lock time, and the sequence
/// of each of its inputs.
///
/// A lock time below [`LOCKTIME_THRESHOLD`] is a height, and is judged against `height`; from there on it is a time in
/// seconds, judged against `lock_time_cutoff`.
#[must_use]
pub fn is_final_lock_time(
    lock_time: u32,
    input_sequences: impl IntoIterator<Item = u32>,
    height: BlockHeight,
    lock_time_cutoff: UnixTimeSeconds,
) -> bool {
    if lock_time == NO_LOCK_TIME {
        return true;
    }
    let lock_time_reference = if lock_time < LOCKTIME_THRESHOLD {
        i64::from(height.value())
    } else {
        lock_time_cutoff.seconds()
    };
    if i64::from(lock_time) < lock_time_reference {
        return true;
    }
    input_sequences
        .into_iter()
        .all(|sequence| sequence == SEQUENCE_FINAL)
}

/// Checks that the coinbase of `block`, at `height`, starts with the height pushed as a
/// script number (`CONSENSUS-BLOCK-004`).
///
/// # Errors
///
/// [`BlockRuleViolation::CoinbaseHeightMismatch`] otherwise, or when the block has no
/// coinbase input.
pub fn check_coinbase_height(
    block: &BlockView<'_>,
    height: BlockHeight,
) -> Result<(), BlockRuleViolation> {
    let coinbase_input = block
        .transactions
        .first()
        .and_then(|coinbase| coinbase.inputs().first());
    check_height_written(coinbase_input.map(InputView::script_sig), height)
}

/// Checks that `coinbase_script`, `None` for a coinbase without an input, starts with `height`.
fn check_height_written(
    coinbase_script: Option<&[u8]>,
    height: BlockHeight,
) -> Result<(), BlockRuleViolation> {
    match coinbase_script {
        Some(script) if starts_with_height(script, height) => Ok(()),
        Some(_) | None => Err(BlockRuleViolation::CoinbaseHeightMismatch),
    }
}

/// Whether the script of a coinbase starts with `height` (BIP34).
#[must_use]
pub fn starts_with_height(coinbase_script: &[u8], height: BlockHeight) -> bool {
    coinbase_script.starts_with(&height_push(height))
}

/// The script that pushes `height`: `OP_0` for zero, `OP_1` to `OP_16` for 1 to 16, otherwise a
/// push of the shortest little-endian script number, with a zero byte added when the top bit
/// would read as a sign.
#[must_use]
pub fn height_push(height: BlockHeight) -> Vec<u8> {
    let value = height.value();
    if value == 0 {
        return vec![OP_0];
    }
    if value <= LARGEST_SMALL_NUMBER {
        let small_number = u8::try_from(value).unwrap_or(0);
        return vec![OP_1.saturating_add(small_number.saturating_sub(1))];
    }
    let mut number_bytes = value.to_le_bytes().to_vec();
    while number_bytes.last() == Some(&0) {
        number_bytes.pop();
    }
    let top_byte = number_bytes.last().copied().unwrap_or(0);
    if top_byte & SCRIPT_NUMBER_SIGN_BIT != 0 {
        number_bytes.push(0);
    }
    let push_length = u8::try_from(number_bytes.len()).unwrap_or(0);
    let mut script = Vec::with_capacity(number_bytes.len().saturating_add(1));
    script.push(push_length);
    script.extend_from_slice(&number_bytes);
    script
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        Block, BlockView, ByteReader, Transaction, TransactionEncoding, TransactionInput,
    };

    use super::{
        BLOCK_RULES, BlockCheckError, BlockContext, BlockRuleViolation, COINBASE_HEIGHT,
        LOCKTIME_THRESHOLD, SEQUENCE_FINAL, check_contextual_block, check_contextual_decoded_block,
        height_push, is_final_lock_time, starts_with_height,
    };
    use crate::header::error::ContextError;
    use crate::network::NetworkParameters;
    use crate::units::{BlockHeight, UnixTimeSeconds};

    const MEDIAN_TIME_PAST: i64 = 1_700_000_000;

    /// A transaction of one input of `sequence`, one empty output, and `lock_time`.
    fn transaction(script_sig: &[u8], sequence: u32, lock_time: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&2_i32.to_le_bytes());
        bytes.push(1);
        bytes.extend_from_slice(&[0x11; 32]);
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.push(u8::try_from(script_sig.len()).unwrap());
        bytes.extend_from_slice(script_sig);
        bytes.extend_from_slice(&sequence.to_le_bytes());
        bytes.push(1);
        bytes.extend_from_slice(&0_u64.to_le_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&lock_time.to_le_bytes());
        bytes
    }

    /// A block of a header of zeros and `transactions`; only the rules of this module
    /// read it, none of which looks at the header.
    fn block(transactions: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![0; 80];
        bytes.push(u8::try_from(transactions.len()).unwrap());
        for transaction_bytes in transactions {
            bytes.extend_from_slice(transaction_bytes);
        }
        bytes
    }

    fn context(height: u32) -> BlockContext<'static> {
        BlockContext {
            network: &NetworkParameters::TESTNET4,
            height: BlockHeight::new(height),
            block_time: UnixTimeSeconds::new(MEDIAN_TIME_PAST + 3600),
            parent_median_time_past: Some(UnixTimeSeconds::new(MEDIAN_TIME_PAST)),
        }
    }

    fn check(block_bytes: &[u8], height: u32) -> Result<(), BlockRuleViolation> {
        let view = BlockView::decode(&mut ByteReader::new(block_bytes)).unwrap();
        check_contextual_block(&view, &context(height)).map_err(violation_of)
    }

    /// The rule broken, from the error of a context that holds all that the rules ask for.
    fn violation_of(error: BlockCheckError) -> BlockRuleViolation {
        match error {
            BlockCheckError::Invalid(violation) => violation,
            BlockCheckError::Context(context_error) => panic!("no verdict: {context_error}"),
        }
    }

    fn coinbase(height: u32) -> Vec<u8> {
        let mut script_sig = height_push(BlockHeight::new(height));
        script_sig.push(0x00);
        transaction(&script_sig, SEQUENCE_FINAL, 0)
    }

    #[test]
    fn passing_a_coinbase_with_its_height_and_final_transactions_pass() {
        let spend_after_height = transaction(&[0x51], 0, 1000);
        let spend_after_time = transaction(&[0x51], 0, 1_699_999_999);

        let verdict = check(
            &block(&[coinbase(166_861), spend_after_height, spend_after_time]),
            166_861,
        );

        assert_eq!(verdict, Ok(()));
    }

    #[test]
    fn breaking_a_lock_time_at_the_blocks_height_is_not_final() {
        let locked = transaction(&[0x51], 0, 166_861);

        let verdict = check(&block(&[coinbase(166_861), locked]), 166_861);

        assert_eq!(
            verdict,
            Err(BlockRuleViolation::NonFinalTransaction {
                transaction_position: 1
            })
        );
    }

    /// BIP113: a time lock is judged against the previous block's median time past, not
    /// against the block's own (later) time.
    #[test]
    fn breaking_a_time_lock_between_the_median_and_the_block_time_is_not_final() {
        let locked = transaction(&[0x51], 0, 1_700_000_001);

        let verdict = check(&block(&[coinbase(20), locked]), 20);

        assert_eq!(
            verdict.map_err(|violation| violation.reject_reason()),
            Err("bad-txns-nonfinal")
        );
    }

    #[test]
    fn breaking_a_coinbase_with_another_height_is_refused_with_its_reason() {
        let verdict = check(&block(&[coinbase(17)]), 18);

        assert_eq!(verdict, Err(BlockRuleViolation::CoinbaseHeightMismatch));
        assert_eq!(
            BlockRuleViolation::CoinbaseHeightMismatch.rule(),
            &COINBASE_HEIGHT
        );
    }

    /// Every coinbase with every spend, at heights before and after the rule on the coinbase: the verdict, its reason and its
    /// place included, does not depend on the form the block is held in.
    #[test]
    fn derived_a_decoded_block_gets_the_verdict_of_its_bytes() {
        let height = 166_861;
        let past = u32::try_from(MEDIAN_TIME_PAST - 1).unwrap();
        let no_input = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0].to_vec();
        let coinbases = [
            coinbase(height),
            coinbase(height + 1),
            transaction(&[], 0, 0),
            no_input,
        ];
        let mut refused_count = 0;
        for first in &coinbases {
            for lock_time in [0, height - 1, height, LOCKTIME_THRESHOLD, past, past + 1] {
                for sequence in [0, SEQUENCE_FINAL] {
                    let spend = transaction(&[0x51], sequence, lock_time);
                    let bytes = block(&[first.clone(), transaction(&[], 0, 0), spend]);
                    let decoded = Block::decode(&mut ByteReader::new(&bytes));
                    let Ok(view) = BlockView::decode(&mut ByteReader::new(&bytes)) else {
                        assert!(decoded.is_err());
                        continue;
                    };
                    for asked_height in [0, height] {
                        let context = context(asked_height);
                        let verdict = check_contextual_block(&view, &context);
                        let block = decoded.as_ref().unwrap();
                        assert_eq!(check_contextual_decoded_block(block, &context), verdict);
                        refused_count += usize::from(verdict.is_err());
                    }
                }
            }
        }
        assert!(
            refused_count > 0,
            "every block passed: nothing was compared"
        );
    }

    /// The rule on the fields alone gives the verdict of the rule on a transaction's bytes.
    #[test]
    fn derived_the_lock_time_alone_gets_the_verdict_of_its_transaction() {
        const HEIGHT: u32 = 500;
        let cutoff = UnixTimeSeconds::new(MEDIAN_TIME_PAST);
        let past = u32::try_from(MEDIAN_TIME_PAST - 1).unwrap();
        for lock_time in [0, HEIGHT - 1, HEIGHT, LOCKTIME_THRESHOLD, past, past + 1] {
            for sequence in [0, SEQUENCE_FINAL] {
                let bytes = transaction(&[], sequence, lock_time);
                let whole_block = check(&block(&[coinbase(HEIGHT), bytes]), HEIGHT);

                let is_final =
                    is_final_lock_time(lock_time, [sequence], BlockHeight::new(HEIGHT), cutoff);

                assert_eq!(is_final, whole_block.is_ok(), "{lock_time}, {sequence:#x}");
            }
        }
    }

    #[test]
    fn breaking_a_script_that_starts_with_another_height_is_refused() {
        let script = height_push(BlockHeight::new(500));

        assert!(starts_with_height(&script, BlockHeight::new(500)));
        assert!(!starts_with_height(&script, BlockHeight::new(501)));
        assert!(!starts_with_height(&[], BlockHeight::new(0)));
    }

    /// Every input opting out makes a locked transaction final, whatever its lock time.
    #[test]
    fn neutral_inputs_that_opt_out_make_any_lock_time_final() {
        let opted_out = transaction(&[0x51], SEQUENCE_FINAL, u32::MAX);

        assert_eq!(check(&block(&[coinbase(5), opted_out]), 5), Ok(()));
    }

    /// The lock time is compared strictly: one more than the height is still locked, one
    /// less is final, on both sides of the threshold.
    #[test]
    fn inverse_a_lock_time_one_below_the_reference_is_final_and_one_above_is_not() {
        let below_height = transaction(&[0x51], 0, 99);
        let at_height = transaction(&[0x51], 0, 100);
        let below_time = transaction(&[0x51], 0, LOCKTIME_THRESHOLD);

        assert_eq!(check(&block(&[coinbase(100), below_height]), 100), Ok(()));
        assert!(check(&block(&[coinbase(100), at_height]), 100).is_err());
        assert_eq!(check(&block(&[coinbase(100), below_time]), 100), Ok(()));
    }

    /// How the network writes a number in a script: small ones as opcodes, others as the shortest
    /// little-endian push, a zero byte added before a set sign bit.
    #[test]
    fn derived_heights_are_pushed_as_script_numbers() {
        assert_eq!(height_push(BlockHeight::new(0)), vec![0x00]);
        assert_eq!(height_push(BlockHeight::new(1)), vec![0x51]);
        assert_eq!(height_push(BlockHeight::new(16)), vec![0x60]);
        assert_eq!(height_push(BlockHeight::new(17)), vec![0x01, 0x11]);
        assert_eq!(height_push(BlockHeight::new(128)), vec![0x02, 0x80, 0x00]);
        assert_eq!(
            height_push(BlockHeight::new(166_861)),
            vec![0x03, 0xcd, 0x8b, 0x02]
        );
    }

    /// The verdict on mainnet, where the rules come one by one, the same for the bytes of a block and for the block decoded.
    fn check_on_mainnet(block_bytes: &[u8], height: u32) -> Result<(), BlockRuleViolation> {
        let context = BlockContext {
            network: &NetworkParameters::MAINNET,
            ..context(height)
        };
        let view = BlockView::decode(&mut ByteReader::new(block_bytes)).unwrap();
        let decoded = Block::decode(&mut ByteReader::new(block_bytes)).unwrap();
        let verdict = check_contextual_block(&view, &context);
        assert_eq!(check_contextual_decoded_block(&decoded, &context), verdict);
        verdict.map_err(violation_of)
    }

    /// Before block 419,328, a payment locked until a time between the median and the block's own is final.
    #[test]
    fn inverse_mainnet_judges_a_time_lock_by_the_time_of_the_block_until_bip113() {
        const FIRST_HEIGHT_OF_BIP113: u32 = 419_328;
        let locked = transaction(&[0x51], 0, 1_700_000_001);
        let block_at = |height| block(&[coinbase(height), locked.clone()]);
        let height_before = FIRST_HEIGHT_OF_BIP113 - 1;

        assert_eq!(
            check_on_mainnet(&block_at(height_before), height_before),
            Ok(())
        );
        assert_eq!(
            check_on_mainnet(&block_at(FIRST_HEIGHT_OF_BIP113), FIRST_HEIGHT_OF_BIP113),
            Err(BlockRuleViolation::NonFinalTransaction {
                transaction_position: 1
            })
        );
    }

    /// The verdicts on a block of mainnet at `height`, as bytes then decoded, when the median time of the block before is not
    /// given.
    fn verdicts_without_a_median(
        block_bytes: &[u8],
        height: u32,
    ) -> [Result<(), BlockCheckError>; 2] {
        let context = BlockContext {
            network: &NetworkParameters::MAINNET,
            parent_median_time_past: None,
            ..context(height)
        };
        let view = BlockView::decode(&mut ByteReader::new(block_bytes)).unwrap();
        let decoded = Block::decode(&mut ByteReader::new(block_bytes)).unwrap();
        [
            check_contextual_block(&view, &context),
            check_contextual_decoded_block(&decoded, &context),
        ]
    }

    /// The payment is still locked for the network, and the time of the block, later, would let it in.
    #[test]
    fn breaking_a_block_is_not_judged_without_the_median_time_of_the_one_before() {
        const HEIGHT: u32 = 800_000;
        let locked = transaction(&[0x51], 0, 1_700_000_001);

        let verdicts = verdicts_without_a_median(&block(&[coinbase(HEIGHT), locked]), HEIGHT);

        let missing = ContextError::MissingParentMedianTime {
            height: BlockHeight::new(HEIGHT),
        };
        assert_eq!(verdicts, [Err(BlockCheckError::Context(missing)); 2]);
    }

    /// The first block has none before it, and the median was not asked for before BIP113.
    #[test]
    fn neutral_a_block_from_before_bip113_is_judged_without_that_median() {
        const LAST_HEIGHT_BEFORE_BIP113: u32 = 419_327;
        for height in [0, LAST_HEIGHT_BEFORE_BIP113] {
            let past = transaction(&[0x51], 0, 1_700_000_001);
            let verdicts = verdicts_without_a_median(&block(&[coinbase(height), past]), height);
            assert_eq!(verdicts, [Ok(()); 2], "{height}");
        }
    }

    /// A block that was not judged has no reason to be refused, and the message says what is missing.
    #[test]
    fn derived_a_block_not_judged_has_no_reason_and_says_what_is_missing() {
        let refused = BlockCheckError::from(BlockRuleViolation::CoinbaseHeightMismatch);
        let not_judged = BlockCheckError::from(ContextError::MissingParentMedianTime {
            height: BlockHeight::new(800_000),
        });

        assert_eq!(refused.reject_reason(), Some("bad-cb-height"));
        assert_eq!(not_judged.reject_reason(), None);
        assert_eq!(
            refused.to_string(),
            "invalid block: the coinbase does not start with the height of the block"
        );
        assert_eq!(
            not_judged.to_string(),
            "no verdict: the median time past of the block before height 800000 is not given"
        );
    }

    /// Before block 227,931, a coinbase starts with whatever its miner wrote.
    #[test]
    fn inverse_mainnet_asks_for_the_height_in_the_coinbase_from_bip34_on() {
        const FIRST_HEIGHT_OF_BIP34: u32 = 227_931;
        let coinbase_of_no_height = transaction(&[0x04, 0xff, 0xff, 0x00, 0x1d], SEQUENCE_FINAL, 0);
        let block_bytes = block(&[coinbase_of_no_height]);

        assert_eq!(
            check_on_mainnet(&block_bytes, FIRST_HEIGHT_OF_BIP34 - 1),
            Ok(())
        );
        assert_eq!(
            check_on_mainnet(&block_bytes, FIRST_HEIGHT_OF_BIP34),
            Err(BlockRuleViolation::CoinbaseHeightMismatch)
        );
    }

    /// A transaction with an input for each of `sequences`, and `lock_time`.
    fn transaction_of_inputs(sequences: &[u32], lock_time: u32) -> Vec<u8> {
        let one_input = transaction(&[0x51], SEQUENCE_FINAL, lock_time);
        let mut spend = Transaction::decode_exact(&one_input).unwrap();
        let input = spend.inputs[0].clone();
        spend.inputs = sequences
            .iter()
            .map(|sequence| TransactionInput {
                sequence: *sequence,
                ..input.clone()
            })
            .collect();
        spend.encode(TransactionEncoding::WithWitness)
    }

    /// The lock goes when every input gives it up: one that still waits keeps it, wherever it is among the others.
    #[test]
    fn breaking_one_input_that_waits_keeps_the_lock_of_a_transaction_of_several() {
        const HEIGHT: u32 = 500_000;
        const WAITS: u32 = SEQUENCE_FINAL - 1;
        let verdict_of = |sequences: &[u32]| {
            let locked = transaction_of_inputs(sequences, HEIGHT);
            check_on_mainnet(&block(&[coinbase(HEIGHT), locked]), HEIGHT)
        };

        for sequences in [
            [WAITS, SEQUENCE_FINAL, SEQUENCE_FINAL],
            [SEQUENCE_FINAL, WAITS, SEQUENCE_FINAL],
            [SEQUENCE_FINAL, SEQUENCE_FINAL, WAITS],
        ] {
            assert_eq!(
                verdict_of(&sequences),
                Err(BlockRuleViolation::NonFinalTransaction {
                    transaction_position: 1
                }),
                "{sequences:?}"
            );
        }
        assert_eq!(verdict_of(&[SEQUENCE_FINAL; 3]), Ok(()));
    }

    /// The order of `RULES.md`: the locks of the transactions, then the height in the coinbase.
    #[test]
    fn derived_a_block_that_breaks_both_rules_is_refused_by_the_first() {
        let locked_for_good = transaction(&[0x51], 0, u32::MAX);
        let block_bytes = block(&[coinbase(17), locked_for_good]);

        assert_eq!(
            check_on_mainnet(&block_bytes, 800_000),
            Err(BlockRuleViolation::NonFinalTransaction {
                transaction_position: 1
            })
        );
    }

    #[test]
    fn derived_the_block_rules_keep_their_identifiers_and_their_order() {
        assert_eq!(BLOCK_RULES[0].identifier, "CONSENSUS-BLOCK-006");
        assert_eq!(BLOCK_RULES[1].identifier, "CONSENSUS-BLOCK-004");
        assert_eq!(BLOCK_RULES[1].reject_reason, "bad-cb-height");
    }

    #[test]
    fn derived_each_violation_says_which_transaction_or_what_is_missing() {
        let not_final = BlockRuleViolation::NonFinalTransaction {
            transaction_position: 7,
        };

        assert_eq!(
            not_final.to_string(),
            "the lock time of transaction 7 has not passed"
        );
        assert_eq!(
            BlockRuleViolation::CoinbaseHeightMismatch.to_string(),
            "the coinbase does not start with the height of the block"
        );
    }

    #[test]
    fn derived_the_list_of_rules_names_each_block_rule_with_its_reason() {
        let rules = include_str!("../RULES.md");
        for rule in BLOCK_RULES {
            let row_start = format!("| `{}` | `{}` |", rule.identifier, rule.reject_reason);

            assert!(rules.contains(&row_start), "RULES.md lacks {row_start}");
        }
    }
}
