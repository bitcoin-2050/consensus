# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.0

First version. Checks the headers of Bitcoin blocks against every rule of the network, and the rules of a block that depend on its height.

### Headers

- Check a header against every rule, from its proof of work to its version: `check_header`, `HeaderContext`.
- Check only the rules that depend on the headers before it: `check_contextual_header`.
- Check only the proof of work, of a header or of a hash that you already have: `check_proof_of_work`, `check_proof_of_work_of_hash`.
- Check only that a header is not too far ahead of a clock: `check_time_not_too_far_ahead`.
- Give the headers before it from a list, or from a store of your own: `HeaderAncestry`, `AncestorHeader`.
- Know which rule a header breaks, by the reason that nodes give or by a sentence: `HeaderRuleViolation`, `HeaderCheckError::explanation`.
- Tell a header refused for good from one that may be valid later: `HeaderRuleViolation::is_deterministic`, `Refusal`.
- Tell a broken rule from an old header that you did not give: `HeaderCheckError`, `ContextError`.
- List every rule of a header, in the order nodes evaluate them: `HEADER_RULES`, `HeaderRule`, `rules`.

### Rules of a header

- The target is not negative, not zero, and not too large: `TARGET_NOT_NEGATIVE`, `TARGET_NOT_ZERO`, `TARGET_NOT_OVERFLOWING`.
- The target is within the limit of the network: `TARGET_WITHIN_LIMIT`.
- The hash meets the target: `HASH_MEETS_TARGET`.
- The difficulty is the one expected at this height: `EXPECTED_BITS`.
- The time is after the median of the blocks before, and not too far ahead of your clock: `TIME_AFTER_MEDIAN_TIME_PAST`, `TIME_NOT_TOO_FAR_AHEAD`.
- The first block of a period does not go far back in time (BIP94, as on testnet4): `NO_TIMEWARP_AT_PERIOD_START`.
- The version is high enough once BIP34, BIP66 and BIP65 are active: `check_minimum_version`, `VERSION_AT_LEAST_2_AFTER_BIP34`.

### Blocks

- Check the rules of a block that depend on where it is in the chain: `check_contextual_block`, `check_contextual_decoded_block`, `BlockContext`.
- The lock time of each transaction has passed (BIP113): `TRANSACTIONS_FINAL`, `is_final_transaction`, `is_final_lock_time`.
- The coinbase starts with the height of the block (BIP34): `COINBASE_HEIGHT`, `check_coinbase_height`, `starts_with_height`.
- Write the height of a block as its coinbase must start: `height_push`.
- Know whether a block must be checked against BIP30, and spot the two that repeated a coinbase: `bip30_check`, `is_bip30_repeat`.
- Know which rule a block breaks: `BlockRuleViolation`, `BlockCheckError`, `BLOCK_RULES`.

### Difficulty, subsidy and time

- Compute the difficulty that the next block must have: `expected_bits`.
- Check a change of difficulty without the other headers of the chain: `permitted_difficulty_transition`.
- Read and write the bits of a header, and get the difficulty that everyone shows: `decode_compact`, `encode_compact`, `difficulty_of`.
- Get the target that bits stand for on a network: `derive_target`.
- Compute the median time of the last blocks: `median_time_past`.
- Compute the new coins that a block may create: `block_subsidy_sats`.
- Use the numbers of the rules by name: `MEDIAN_TIME_SPAN_BLOCKS`, `MAX_TIMEWARP_SECONDS`, `LOCKTIME_THRESHOLD`, `INITIAL_BLOCK_SUBSIDY_SATS`.
- Count with the large numbers of a target or of a work, and with heights and times that do not mix: `U256`, `BlockHeight`, `UnixTimeSeconds`.

### Networks

- Take the rules of mainnet, testnet3, testnet4, signet or regtest: `NetworkParameters`, `Network`.
- Know what a program needs to join a network, the hash of its first block, port, seeds and least work: `ChainParameters`.
- Make a signet of your own from its challenge (BIP325): `ChainParameters::signet_of_challenge`, `signet_message_start`.
- Move the heights of the soft forks on regtest, and turn BIP94 on: `RegtestTuning`, `NetworkParameters::with_bip94`.
- Make a chain of your own, with its difficulty, spacing, subsidy and halvings: `OwnRules`, `ChainParameters::of_own_chain`.

### Limits

- No clock, no file and no network is read: you give the time and the headers.
- No script, signature or coin is checked: a block with a valid header can still be invalid.
- `check_header` does not look at the hash of the block before: compare it by yourself.
- Rust 1.89 or later, on Linux, macOS and Windows, without `unsafe` code.
