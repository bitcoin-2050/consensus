# bitcoin2050-consensus

[![tests](https://github.com/bitcoin-2050/consensus/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/consensus/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-consensus)](https://crates.io/crates/bitcoin2050-consensus) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-consensus)](https://docs.rs/bitcoin2050-consensus) [![license](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](https://github.com/bitcoin-2050/consensus/blob/main/LICENSE)

![bitcoin2050-consensus checks a Bitcoin block header against every rule of the network, and says which one it breaks.](https://bitcoin2050.org/pictures/consensus/cover.svg)

Is this Bitcoin block header valid? This crate checks it against every rule of the network, and says in words which one it breaks.

```sh
cargo add bitcoin2050-consensus bitcoin2050-primitives
```

License: GNU AGPL, version 3 or later. Whoever gets your program, or uses it over a network, must be offered its whole source under the same license ([License](#license)).

Paste this in `src/main.rs`, then `cargo run --release`:

```rust
use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, HeaderContext, NetworkParameters, UnixTimeSeconds, check_header,
};
use bitcoin2050_primitives::{BlockHeader, hex};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The header of block 1, as `getblockheader <hash> false` gives it.
    let text = "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744\
                bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299";
    let mut header = BlockHeader::decode_exact(&hex::decode(text)?)?;
    let context = HeaderContext {
        network: &NetworkParameters::MAINNET,
        parent_height: BlockHeight::new(0),
        ancestry: &vec![AncestorHeader { time: 1_231_006_505, bits: 0x1d00_ffff }], // block 0
        current_time: UnixTimeSeconds::new(1_800_000_000), // your clock: this crate reads none
    };
    println!("{:?}", check_header(&header, &context));

    header.nonce += 1; // one number changed
    if let Err(error) = check_header(&header, &context) {
        println!("{}", error.explanation());
    }
    Ok(())
}
```

```text
Ok(())
its hash cfccca4cffdbdd61b809472457ded9d975d01038b0460a742398dd6cbe0bcb2f is above the target of its difficulty 0x1d00ffff: the work was not done
```

Use it when you receive headers from people you do not know: a node, a light wallet, a bridge, a pool. It reads no file, no network and no clock: you give it what it needs, and the same question always gets the same answer.

| You want to | Look at |
| --- | --- |
| check a whole chain of headers, and count its work | [a chain](#check-a-chain-of-headers) |
| choose between two chains | [several branches](#follow-several-branches) |
| know why a header is refused, and what to do | [the two errors](#see-why-a-header-is-refused), and [every rule](RULES.md) |
| start in the middle of the chain | [what it needs of the past](#what-it-needs-of-the-past) |
| know the difficulty of the next block | [the next block](#tell-a-miner-the-difficulty-of-the-next-block) |
| know how many new coins a block may create | [the subsidy](#know-what-a-block-may-create) |
| join a network, or make one | [a network](#join-a-network-or-make-one) |
| slow down robots, without Bitcoin | [some work before you answer](#make-somebody-work-before-you-answer) |
| compare it with another crate | [its speed](#speed) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/consensus/) has whole programs made with this crate, to run as they are and to take in your project: [recipes](#recipes).

Four words come back in this page. The *bits* of a header are its difficulty, in the four bytes where a header keeps it. The *nonce* is the number that a miner changes until the hash of the header is small enough. The *median time past* is the middle one of the times of the last eleven blocks: a new block must be later. *Regtest* is a network of your own, where a block takes about two tries.

## Speed

| | **This crate** | `bitcoin` | |
| --- | ---: | ---: | ---: |
| Check the proof of work of 1,000 headers | **57 µs** | 358 µs | 6.3× faster |

One thread of a 64-bit ARM processor, `bitcoin` 0.32.103. Measure it again: `cargo bench`. Built with `lto = "fat"` and `codegen-units = 1`: put both in the `[profile.release]` of your program to get these times.

<!-- x86-64 -->
The same on an x86-64 processor:

| | **This crate** | `bitcoin` | |
| --- | ---: | ---: | ---: |
| Check the proof of work of 1,000 headers | **792 µs** | 1,005 µs | 1.3× faster |

<!-- end of x86-64 -->

That processor has no instructions for SHA-256. On one that has them, the same check takes 181 µs with this crate and 192 µs with `bitcoin`: 1.06× faster.

## Check a chain of headers

This checks headers from the first one, here the first two of the main network, and adds up the work they are worth. In your program, fill `headers` with those that you received:

```rust
use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, ChainParameters, HeaderContext, UnixTimeSeconds, check_header,
};
use bitcoin2050_primitives::{BlockHeader, ChainWork, hex};

/// The work of a chain whose headers all follow the rules.
fn check_chain(headers: &[BlockHeader], network: &ChainParameters) -> Result<ChainWork, Box<dyn Error>> {
    let (first, following) = headers.split_first().ok_or("no header")?;
    // Nothing comes before the first header: it is known, not checked.
    if first.block_hash() != network.genesis_block_hash() {
        return Err("this is not the first block of this network".into());
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut accepted = vec![AncestorHeader::from(first)];
    let mut tip_hash = first.block_hash();
    let mut work = ChainWork::of_target(first.bits);

    for (parent_height, header) in (0..).zip(following) {
        // You are the one who knows which block comes before.
        if header.previous_block_hash != tip_hash {
            return Err(format!("header {} follows another block", parent_height + 1).into());
        }
        let context = HeaderContext {
            network: network.consensus(),
            parent_height: BlockHeight::new(parent_height),
            ancestry: &accepted,
            current_time: UnixTimeSeconds::new(now.try_into()?),
        };
        // In words: which rule it breaks, and how.
        check_header(header, &context).map_err(|error| error.explanation())?;
        accepted.push(AncestorHeader::from(header));
        tip_hash = header.block_hash();
        work = work.plus(ChainWork::of_target(header.bits));
    }
    Ok(work)
}

fn main() -> Result<(), Box<dyn Error>> {
    let text = [
        "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b2\
         7ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
        "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744\
         bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299",
    ];
    let mut headers = Vec::new();
    for header in text {
        headers.push(BlockHeader::decode_exact(&hex::decode(header)?)?); // 80 bytes each
    }
    let work = check_chain(&headers, &ChainParameters::MAINNET)?;
    println!("{} valid headers, worth {} hashes", headers.len(), work.hashes());
    Ok(())
}
```

```text
2 valid headers, worth 8590065666 hashes
```

Look at the hash of the block before by yourself, as here: `check_header` does not. Between two chains that pass, the one with the most work wins, not the longest: compare their `ChainWork`. At equal work, keep the one that you saw first.

Anyone can make a chain that passes and has little work. To know that you have the whole chain of a network, compare it with the least that this network asks for: `U256::from(work) >= network.minimum_chain_work()`.

## What it needs of the past

![A new header is judged with the time and the difficulty of the 2,016 before it.](https://bitcoin2050.org/pictures/consensus/past.svg)

An `AncestorHeader` is what a rule reads of an old header: its time and its difficulty, eight bytes in all. In a `Vec`, the first one is that of the first block of the chain.

You may also start in the middle, from a block that you trust. The rules look back 2,016 blocks at most (144 on regtest): have the headers of the 2,016 before, and say where each one is, with the trait `HeaderAncestry`. Give `&since` as the `ancestry` of the context:

```rust
use bitcoin2050_consensus::{AncestorHeader, BlockHeight, HeaderAncestry};

/// The headers from a block that you trust on.
struct Since {
    first_height: u32,
    headers: Vec<AncestorHeader>,
}

impl HeaderAncestry for Since {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let place = height.value().checked_sub(self.first_height)?;
        self.headers.get(usize::try_from(place).ok()?).copied()
    }
}
```

## See why a header is refused

`check_header` gives one of two errors, and only the first one judges the header:

| `HeaderCheckError` | It means | Do |
| --- | --- | --- |
| `Invalid(rule)` | the header breaks a rule | refuse it: `rule.explanation()` says why in words, `rule.reject_reason()` as nodes do |
| `Context(missing)` | a header that the rules need is not in what you gave | it says which; the header checked is not to blame |

One reason passes with time: `time-too-new`, a header ahead of the clock. `rule.is_deterministic()` is `false` for it alone: ask for it again later, and do not blame who sent it.

This says what to do with a header, here that of block 1 in four situations:

```rust
use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, HeaderCheckError, HeaderContext, NetworkParameters,
    UnixTimeSeconds, check_header,
};
use bitcoin2050_primitives::{BlockHeader, hex};

fn judge(header: &BlockHeader, before: &[AncestorHeader], now: i64) -> String {
    let context = HeaderContext {
        network: &NetworkParameters::MAINNET,
        parent_height: BlockHeight::new(0),
        ancestry: before,
        current_time: UnixTimeSeconds::new(now),
    };
    match check_header(header, &context) {
        Ok(()) => "valid".into(),
        Err(HeaderCheckError::Invalid(rule)) if rule.is_deterministic() => {
            format!("refused for good, {}", rule.reject_reason())
        }
        Err(HeaderCheckError::Invalid(rule)) => format!("ask again later, {}", rule.reject_reason()),
        Err(HeaderCheckError::Context(missing)) => format!("no verdict, {missing}"),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let text = "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744\
                bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299";
    let header = BlockHeader::decode_exact(&hex::decode(text)?)?;
    let first = [AncestorHeader { time: 1_231_006_505, bits: 0x1d00_ffff }];

    println!("as it is: {}", judge(&header, &first, 1_800_000_000));
    println!("a clock that is late: {}", judge(&header, &first, 1_231_000_000));
    println!("nothing before it: {}", judge(&header, &[], 1_800_000_000));

    let changed = BlockHeader { nonce: header.nonce + 1, ..header };
    println!("one number changed: {}", judge(&changed, &first, 1_800_000_000));
    Ok(())
}
```

```text
as it is: valid
a clock that is late: ask again later, time-too-new
nothing before it: no verdict, the ancestry holds no header at height 0
one number changed: refused for good, high-hash
```

For the proof of work alone, which needs nothing of the past: `check_proof_of_work(&header, &NetworkParameters::MAINNET)`.

The reasons are the ones nodes write in their logs. [RULES.md](RULES.md) lists them all.

## Follow several branches

![Two chains start from the same block: the best one has the most work, and the other is kept.](https://bitcoin2050.org/pictures/consensus/branches.svg)

Two miners find a block at the same height: for a while, there are two chains. **The past of a header is that of its own branch**: go from parent to parent, since a list by height mixes the two.

Copy this in your program. Make a `HeaderStore` with the first block of the network, give each header to `receive`, and follow `best`, the last block of the branch that has the most work:

```rust
use std::cell::Cell;
use std::collections::HashMap;

use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, ContextError, HeaderAncestry, HeaderCheckError, HeaderContext,
    NetworkParameters, UnixTimeSeconds, check_header,
};
use bitcoin2050_primitives::{BlockHash, BlockHeader, ChainWork};

/// A header that passed, and its place.
struct Known {
    header: AncestorHeader,
    parent: BlockHash,
    height: u32,
    work: ChainWork,
}

struct HeaderStore {
    known: HashMap<BlockHash, Known>,
    best: BlockHash,
}

/// The branch that ends at a block.
struct Branch<'store> {
    store: &'store HeaderStore,
    last: BlockHash,
    /// The last block given. The test networks ask for two thousand of them one after the other: the walk goes on from
    /// there, and does not start again from the end each time.
    given: Cell<BlockHash>,
}

impl HeaderAncestry for Branch<'_> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let mut hash = self.given.get();
        if self.store.known.get(&hash)?.height < height.value() {
            hash = self.last;
        }
        let mut known = self.store.known.get(&hash)?;
        while known.height > height.value() {
            hash = known.parent;
            known = self.store.known.get(&hash)?;
        }
        self.given.set(hash);
        (known.height == height.value()).then_some(known.header)
    }
}

/// What to do with the sender.
enum Answer {
    Accepted,
    /// The headers before this one are not here: ask for them.
    AskForItsParent,
    /// It is ahead of the clock: it may be good later.
    AskAgainLater,
    /// It breaks a rule, said in words.
    Refused(String),
}

impl HeaderStore {
    /// `first` is the first block of the network: it is known, not checked.
    fn new(first: &BlockHeader) -> HeaderStore {
        let best = first.block_hash();
        let known = Known {
            header: AncestorHeader::from(first),
            parent: first.previous_block_hash,
            height: 0,
            work: ChainWork::of_target(first.bits),
        };
        HeaderStore { known: HashMap::from([(best, known)]), best }
    }

    fn receive(
        &mut self,
        header: &BlockHeader,
        network: &NetworkParameters,
        now: UnixTimeSeconds,
    ) -> Result<Answer, ContextError> {
        let parent = header.previous_block_hash;
        let Some(before) = self.known.get(&parent) else {
            return Ok(Answer::AskForItsParent);
        };
        let context = HeaderContext {
            network,
            parent_height: BlockHeight::new(before.height),
            ancestry: &Branch { store: self, last: parent, given: Cell::new(parent) },
            current_time: now,
        };
        match check_header(header, &context) {
            Ok(()) => {}
            Err(HeaderCheckError::Invalid(rule)) if rule.is_deterministic() => {
                return Ok(Answer::Refused(rule.explanation()));
            }
            Err(HeaderCheckError::Invalid(_)) => return Ok(Answer::AskAgainLater),
            // Not a verdict: a header is missing from the store.
            Err(HeaderCheckError::Context(missing)) => return Err(missing),
        }
        let known = Known {
            header: AncestorHeader::from(header),
            parent,
            height: before.height + 1,
            work: before.work.plus(ChainWork::of_target(header.bits)),
        };
        let has_more_work = known.work > self.known[&self.best].work;
        let hash = header.block_hash();
        self.known.insert(hash, known);
        if has_more_work {
            self.best = hash; // another branch, perhaps: the last blocks are no longer the same
        }
        Ok(Answer::Accepted)
    }
}
```

It keeps every header of every branch, and strangers may send many. `branches.rs`, in the [cookbook](https://bitcoin2050.org/cookbook/consensus/), is the same as a file to copy, with a limit on them.

## Tell a miner the difficulty of the next block

This gives the `bits` that the next header must carry, here after the first two blocks:

```rust
use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, ContextError, HeaderContext, NetworkParameters, UnixTimeSeconds,
    difficulty_of, expected_bits,
};

/// The `nBits` of the block after the last of `chain`, which starts at the first block. The time of
/// the new block counts on the test networks alone, where a late block is easier.
fn next_bits(chain: &[AncestorHeader], tip_height: u32, time: u32) -> Result<u32, ContextError> {
    let context = HeaderContext {
        network: &NetworkParameters::MAINNET,
        parent_height: BlockHeight::new(tip_height),
        ancestry: chain,
        current_time: UnixTimeSeconds::new(time.into()),
    };
    expected_bits(time, &context)
}

fn main() -> Result<(), ContextError> {
    let chain = [1_231_006_505, 1_231_469_665].map(|time| AncestorHeader { time, bits: 0x1d00_ffff });
    let bits = next_bits(&chain, 1, 1_231_469_744)?;
    println!("0x{bits:08x}, a difficulty of {}", difficulty_of(bits));
    Ok(())
}
```

```text
0x1d00ffff, a difficulty of 1
```

`difficulty_of` gives the number that everyone shows: 1 for the first block, and more than 100 trillion today.

## Make somebody work before you answer

![You give a question, the other computer looks for a number, and you check it with one hash.](https://bitcoin2050.org/pictures/consensus/work-first.svg)

Proof of work does as well without Bitcoin: a form that robots fill, a door that somebody knocks at all day. You give a question, the other computer looks for a number that goes with it, and you check the answer with one hash. The function that checks it wants the rules of a network, for the easiest work that it takes. Give those of regtest, a network of Bitcoin for tests, which take nearly any:

```rust
use std::num::NonZeroU64;

use bitcoin2050_consensus::{NetworkParameters, U256, check_proof_of_work_of_hash, encode_compact};
use bitcoin2050_primitives::{BlockHash, Hash256};

/// The difficulty of a work of `tries` hashes on average, as headers write it. Ask for two or more.
fn bits_for(tries: NonZeroU64) -> Option<u32> {
    U256::MAX.checked_div_u64(tries).map(encode_compact)
}

fn is_answer(question: &str, number: u64, bits: u32) -> bool {
    let hash = Hash256::double_sha256(format!("{question}:{number}").as_bytes());
    let rules = &NetworkParameters::REGTEST; // the one network that takes a work as small as yours
    check_proof_of_work_of_hash(BlockHash::from_hash(hash), bits, rules).is_ok()
}

fn main() {
    let bits = bits_for(NonZeroU64::new(1_000).unwrap()).unwrap();
    let question = "contact form, 5f1c09"; // drawn for each visitor, and taken once

    // The other computer, one try after the other.
    let number = (0..).find(|number| is_answer(question, *number, bits)).unwrap();
    println!("the answer is {number}");

    // You, with a single one.
    println!("{}", is_answer(question, number, bits));
}
```

```text
the answer is 497
true
```

The whole form, with its page, is in the [cookbook](https://bitcoin2050.org/cookbook/consensus/).

## Know what a block may create

This gives the new coins of a block, by its height:

```rust
use bitcoin2050_consensus::{BlockHeight, NetworkParameters, block_subsidy_sats};

fn main() {
    for height in [0, 210_000, 840_000] {
        let sats = block_subsidy_sats(BlockHeight::new(height), &NetworkParameters::MAINNET);
        println!("block {height}: {sats} satoshis");
    }
}
```

```text
block 0: 5000000000 satoshis
block 210000: 2500000000 satoshis
block 840000: 312500000 satoshis
```

The miner takes the fees of the block on top of it.

## Join a network, or make one

`ChainParameters` has what a program must know to find a network and to recognize it. For mainnet, and for a signet of your own:

```rust
use bitcoin2050_consensus::ChainParameters;

const CHALLENGE: &[u8] = &[0x51]; // OP_TRUE: anybody may sign its blocks

fn main() {
    let networks = [ChainParameters::MAINNET, ChainParameters::signet_of_challenge(CHALLENGE)];
    for network in &networks {
        println!("first block {}", network.genesis_block_hash());
        println!("  port {}, messages that start with {:02x?}", network.default_port(), network.message_start());
        println!("  {} seeds to find peers", network.dns_seeds().len());
    }
}
```

```text
first block 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f
  port 8333, messages that start with [f9, be, b4, d9]
  7 seeds to find peers
first block 00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6
  port 38333, messages that start with [54, d2, 6f, bd]
  0 seeds to find peers
```

`TESTNET3`, `TESTNET4`, `SIGNET` and `REGTEST` are there too. For a chain with a spacing, a difficulty and a subsidy of your own, fill an `OwnRules`: `NetworkParameters::of_own_rules` refuses numbers under which no chain could go on.

## Recipes

Whole programs made with this crate, to run as they are and to take in your project: `cookbook play check-headers` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| check a chain of headers, and choose between several | [check-headers](https://bitcoin2050.org/cookbook/consensus/check-headers/) |
| know when a dated payment can leave | [dated-payment](https://bitcoin2050.org/cookbook/consensus/dated-payment/) |
| follow the right branch when sources disagree | [follow-branches](https://bitcoin2050.org/cookbook/consensus/follow-branches/) |
| keep robots away from a form | [form-guard](https://bitcoin2050.org/cookbook/consensus/form-guard/) |
| see what happens when miners leave | [miners-leave](https://bitcoin2050.org/cookbook/consensus/miners-leave/) |
| show the next halving | [next-halving](https://bitcoin2050.org/cookbook/consensus/next-halving/) |
| draw winners that nobody can choose | [public-draw](https://bitcoin2050.org/cookbook/consensus/public-draw/) |
| know that you were paid, without a node | [was-i-paid](https://bitcoin2050.org/cookbook/consensus/was-i-paid/) |

It is also in [shop-watch](https://bitcoin2050.org/cookbook/together/shop-watch/), [lot-inspection](https://bitcoin2050.org/cookbook/trades/lot-inspection/), [trial-draw](https://bitcoin2050.org/cookbook/trades/trial-draw/). [Every recipe](https://bitcoin2050.org/cookbook/all/), by trade or by a word.

## Check it yourself

```sh
git clone https://github.com/bitcoin-2050/consensus && cd consensus
cargo test
```

It takes less than a minute. One more, with targets, times and heights made to harm:

| Command | What it does |
| --- | --- |
| `(cd fuzz && cargo +nightly fuzz run --fuzz-dir . header_rules)` | tries bytes of its own for as long as you like, once you have `cargo install cargo-fuzz` and a nightly Rust |

- Real headers of testnet4, for each way of setting the difficulty but one, that no block has taken yet: that one is played on a chain made by hand. Each header is accepted, and refused by the exact rule once altered.
- The changes of difficulty of mainnet at three real heights, and a fourth made to pass the largest step.
- The arithmetic written a second time, plainly, in the tests: both must agree.
- Chains with hostile dates, heights and targets, drawn by the fuzz targets.

To read the code, start with `src/header/` for the rules and `src/network.rs` for what changes from one network to another.

## Limits

It runs no script, checks no key nor signature and follows no coin: all of it rests on SHA-256. A block with a valid header can still be invalid. [`bitcoin2050-validation`](https://github.com/bitcoin-2050/validation) checks whole blocks.

Rust 1.89 or later, on Linux, macOS and Windows.

## License

Copyright 2026 Mounir R'Quiba. GNU Affero General Public License, version 3 or later. If you give others a program built with this code, or let them use it over a network, you owe them its source under the same license.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
