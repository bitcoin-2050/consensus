// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The parameters of each chain beyond its consensus rules ([`NetworkParameters`]): where to
//! find peers, how to recognise the chain, and what a node may skip.
//!
//! The hashes are written as they are displayed and parsed at compile time: a malformed one
//! fails the build. The tests below check each against what it must be (the genesis hash
//! against its header, the signet message start against its challenge).
//!
//! None of these values judges a block: the minimum chain work and the assumed-valid block
//! decide what a node fetches and how much it verifies; the message start, the port and the
//! seeds decide whom it talks to.

use std::num::NonZeroU32;

use bitcoin2050_primitives::{BlockHash, Hash256, write_compact_size};

use crate::network::{Network, NetworkParameters};
use crate::uint256::{U256, U256_SIZE_BYTES};
use crate::units::BlockHeight;

/// Bytes of a network's message start.
pub const MESSAGE_START_SIZE_BYTES: usize = 4;

/// A block that everyone has verified: a node may skip the scripts below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssumedValidBlock {
    /// The block's hash.
    pub block_hash: BlockHash,
    /// Its height on the chain.
    pub height: BlockHeight,
}

/// The parameters of the two passes over the headers of a chain below the minimum work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeadersSyncParameters {
    /// Headers between two commitments of the first pass.
    pub commitment_period_blocks: NonZeroU32,
    /// Headers the second pass holds before it accepts the first of them.
    pub redownload_buffer_blocks: u32,
}

/// The parameters of a chain beyond its consensus rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainParameters {
    consensus: &'static NetworkParameters,
    message_start: [u8; MESSAGE_START_SIZE_BYTES],
    default_port: u16,
    genesis_block_hash: BlockHash,
    dns_seeds: &'static [&'static str],
    minimum_chain_work: U256,
    assumed_valid_block: Option<AssumedValidBlock>,
    headers_sync: HeadersSyncParameters,
    prune_after_height: BlockHeight,
    signet_challenge: Option<&'static [u8]>,
}

/// The default signet's challenge, a one-of-two bare multisig.
const DEFAULT_SIGNET_CHALLENGE: [u8; 71] = [
    0x51, 0x21, 0x03, 0xad, 0x5e, 0x0e, 0xda, 0xd1, 0x8c, 0xb1, 0xf0, 0xfc, 0x0d, 0x28, 0xa3, 0xd4,
    0xf1, 0xf3, 0xe4, 0x45, 0x64, 0x03, 0x37, 0x48, 0x9a, 0xbb, 0x10, 0x40, 0x4f, 0x2d, 0x1e, 0x08,
    0x6b, 0xe4, 0x30, 0x21, 0x03, 0x59, 0xef, 0x50, 0x21, 0x96, 0x4f, 0xe2, 0x2d, 0x6f, 0x8e, 0x05,
    0xb2, 0x46, 0x3c, 0x95, 0x40, 0xce, 0x96, 0x88, 0x3f, 0xe3, 0xb2, 0x78, 0x76, 0x0f, 0x04, 0x8f,
    0x51, 0x89, 0xf2, 0xe6, 0xc4, 0x52, 0xae,
];

/// Where to ask for the addresses of mainnet nodes.
const MAINNET_DNS_SEEDS: [&str; 7] = [
    "dnsseed.bluematt.me.",
    "seed.bitcoin.jonasschnelli.ch.",
    "seed.btc.petertodd.net.",
    "seed.bitcoin.sprovoost.nl.",
    "dnsseed.emzy.de.",
    "seed.bitcoin.wiz.biz.",
    "seed.mainnet.achownodes.xyz.",
];

/// The same for testnet4.
const TESTNET4_DNS_SEEDS: [&str; 2] = [
    "seed.testnet4.bitcoin.sprovoost.nl.",
    "seed.testnet4.wiz.biz.",
];

/// The same for testnet3.
const TESTNET3_DNS_SEEDS: [&str; 4] = [
    "testnet-seed.bitcoin.jonasschnelli.ch.",
    "seed.tbtc.petertodd.net.",
    "testnet-seed.bluematt.me.",
    "seed.testnet.achownodes.xyz.",
];

/// The same for the default signet.
const SIGNET_DNS_SEEDS: [&str; 2] = [
    "seed.signet.bitcoin.sprovoost.nl.",
    "seed.signet.achownodes.xyz.",
];

impl ChainParameters {
    /// Mainnet.
    pub const MAINNET: ChainParameters = ChainParameters {
        consensus: &NetworkParameters::MAINNET,
        message_start: [0xf9, 0xbe, 0xb4, 0xd9],
        default_port: 8333,
        genesis_block_hash: pinned_block_hash(
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        ),
        dns_seeds: &MAINNET_DNS_SEEDS,
        minimum_chain_work: pinned_number(
            "000000000000000000000000000000000000000145ec036acc5ba740052af1a0",
        ),
        assumed_valid_block: Some(AssumedValidBlock {
            block_hash: pinned_block_hash(
                "00000000000000000000748969ec33043c0e52a763c6dd5193861f559f2c72e3",
            ),
            height: BlockHeight::new(966_143),
        }),
        headers_sync: HeadersSyncParameters {
            commitment_period_blocks: non_zero(649),
            redownload_buffer_blocks: 15_400,
        },
        prune_after_height: BlockHeight::new(100_000),
        signet_challenge: None,
    };

    /// Testnet3, the test network of before testnet4.
    pub const TESTNET3: ChainParameters = ChainParameters {
        consensus: &NetworkParameters::TESTNET3,
        message_start: [0x0b, 0x11, 0x09, 0x07],
        default_port: 18_333,
        genesis_block_hash: pinned_block_hash(
            "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
        ),
        dns_seeds: &TESTNET3_DNS_SEEDS,
        minimum_chain_work: pinned_number(
            "0000000000000000000000000000000000000000000017f49f702147f10c0eb6",
        ),
        assumed_valid_block: Some(AssumedValidBlock {
            block_hash: pinned_block_hash(
                "00000000b318a3703d14a844c55ef507f4c2fc8f8766e24271fd43c180c51637",
            ),
            height: BlockHeight::new(5_128_859),
        }),
        headers_sync: HeadersSyncParameters {
            commitment_period_blocks: non_zero(682),
            redownload_buffer_blocks: 14_613,
        },
        prune_after_height: BlockHeight::new(1_000),
        signet_challenge: None,
    };

    /// Testnet4.
    pub const TESTNET4: ChainParameters = ChainParameters {
        consensus: &NetworkParameters::TESTNET4,
        message_start: [0x1c, 0x16, 0x3f, 0x28],
        default_port: 48_333,
        genesis_block_hash: pinned_block_hash(
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
        ),
        dns_seeds: &TESTNET4_DNS_SEEDS,
        minimum_chain_work: pinned_number(
            "000000000000000000000000000000000000000000000e346a558455ade8eca9",
        ),
        assumed_valid_block: Some(AssumedValidBlock {
            block_hash: pinned_block_hash(
                "0000000021df65b91665a342e26ceb05e54826ad7d8fcd40316230058fa3b865",
            ),
            height: BlockHeight::new(151_604),
        }),
        headers_sync: HeadersSyncParameters {
            commitment_period_blocks: non_zero(616),
            redownload_buffer_blocks: 16_199,
        },
        prune_after_height: BlockHeight::new(1_000),
        signet_challenge: None,
    };

    /// The default signet (BIP325).
    pub const SIGNET: ChainParameters = ChainParameters {
        consensus: &NetworkParameters::SIGNET,
        // The first four bytes of the double SHA-256 of the challenge behind its length;
        // `derived_the_signet_message_start_hashes_its_challenge` checks it.
        message_start: [0x0a, 0x03, 0xcf, 0x40],
        default_port: 38_333,
        genesis_block_hash: pinned_block_hash(
            "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
        ),
        dns_seeds: &SIGNET_DNS_SEEDS,
        minimum_chain_work: pinned_number(
            "00000000000000000000000000000000000000000000000000001090e9dc1520",
        ),
        assumed_valid_block: Some(AssumedValidBlock {
            block_hash: pinned_block_hash(
                "00000002a5e0ba0498f1e9f4591af0b66b63c654665efe65206fd0ae7bbaf923",
            ),
            height: BlockHeight::new(321_295),
        }),
        headers_sync: HeadersSyncParameters {
            commitment_period_blocks: non_zero(629),
            redownload_buffer_blocks: 15_885,
        },
        prune_after_height: BlockHeight::new(1_000),
        signet_challenge: Some(&DEFAULT_SIGNET_CHALLENGE),
    };

    /// Regtest: no seed, no minimum work, no assumed-valid block.
    pub const REGTEST: ChainParameters = ChainParameters {
        consensus: &NetworkParameters::REGTEST,
        message_start: [0xfa, 0xbf, 0xb5, 0xda],
        default_port: 18_444,
        genesis_block_hash: pinned_block_hash(
            "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
        ),
        dns_seeds: &[],
        minimum_chain_work: U256::ZERO,
        assumed_valid_block: None,
        headers_sync: HeadersSyncParameters {
            commitment_period_blocks: non_zero(275),
            redownload_buffer_blocks: 7_017,
        },
        prune_after_height: BlockHeight::new(1_000),
        signet_challenge: None,
    };

    /// The signet of `challenge` (BIP325): the rules and the first block of the default signet, on a
    /// network of its own, which its challenge names. Nobody knows this chain beforehand: it has no
    /// seed, no minimum work and no assumed-valid block.
    #[must_use]
    pub fn signet_of_challenge(challenge: &'static [u8]) -> ChainParameters {
        ChainParameters {
            message_start: signet_message_start(challenge),
            dns_seeds: &[],
            minimum_chain_work: U256::ZERO,
            assumed_valid_block: None,
            signet_challenge: Some(challenge),
            ..ChainParameters::SIGNET
        }
    }

    /// Regtest under `consensus`, which [`NetworkParameters::of_tuned_regtest`] made: the same network and the same
    /// first block, other rules.
    #[must_use]
    pub const fn of_tuned_regtest(consensus: &'static NetworkParameters) -> ChainParameters {
        ChainParameters {
            consensus,
            ..ChainParameters::REGTEST
        }
    }

    /// A chain of one's own under `consensus`, which starts at the block of `genesis_block_hash`. Its message start is
    /// drawn from both ([`own_message_start`]): nodes that would not judge a block alike never speak to each other.
    /// Nobody knows it beforehand: it has no seed, no minimum work and no assumed-valid block.
    #[must_use]
    pub fn of_own_chain(
        consensus: &'static NetworkParameters,
        genesis_block_hash: BlockHash,
        default_port: u16,
    ) -> ChainParameters {
        ChainParameters {
            consensus,
            message_start: own_message_start(consensus, genesis_block_hash),
            default_port,
            genesis_block_hash,
            // Read by the two passes over the headers of a chain below its minimum work: this one has none.
            headers_sync: ChainParameters::REGTEST.headers_sync,
            ..ChainParameters::REGTEST
        }
    }

    /// The same chain, whose peers are looked for with other seeds.
    #[must_use]
    pub const fn with_dns_seeds(self, dns_seeds: &'static [&'static str]) -> ChainParameters {
        ChainParameters { dns_seeds, ..self }
    }

    /// The network.
    #[must_use]
    pub const fn network(&self) -> Network {
        self.consensus.network()
    }

    /// The consensus parameters the header rules read.
    #[must_use]
    pub const fn consensus(&self) -> &'static NetworkParameters {
        self.consensus
    }

    /// The four bytes every message of the chain starts with.
    #[must_use]
    pub const fn message_start(&self) -> [u8; MESSAGE_START_SIZE_BYTES] {
        self.message_start
    }

    /// The port the chain's nodes listen on by default.
    #[must_use]
    pub const fn default_port(&self) -> u16 {
        self.default_port
    }

    /// The genesis block's hash.
    #[must_use]
    pub const fn genesis_block_hash(&self) -> BlockHash {
        self.genesis_block_hash
    }

    /// The DNS seeds.
    #[must_use]
    pub const fn dns_seeds(&self) -> &'static [&'static str] {
        self.dns_seeds
    }

    /// The work a chain must reach before a node takes it for the network's.
    #[must_use]
    pub const fn minimum_chain_work(&self) -> U256 {
        self.minimum_chain_work
    }

    /// The block below which scripts go unverified by default.
    #[must_use]
    pub const fn assumed_valid_block(&self) -> Option<AssumedValidBlock> {
        self.assumed_valid_block
    }

    /// The parameters of the two passes over low-work headers.
    #[must_use]
    pub const fn headers_sync(&self) -> HeadersSyncParameters {
        self.headers_sync
    }

    /// The height below which no block is deleted.
    #[must_use]
    pub const fn prune_after_height(&self) -> BlockHeight {
        self.prune_after_height
    }

    /// The first height whose blocks fall under the witness rules.
    #[must_use]
    pub const fn segwit_height(&self) -> BlockHeight {
        self.consensus.segwit_height()
    }

    /// The script every block of a signet must satisfy (BIP325); none on the other chains.
    #[must_use]
    pub const fn signet_challenge(&self) -> Option<&'static [u8]> {
        self.signet_challenge
    }
}

/// The message start of the signet of `challenge`: the first four bytes of the double SHA-256 of the
/// challenge behind its length (BIP325).
#[must_use]
pub fn signet_message_start(challenge: &[u8]) -> [u8; MESSAGE_START_SIZE_BYTES] {
    let challenge_size_bytes = u64::try_from(challenge.len()).unwrap_or(u64::MAX);
    let mut serialized = Vec::new();
    write_compact_size(&mut serialized, challenge_size_bytes);
    serialized.extend_from_slice(challenge);
    let digest = Hash256::double_sha256(&serialized);
    let [first, second, third, fourth, ..] = *digest.as_bytes();
    [first, second, third, fourth]
}

/// What the digest of a chain of one's own begins with: the form of what follows, should it ever change.
const OWN_CHAIN_TAG: &[u8] = b"Bitcoin2050 own chain 1";

/// The message start of a chain of one's own: the first four bytes of the double SHA-256 of everything that judges its
/// blocks, the first block included. Two chains that differ by one number have different ones.
#[must_use]
pub fn own_message_start(
    rules: &NetworkParameters,
    genesis_block_hash: BlockHash,
) -> [u8; MESSAGE_START_SIZE_BYTES] {
    let mut judged_by = OWN_CHAIN_TAG.to_vec();
    judged_by.extend_from_slice(genesis_block_hash.as_hash().as_bytes());
    judged_by.extend_from_slice(&rules.proof_of_work_limit().to_big_endian_bytes());
    for number in [
        rules.target_spacing_seconds(),
        rules.difficulty_adjustment_interval_blocks(),
        rules.subsidy_halving_interval_blocks(),
    ] {
        judged_by.extend_from_slice(&number.get().to_le_bytes());
    }
    judged_by.extend_from_slice(&rules.first_subsidy_sats().to_le_bytes());
    let digest = Hash256::double_sha256(&judged_by);
    let [first, second, third, fourth, ..] = *digest.as_bytes();
    [first, second, third, fourth]
}

/// `value` as a non-zero number, for the constants of this module; a zero gives one, which
/// the tests refuse.
const fn non_zero(value: u32) -> NonZeroU32 {
    match NonZeroU32::new(value) {
        Some(non_zero_value) => non_zero_value,
        None => NonZeroU32::MIN,
    }
}

/// Ten, the value of the hexadecimal digit `a`.
const HEX_LETTER_BASE: u8 = 10;
/// The value of a high hexadecimal digit within its byte.
const HIGH_DIGIT_WEIGHT: u8 = 16;

/// The value of one hexadecimal digit, `None` for any other character (upper case included).
const fn hex_digit_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => digit.checked_sub(b'0'),
        b'a'..=b'f' => match digit.checked_sub(b'a') {
            Some(letter_offset) => letter_offset.checked_add(HEX_LETTER_BASE),
            None => None,
        },
        _ => None,
    }
}

/// The byte two hexadecimal digits write, most significant digit first.
const fn byte_of_digits(high_digit: u8, low_digit: u8) -> Option<u8> {
    let (Some(high_value), Some(low_value)) =
        (hex_digit_value(high_digit), hex_digit_value(low_digit))
    else {
        return None;
    };
    match high_value.checked_mul(HIGH_DIGIT_WEIGHT) {
        Some(high_part) => high_part.checked_add(low_value),
        None => None,
    }
}

/// Where the bytes read from the text go.
#[derive(Clone, Copy)]
enum ByteOrder {
    /// As written: the number's most significant byte first.
    AsWritten,
    /// Reversed: a hash is stored in the reverse of the order it is displayed in.
    Reversed,
}

/// 64 hexadecimal digits as 32 bytes, in `order`; `None` when the text is not exactly
/// that. Written without indexing so that it runs at compile time.
const fn parse_hex_32(display_hex: &str, order: ByteOrder) -> Option<[u8; U256_SIZE_BYTES]> {
    let mut digits_left = display_hex.as_bytes();
    let mut bytes = [0_u8; U256_SIZE_BYTES];
    let mut slots_left: &mut [u8] = &mut bytes;
    loop {
        let (slot, other_slots) = match (order, slots_left) {
            (_, []) => break,
            (ByteOrder::AsWritten, [first_slot, later_slots @ ..]) => (first_slot, later_slots),
            (ByteOrder::Reversed, [earlier_slots @ .., last_slot]) => (last_slot, earlier_slots),
        };
        let [high_digit, low_digit, later_digits @ ..] = digits_left else {
            return None;
        };
        let Some(byte) = byte_of_digits(*high_digit, *low_digit) else {
            return None;
        };
        *slot = byte;
        slots_left = other_slots;
        digits_left = later_digits;
    }
    if !digits_left.is_empty() {
        return None;
    }
    Some(bytes)
}

/// 64 hexadecimal digits as 32 bytes, most significant first.
const fn parse_big_endian_hex(display_hex: &str) -> Option<[u8; U256_SIZE_BYTES]> {
    parse_hex_32(display_hex, ByteOrder::AsWritten)
}

/// A number of 64 hexadecimal digits, parsed at compile time.
#[expect(
    clippy::panic,
    reason = "evaluated at compile time only, on the constants above: a panic is a build error"
)]
const fn pinned_number(display_hex: &str) -> U256 {
    match parse_big_endian_hex(display_hex) {
        Some(bytes) => U256::from_big_endian_bytes(bytes),
        None => panic!("pinned number: not 64 lower-case hexadecimal digits"),
    }
}

/// A block hash written as it is displayed (most significant byte first, the reverse of its
/// serialised order), parsed at compile time.
#[expect(
    clippy::panic,
    reason = "evaluated at compile time only, on the constants above: a panic is a build error"
)]
pub(crate) const fn pinned_block_hash(display_hex: &str) -> BlockHash {
    match parse_hex_32(display_hex, ByteOrder::Reversed) {
        Some(serialised) => BlockHash::from_hash(Hash256::from_bytes(serialised)),
        None => panic!("pinned block hash: not 64 lower-case hexadecimal digits"),
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHeader, Hash256, MerkleRoot};

    use super::{ChainParameters, own_message_start, parse_big_endian_hex};
    use crate::network::{Network, NetworkParameters};
    use crate::own_rules::OwnRules;
    use crate::uint256::U256;

    /// The seeds of each chain, written a second time.
    const EXPECTED_DNS_SEEDS: [(&str, &[&str]); 4] = [
        (
            "main",
            &[
                "dnsseed.bluematt.me.",
                "seed.bitcoin.jonasschnelli.ch.",
                "seed.btc.petertodd.net.",
                "seed.bitcoin.sprovoost.nl.",
                "dnsseed.emzy.de.",
                "seed.bitcoin.wiz.biz.",
                "seed.mainnet.achownodes.xyz.",
            ],
        ),
        (
            "testnet4",
            &[
                "seed.testnet4.bitcoin.sprovoost.nl.",
                "seed.testnet4.wiz.biz.",
            ],
        ),
        (
            "signet",
            &[
                "seed.signet.bitcoin.sprovoost.nl.",
                "seed.signet.achownodes.xyz.",
            ],
        ),
        ("regtest", &[]),
    ];

    /// A seed changed by mistake is caught here.
    #[test]
    fn derived_the_dns_seeds_are_the_expected_ones() {
        for (parameters, (chain_name, expected_seeds)) in
            FOLLOWED_CHAINS.iter().zip(EXPECTED_DNS_SEEDS)
        {
            assert_eq!(parameters.dns_seeds(), expected_seeds, "{chain_name}");
        }
    }

    /// What a node takes on trust of a chain, written a second time from what the network publishes.
    struct TrustedNumbers {
        chain: ChainParameters,
        minimum_chain_work: &'static str,
        assumed_valid_block: Option<(&'static str, u32)>,
        commitment_period_blocks: u32,
        redownload_buffer_blocks: u32,
        prune_after_height: u32,
    }

    const TRUSTED_NUMBERS: [TrustedNumbers; 4] = [
        TrustedNumbers {
            chain: ChainParameters::MAINNET,
            minimum_chain_work: "000000000000000000000000000000000000000145ec036acc5ba740052af1a0",
            assumed_valid_block: Some((
                "00000000000000000000748969ec33043c0e52a763c6dd5193861f559f2c72e3",
                966_143,
            )),
            commitment_period_blocks: 649,
            redownload_buffer_blocks: 15_400,
            prune_after_height: 100_000,
        },
        TrustedNumbers {
            chain: ChainParameters::TESTNET4,
            minimum_chain_work: "000000000000000000000000000000000000000000000e346a558455ade8eca9",
            assumed_valid_block: Some((
                "0000000021df65b91665a342e26ceb05e54826ad7d8fcd40316230058fa3b865",
                151_604,
            )),
            commitment_period_blocks: 616,
            redownload_buffer_blocks: 16_199,
            prune_after_height: 1_000,
        },
        TrustedNumbers {
            chain: ChainParameters::SIGNET,
            minimum_chain_work: "00000000000000000000000000000000000000000000000000001090e9dc1520",
            assumed_valid_block: Some((
                "00000002a5e0ba0498f1e9f4591af0b66b63c654665efe65206fd0ae7bbaf923",
                321_295,
            )),
            commitment_period_blocks: 629,
            redownload_buffer_blocks: 15_885,
            prune_after_height: 1_000,
        },
        TrustedNumbers {
            chain: ChainParameters::REGTEST,
            minimum_chain_work: "0000000000000000000000000000000000000000000000000000000000000000",
            assumed_valid_block: None,
            commitment_period_blocks: 275,
            redownload_buffer_blocks: 7_017,
            prune_after_height: 1_000,
        },
    ];

    /// With less work, a node takes a false chain for the network's; with a wrong hash, it checks every script or skips
    /// those of another branch.
    #[test]
    fn derived_the_numbers_a_node_trusts_are_the_published_ones() {
        for expected in TRUSTED_NUMBERS {
            let chain = expected.chain;
            let name = chain.network();
            let assumed_valid_block = chain.assumed_valid_block().map(|block| {
                let displayed_hash = block.block_hash.as_hash().to_display_hex();
                (displayed_hash, block.height.value())
            });
            let expected_block = expected
                .assumed_valid_block
                .map(|(displayed_hash, height)| (displayed_hash.to_owned(), height));
            let headers_sync = chain.headers_sync();

            assert_eq!(
                chain.minimum_chain_work().to_string(),
                expected.minimum_chain_work,
                "{name:?}"
            );
            assert_eq!(assumed_valid_block, expected_block, "{name:?}");
            assert_eq!(
                headers_sync.commitment_period_blocks.get(),
                expected.commitment_period_blocks,
                "{name:?}"
            );
            assert_eq!(
                headers_sync.redownload_buffer_blocks, expected.redownload_buffer_blocks,
                "{name:?}"
            );
            assert_eq!(
                chain.prune_after_height().value(),
                expected.prune_after_height,
                "{name:?}"
            );
        }
    }

    const FOLLOWED_CHAINS: [ChainParameters; 4] = [
        ChainParameters::MAINNET,
        ChainParameters::TESTNET4,
        ChainParameters::SIGNET,
        ChainParameters::REGTEST,
    ];

    /// The genesis header of each chain.
    fn genesis_header(network: Network) -> BlockHeader {
        let satoshi_merkle_root =
            "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";
        let (merkle_root, time, bits, nonce) = match network {
            Network::Mainnet => (
                satoshi_merkle_root,
                1_231_006_505,
                0x1d00_ffff,
                2_083_236_893,
            ),
            Network::Testnet4 => (
                "7aa0a7ae1e223414cb807e40cd57e667b718e42aaf9306db9102fe28912b7b4e",
                1_714_777_860,
                0x1d00_ffff,
                393_743_547,
            ),
            Network::Signet => (satoshi_merkle_root, 1_598_918_400, 0x1e03_77ae, 52_613_770),
            Network::Regtest | Network::Testnet3 => {
                (satoshi_merkle_root, 1_296_688_602, 0x207f_ffff, 2)
            }
            Network::Own(_) => unreachable!("only the known networks are asked for here"),
        };
        let mut merkle_bytes = parse_big_endian_hex(merkle_root).unwrap();
        merkle_bytes.reverse();
        BlockHeader {
            version: 1,
            previous_block_hash: bitcoin2050_primitives::BlockHash::default(),
            merkle_root: MerkleRoot::from_hash(Hash256::from_bytes(merkle_bytes)),
            time,
            bits,
            nonce,
        }
    }

    #[test]
    fn passing_each_genesis_hash_is_the_hash_of_its_genesis_header() {
        for parameters in FOLLOWED_CHAINS {
            let header = genesis_header(parameters.network());
            assert_eq!(
                header.block_hash(),
                parameters.genesis_block_hash(),
                "{:?}",
                parameters.network()
            );
        }
    }

    #[test]
    fn breaking_a_malformed_hash_does_not_parse() {
        let upper_case = "000000000019D6689C085AE165831E934FF763AE46A2A6C172B3F1B60A8CE26F";
        assert_eq!(parse_big_endian_hex(upper_case), None);
        assert_eq!(parse_big_endian_hex("00"), None);
        let with_a_letter_past_f =
            "g00000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26";
        assert_eq!(parse_big_endian_hex(with_a_letter_past_f), None);
    }

    #[test]
    fn neutral_only_signet_has_a_challenge() {
        for parameters in FOLLOWED_CHAINS {
            let is_signet = parameters.network() == Network::Signet;
            assert_eq!(parameters.signet_challenge().is_some(), is_signet);
        }
    }

    /// The hash as displayed reads back from the hash as stored.
    #[test]
    fn inverse_a_pinned_hash_displays_as_written() {
        assert_eq!(
            ChainParameters::SIGNET
                .genesis_block_hash()
                .as_hash()
                .to_display_hex(),
            "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
        );
    }

    /// The message start of a signet comes from its challenge: the first four bytes of the double
    /// SHA-256 of the challenge behind its length (BIP325).
    #[test]
    fn derived_the_signet_message_start_hashes_its_challenge() {
        let challenge = ChainParameters::SIGNET.signet_challenge().unwrap();
        let mut serialised = vec![u8::try_from(challenge.len()).unwrap()];
        serialised.extend_from_slice(challenge);
        let digest = Hash256::double_sha256(&serialised);
        assert_eq!(
            &digest.as_bytes()[..4],
            &ChainParameters::SIGNET.message_start()
        );
    }

    /// `OP_TRUE`, the challenge that any block satisfies.
    const CHALLENGE_OF_EVERYONE: &[u8] = &[0x51];
    /// The message start that the nodes of that signet show.
    const MESSAGE_START_OF_EVERYONES_SIGNET: [u8; 4] = [0x54, 0xd2, 0x6f, 0xbd];

    #[test]
    fn passing_a_signet_of_another_challenge_is_another_network() {
        let own_signet = ChainParameters::signet_of_challenge(CHALLENGE_OF_EVERYONE);

        assert_eq!(own_signet.signet_challenge(), Some(CHALLENGE_OF_EVERYONE));
        assert_eq!(
            own_signet.message_start(),
            MESSAGE_START_OF_EVERYONES_SIGNET
        );
    }

    /// What is known of the default signet is false on any other: a node would wait for a work that
    /// never comes, or ask the seeds of another network.
    #[test]
    fn breaking_a_signet_of_another_challenge_expects_nothing_of_the_default_one() {
        let own_signet = ChainParameters::signet_of_challenge(CHALLENGE_OF_EVERYONE);

        assert_eq!(own_signet.minimum_chain_work(), U256::ZERO);
        assert_eq!(own_signet.assumed_valid_block(), None);
        assert_eq!(own_signet.dns_seeds(), [""; 0]);
    }

    #[test]
    fn neutral_every_signet_has_the_rules_the_first_block_and_the_port_of_the_default_one() {
        let own_signet = ChainParameters::signet_of_challenge(CHALLENGE_OF_EVERYONE);
        let default_signet = ChainParameters::SIGNET;

        assert_eq!(own_signet.consensus(), default_signet.consensus());
        assert_eq!(
            own_signet.genesis_block_hash(),
            default_signet.genesis_block_hash()
        );
        assert_eq!(own_signet.default_port(), default_signet.default_port());
        assert_eq!(own_signet.headers_sync(), default_signet.headers_sync());
        assert_eq!(
            own_signet.prune_after_height(),
            default_signet.prune_after_height()
        );
    }

    /// The default challenge, given as if it were another, names the default network.
    #[test]
    fn inverse_the_default_challenge_gives_back_the_default_message_start() {
        let challenge = ChainParameters::SIGNET.signet_challenge().unwrap();
        let named_again = ChainParameters::signet_of_challenge(challenge);
        assert_eq!(
            named_again.message_start(),
            ChainParameters::SIGNET.message_start()
        );
    }

    /// Other seeds change whom a node asks, and nothing else.
    #[test]
    fn derived_other_seeds_change_nothing_but_the_seeds() {
        const SEEDS: &[&str] = &["seed.example.org:38333"];
        let default_signet = ChainParameters::SIGNET;
        let with_other_seeds = default_signet.with_dns_seeds(SEEDS);

        assert_eq!(with_other_seeds.dns_seeds(), SEEDS);
        assert_ne!(with_other_seeds, default_signet);
        assert_eq!(
            with_other_seeds.with_dns_seeds(default_signet.dns_seeds()),
            default_signet
        );
    }

    /// A chain with the first block of the signet and one number changed at a time.
    fn message_start_with(change: impl Fn(&mut OwnRules)) -> [u8; 4] {
        let mut rules = OwnRules {
            proof_of_work_limit_bits: 0x1e03_77ae,
            target_spacing_seconds: 8,
            blocks_per_period: 2_016,
            first_subsidy_sats: 5_000_000_000,
            halving_interval_blocks: 210_000,
        };
        change(&mut rules);
        let parameters = NetworkParameters::of_own_rules(rules).unwrap();
        own_message_start(&parameters, ChainParameters::SIGNET.genesis_block_hash())
    }

    /// Nodes that would not judge a block alike must not speak to each other.
    #[test]
    fn breaking_each_number_of_the_rules_changes_the_message_start() {
        let mut seen = vec![
            message_start_with(|_| {}),
            message_start_with(|rules| rules.proof_of_work_limit_bits = 0x1e03_77ad),
            message_start_with(|rules| rules.target_spacing_seconds = 9),
            message_start_with(|rules| rules.blocks_per_period = 2_017),
            message_start_with(|rules| rules.first_subsidy_sats -= 1),
            message_start_with(|rules| rules.halving_interval_blocks = 209_999),
        ];
        let rules = &NetworkParameters::SIGNET;
        let other_genesis = ChainParameters::REGTEST.genesis_block_hash();
        seen.push(own_message_start(rules, other_genesis));
        let count = seen.len();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), count);
        assert_eq!(message_start_with(|_| {}), message_start_with(|_| {}));
    }

    #[test]
    fn passing_a_chain_of_ones_own_has_its_rules_its_first_block_and_its_port() {
        let own = ChainParameters::of_own_chain(
            &NetworkParameters::SIGNET,
            ChainParameters::SIGNET.genesis_block_hash(),
            29_333,
        );
        assert_eq!(own.default_port(), 29_333);
        assert_eq!(own.consensus(), &NetworkParameters::SIGNET);
        assert_eq!(own.minimum_chain_work(), U256::ZERO);
        assert_eq!(own.assumed_valid_block(), None);
        assert_eq!(own.signet_challenge(), None);
        assert!(
            FOLLOWED_CHAINS
                .iter()
                .all(|known| known.message_start() != own.message_start())
        );
    }

    /// Nobody knows this chain beforehand: the seeds of another would give the addresses of another.
    #[test]
    fn breaking_a_chain_of_ones_own_asks_the_seeds_of_no_other() {
        let own = ChainParameters::of_own_chain(
            &NetworkParameters::SIGNET,
            ChainParameters::SIGNET.genesis_block_hash(),
            29_333,
        );
        assert_eq!(own.dns_seeds(), [""; 0]);
    }

    #[test]
    fn derived_each_minimum_work_fits_the_nodes_128_bit_counter() {
        for parameters in FOLLOWED_CHAINS {
            let bytes = parameters.minimum_chain_work().to_big_endian_bytes();
            assert!(bytes[..16].iter().all(|byte| *byte == 0));
        }
        assert_eq!(ChainParameters::REGTEST.minimum_chain_work(), U256::ZERO);
    }

    #[test]
    fn derived_each_chain_carries_its_own_consensus_parameters_and_its_port() {
        let expected = [
            (Network::Mainnet, 8333),
            (Network::Testnet4, 48_333),
            (Network::Signet, 38_333),
            (Network::Regtest, 18_444),
        ];
        for (parameters, (network, port)) in FOLLOWED_CHAINS.iter().zip(expected) {
            assert_eq!(parameters.network(), network);
            assert_eq!(parameters.consensus().network(), network);
            assert_eq!(parameters.default_port(), port);
        }
    }

    #[test]
    fn derived_the_second_pass_holds_more_headers_than_a_commitment_period() {
        let mainnet = ChainParameters::MAINNET.assumed_valid_block().unwrap();
        assert_eq!(mainnet.height.value(), 966_143);
        assert!(ChainParameters::REGTEST.assumed_valid_block().is_none());
        for parameters in FOLLOWED_CHAINS {
            let period = parameters.headers_sync().commitment_period_blocks.get();
            let buffer = parameters.headers_sync().redownload_buffer_blocks;
            assert!(buffer > period, "{:?}", parameters.network());
        }
    }
}
