# The rules

In the order a node evaluates them: a header that breaks several is refused by the first. The reason is the one nodes give, so that you can compare.

## Of a header

| Rule | Reason | What it asks |
| --- | --- | --- |
| `CONSENSUS-HEADER-001` | `high-hash` | the compact target is not negative |
| `CONSENSUS-HEADER-002` | `high-hash` | the target is not zero |
| `CONSENSUS-HEADER-003` | `high-hash` | the target fits in 256 bits |
| `CONSENSUS-HEADER-004` | `high-hash` | the target is at most the network's limit |
| `CONSENSUS-HEADER-005` | `high-hash` | the hash of the header is at most its target |
| `CONSENSUS-HEADER-006` | `bad-diffbits` | the difficulty is the one expected at this height |
| `CONSENSUS-HEADER-007` | `time-too-old` | the time is after the median of the 11 blocks before |
| `CONSENSUS-HEADER-008` | `time-timewarp-attack` | the first block of a period is at most 600 seconds before its parent (BIP94, testnet4) |
| `CONSENSUS-HEADER-009` | `time-too-new` | the time is at most two hours ahead of the clock you give |
| `CONSENSUS-HEADER-010` | `bad-version(0x%08x)` | version 2 or more from the BIP34 height on |
| `CONSENSUS-HEADER-011` | `bad-version(0x%08x)` | version 3 or more from the BIP66 height on |
| `CONSENSUS-HEADER-012` | `bad-version(0x%08x)` | version 4 or more from the BIP65 height on |

`CONSENSUS-HEADER-009` is the only one that depends on the clock: a header it refuses may be valid later.

## Of a block, from where it is in the chain

| Rule | Reason | What it asks |
| --- | --- | --- |
| `CONSENSUS-BLOCK-006` | `bad-txns-nonfinal` | every transaction is final at this height and at the median time of the block before (BIP113) |
| `CONSENSUS-BLOCK-004` | `bad-cb-height` | the coinbase starts with the height of the block (BIP34) |
