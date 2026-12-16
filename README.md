# PQ Stealth Addresses — schemeId 3

Scheme 3 extends [ERC-5564](https://eips.ethereum.org/EIPS/eip-5564) with one
announcement per payment. It combines ML-KEM-1024 and secp256k1 ECDH to protect
the link between an announcement and its recipient. **Spending still uses
secp256k1 ECDSA** and remains vulnerable to a quantum attacker.

| | |
|---|---|
| meta-address, registered once via ERC-6538 | `spending_pk(33) ‖ viewing_pk_ec(33) ‖ ek(1568)` = **1 634 B** |
| announcement, per payment | `epk ‖ ct` 1 601 B in `ephemeralPubKey`, `view_tag` 1 B in `metadata` = **1 602 B** |
| announcement gas, Prague | **88 440** for the one measured instance |
| first-time registration gas | **1 240 211** for the measured instance |
| native ETH payment (announce, fund, spend) | **130 440** |

The all-nonzero classical baselines are 28 313 gas for a 34 B announcement and 115 310 gas
for a 66 B registration. The registry entry is **24.8x the classical one in bytes** (1 634
against 66) and is paid once per `schemeId`. Against that classical baseline,
Scheme 3 is **3.12x in gas** (88 440 against 28 313) and is paid every time.

See further on [ethresearch](https://ethresear.ch/t/pq-anonymity-for-stealth-address-protocol/26094).
This branch experiments with ML-KEM-1024 under `schemeId` 3.
Its [specification](spec/ERC-8441-schemeid3.md) and wire format differ from the
[public ERC-8441 draft](https://eips.ethereum.org/EIPS/eip-8441) discussed on
[Ethereum Magicians](https://ethereum-magicians.org/t/erc-8441-hybrid-post-quantum-stealth-address-scheme/29923).
Senders and scanners must use the same version. This branch rejects ML-KEM-768
meta-addresses and skips their announcements.

## What is here

| path | what it is |
|---|---|
| `spec/ERC-8441-schemeid3.md` | Scheme 3 specification for this branch |
| `crates/core` | the `StealthScheme` trait |
| `crates/ec` | secp256k1: SEC1 decoding, ECDH, scalar and point addition, the address |
| `crates/kem` | ML-KEM-768 and ML-KEM-1024 over `ml-kem`, checked against NIST's ACVP cases |
| `crates/per-payment` | the scheme itself, and ERC-5564's three methods for it (`erc5564`) |
| `vectors/` | the fixtures saying what each row pins and which wrong output it distinguishes |
| `harness/` | the gas harnesses: real transactions against a real node, with their receipts |
| `tools/` | fixture generation, size derivation, and offline snapshot/document checks |
| `contracts/` | a readable ERC-5564 announcer source counterpart; the harness pins deployed runtime bytes |

## Tests

The Rust workspace requires Rust 1.89 or later.

Test with
```bash
cargo test --workspace --locked
python3 tools/run_selftests.py
python3 tools/gen_vectors.py --check
```

`run_selftests.py` runs the three `tools/test-*.py` scripts (sizes, vector generator, snapshot and docs). `gen_vectors.py --check` regenerates `vectors/` and compares it to what is committed. `check_measured.py` is included in `run_selftests.py`.

Gas, against a local Anvil node:

```bash
python3 harness/bench.py all --check
```

The Scheme 3 tests in [spec_vectors.rs](crates/per-payment/src/spec_vectors.rs)
compare the Rust implementation with vectors generated independently by
[gen_vectors.py](tools/gen_vectors.py) and [vecprim.py](tools/vecprim.py).
Both the generator and the Rust tests read the ML-KEM-1024 cases directly from
the pinned NIST files. The vectors use keyGen case 51, encapsulation cases
51 and 52, decapsulation cases 96 and 97, and key checks 156 and 158.

The fixed ML-KEM-768 cases in `vectors/tier1/` remain regression tests for
`pqsa-kem`. All 26 cases and both source file checksums match [NIST revision 975de31](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files).

For ML-KEM-768 and ML-KEM-1024, `pqsa-kem` reads two unmodified NIST ACVP files
from [tests/acvp](crates/kem/tests/acvp). [SHA256SUMS](crates/kem/tests/acvp/SHA256SUMS)
records the source revision, checksums and case IDs. These tests exercise key
generation, encapsulation and encapsulation key validation through the public API.
NIST supplies expanded keys for decapsulation, so those cases test RustCrypto directly.
Separate round trips exercise the public 64-byte seed API.

The [daily workflow](.github/workflows/ml-kem-acvp.yml) tests the pinned revision and
retests both parameter sets in the runner checkout if either upstream file changed.
It reports added, removed and modified cases. To update the snapshot, review both
files from a single NIST commit and update `SHA256SUMS` with them. Regenerate
the Scheme 3 fixtures with `python3 tools/gen_vectors.py` and review the diff.

## Secret ownership

`SchemeId3::bind` expands the ML-KEM key once. Borrow the scanner across announcements.
Cloning it copies the private key. With `ml-kem`'s `zeroize` feature, each copy is wiped on drop.

Owned seeds, shared secrets and offsets use `zeroize::Zeroizing`; spending keys use
`secrecy::SecretBox<[u8; 32]>`. Borrow signer input with `SchemeId3::spend_key_bytes(&key)`
via the `ExportableSpendKey` trait. Borrowed inputs and copies made by callers/signers need
their own secret owners. `Zeroizing` does not redact direct field debug output; the aggregate
secret types and spending key do redact it.

## Public representations

Construct `MetaAddress` and `Announcement` with `new(...)` or the byte parsers. Their
viewing/ephemeral points are required `CompressedPoint` values; private `ek`/`ct` buffers
have checked lengths and read-only `ek()`/`ct()` getters. Constructors check wire shape;
ML-KEM key validation and implicit rejection remain in the KEM engine.

## Randomness and key seeds

`announce_random` is the sender: it draws `esk` and ML-KEM's `m` from the operating system's
CSPRNG, as the spec's Section 2.4 requires. The seeded `announce` takes that randomness as input
so the vectors, the demo and the gas harness are reproducible; it is not a sender for real
payments. The harness feeds it seeds from SHAKE256 over a fixed secret and a counter, and takes
its keys from a fixed 128-byte keygen seed.

`keygen_seed` in `crates/core` derives a keygen seed from a 32-byte master key with HKDF-SHA256.
It is one way to meet the spec's Section 2.1, not part of the standard.

## Kohaku Integration PoC

[Kohaku-ts Plugin](https://github.com/0xakk0r0kamui/kohaku-sapq/tree/pqsa-scheme3/crates/pq-stealth-ts)

[Kohaku-rs Plugin](https://github.com/0xakk0r0kamui/kohaku-sapq-rs/tree/feat/kohaku-stealth/crates/stealth)

## Demo

[Code](https://github.com/0xakk0r0kamui/pq-stealth-scheme3-demo)

[Demo](https://0xakk0r0kamui.github.io/pq-stealth-scheme3-demo/)

[CLI](https://github.com/0xakk0r0kamui/pq-stealth-scheme3-demo-cli)

The TypeScript plugin and the demo predate the current wire layout. They put `ct` in `metadata`,
so their announcements do not interoperate with this tree's until they move `ct` into
`ephemeralPubKey`.

## Licence

Apache-2.0 for the code (`LICENSE`), CC0 for the specification text (`LICENSE-CC0`) per EIP-1.
