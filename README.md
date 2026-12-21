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
`schemeId` 3 uses ML-KEM-1024. The [specification](spec/ERC-8441-schemeid3.md) is the text of
[ERC-8441](https://eips.ethereum.org/EIPS/eip-8441); the published draft still specifies ML-KEM-768
until this version reaches ethereum/ERCs. It is discussed on
[Ethereum Magicians](https://ethereum-magicians.org/t/erc-8441-hybrid-post-quantum-stealth-address-scheme/29923).
The two parameter sets do not interoperate: this tree rejects ML-KEM-768 meta-addresses and skips
their announcements.

## What is here

| path | what it is |
|---|---|
| `spec/ERC-8441-schemeid3.md` | the specification, a copy of `ERCS/erc-8441.md` in ethereum/ERCs, where its links to the vectors resolve |
| `crates/core` | the `StealthScheme` trait |
| `crates/ec` | secp256k1: SEC1 decoding, ECDH, scalar and point addition, the address |
| `crates/kem` | the `Kem` trait; ML-KEM-1024 over `ml-kem`, checked against NIST's ACVP cases; `Pair`, two KEMs side by side |
| `crates/per-payment` | the construction, generic over a KEM `Suite`; `SchemeId3` is its ML-KEM-1024 suite; ERC-5564's three methods for it (`erc5564`) |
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

`run_selftests.py` runs the `tools/test-*.py` scripts for sizes, vectors, snapshots and the NIST workflow. `gen_vectors.py --check` regenerates `vectors/` and compares it to what is committed. `check_measured.py` is included in `run_selftests.py`.

The [CI workflow](.github/workflows/ci.yml) runs on every pull request and on pushes
to `main` and `exp/ml-kem-1024`. It checks formatting, Clippy, Rust tests and
documentation, NIST file checksums, tooling tests and generated vectors.
It uses stable Rust and the committed NIST data. To require these checks before
merging, add `CI checks` as a required status check in the target branch's rules.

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
V3-20 checks a complete payment for each valid ML-KEM-1024 seed decapsulation
in [FIPS203-tr1 group 5](crates/kem/tests/acvp/encapDecap-tr1.json).

`pqsa-kem` runs all 167 ML-KEM-1024 cases in the three unmodified NIST ACVP files
under [tests/acvp](crates/kem/tests/acvp). [SHA256SUMS](crates/kem/tests/acvp/SHA256SUMS)
records the source revision, checksums and case IDs. The 15 seed decapsulations
check both the public API and the scanner against NIST's expected secret, including
implicit rejection. Expanded key checks and decapsulations use RustCrypto directly.

The [weekly NIST workflow](.github/workflows/ml-kem-acvp.yml) runs on Mondays at
11:00 UTC and can also be started manually. It tests the pinned revision and
retests ML-KEM-1024 in the runner checkout when its upstream cases change.
It also compares files under NIST's `gen-val/src/` whose paths contain `MLKEM`,
`ML-KEM` or `ML_KEM`, including the shared implementation, generator and tests.
New ML-KEM directories under `gen-val/json-files/` are also reported for review.
This path filter does not track changes confined to general utilities such as SHA-3.
NIST code is never executed.

A separate job uses GitHub's temporary token with `issues: write` to open an issue
or update an existing one, including when the updated vectors fail their tests.
Each report links the NIST revisions, changed cases and source paths, and the workflow run.
Repeated runs with the same NIST changes leave issues untouched, including closed issues.
To update the snapshot, review all three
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

## Other KEM suites

`schemeId` 3 is one suite of the construction: the spec's Section 4 says what another ERC fixes
to reuse it with a different KEM under its own `schemeId`, and Section 2.3 how senders choose
between the suites a recipient registered. In code a suite is four items:

```rust
#[derive(Clone, Copy, Debug)]
struct MySuite;

impl pqsa_per_payment::Suite for MySuite {
    const SCHEME_ID: u64 = /* its own schemeId */ 0xffff_0001;
    const NAME: &'static str = "my suite";
    const DOMAIN_SEPARATOR: &'static [u8] = b"my-suite/hybrid-payment/v1";
    type Kem = pqsa_kem::Pair<pqsa_kem::MlKem1024, OtherKem>;
}

type MyScheme = pqsa_per_payment::Hybrid<MySuite>;
```

`MyScheme` then has the whole `StealthScheme` interface, with its lengths taken from the KEM.
`crates/per-payment/tests/second_suite.rs` defines two such suites and checks that they round-trip
payments and that schemeId 3 and they skip each other's announcements. `SchemeId3`, `MetaAddress`,
`Announcement` and `Scanner` are the ML-KEM-1024 suite's, as before.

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

The plugins and the demo predate the move to ML-KEM-1024, and the TypeScript plugin and the demo
also put `ct` in `metadata`. Their announcements do not interoperate with this tree's until they
use ML-KEM-1024 and carry `ct` in `ephemeralPubKey`.

## Licence

Apache-2.0 for the code (`LICENSE`), CC0 for the specification text (`LICENSE-CC0`) per EIP-1.
