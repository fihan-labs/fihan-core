# fihan-core

A transaction intent decoder for Stellar/Soroban.

> **fi hàn** is Yoruba for *"to show"* or *"to reveal"*.

Given an unsigned transaction envelope (XDR), fihan-core simulates it against a
Stellar RPC and decodes what it would actually do into a structured,
human-readable report: which contracts get invoked, what the authorization tree
commits the signer to, what balances move, and what it costs.

Signing a Soroban transaction today means trusting an opaque XDR blob. Stellar
RPC exposes `simulateTransaction` as a raw primitive, but nothing turns its
output into *"this transaction transfers 500 USDC from you to CABC…, authorizes
contract CDEF… to move your tokens, and costs 0.003 XLM."* Consumer wallets get
this through a closed commercial service; dApp developers, DAO co-signers, and CI
pipelines have nothing they can self-host or audit. fihan-core is that decoding
engine, as a reusable library.

## What this is NOT

fihan-core **decodes and explains**. It does **not**:

- score risk, or compute a "safety" number;
- maintain or consult a threat list or blocklist;
- declare a transaction "safe", "malicious", or a "drainer".

Those are different products with different trust models. Every field of the
output *describes what a transaction does*; none asserts intent. "Transfers the
full balance of an asset" is a description this crate will make; "this is a
drainer" is not.

A simulation is a **prediction against current ledger state, not a guarantee**:
state can change between simulation and submission. This is stated in the report
type itself (`IntentReport::disclaimer`) so it travels with the data.

## Quickstart

```toml
[dependencies]
fihan-core = "0.1"                      # pure, network-free decoder
# fihan-core = { version = "0.1", features = ["rpc"] }   # + reqwest RPC client
```

Decode an already-captured simulation response (no network — this is what CI
pipelines and the test suite use):

```rust
use fihan_core::{decode_from_rpc_json, DecodeConfig};

let report = decode_from_rpc_json(envelope_xdr, recorded_response_json, &DecodeConfig::default())?;
println!("{report}");               // human-readable terminal rendering
let json = serde_json::to_string(&report)?;   // or the stable JSON contract
```

With the `rpc` feature, fetch the simulation over the network:

```rust
use fihan_core::{decode, DecodeConfig, NetworkConfig};

let config = DecodeConfig::new(NetworkConfig::testnet("https://soroban-testnet.stellar.org"));
let report = decode(envelope_xdr, &config).await?;
```

`decode_with(client, …)` takes any `rpc::SimulateTransaction` implementation, so
the network is mockable in tests.

## Decoding notes (verified)

These notes record what was confirmed from current sources before implementation.
Crate versions and protocol facts shift; re-verify against the sources before
relying on them.

### `simulateTransaction` response

The result object carries `latestLedger`, `minResourceFee` (stringified stroops,
absent on error), `transactionData` (base64 `SorobanTransactionData`), `events`,
`results`, `stateChanges`, an optional `restorePreamble`, and a string `error` on
failure. Per-call authorizations live in `results[0].auth` (base64
`SorobanAuthorizationEntry`). `stateChanges` entries are
`{ type, key, before, after }` with base64 `LedgerEntry` `before`/`after`
(a creation has no `before`; a deletion has no `after`).
Source: [simulateTransaction reference][sim-ref].

**`events` are `DiagnosticEvent` XDR, not bare `ContractEvent`.** This was caught
against real testnet output (each event is a `ContractEvent` wrapped with an
`in_successful_contract_call` flag). The decoder accepts either.

### Authorization tree

`SorobanAuthorizationEntry { credentials, root_invocation }`.
`root_invocation` is a `SorobanAuthorizedInvocation { function, sub_invocations }`
tree. **Protocol 23 / CAP-0064 is live:** `SorobanCredentials` now has
`SourceAccount`, `Address`, `AddressV2`, and `AddressWithDelegates`; the decoder
handles all four (delegate signatures are not yet modeled).
Source: [SorobanAuthorizationEntry][auth-ref], [CAP-0064][cap64].

### Balance effects — best-effort, by design

Deriving balance changes from simulation output is a real research question, and
the honest answer is **partially derivable**. The decoder uses two channels and
cross-checks them, annotating each effect with how it was derived and a
confidence:

| Case | Source | Confidence |
|---|---|---|
| Native XLM / SAC assets (incl. SAC-wrapped classic) | SAC event, corroborated by ledger diff | `EventAndDiffAgree` → High |
| Same, single channel only | SAC event **or** ledger diff | Medium / High |
| Custom SEP-41 token with standard events | event | Medium |
| Custom SEP-41 token, no standard event, no readable diff | — | emits `BalanceEffectUndetermined` |

For a classic account a SAC balance lives in the **trustline** ledger entry;
native XLM in the **account** entry; a contract holder's balance in SAC
**contract-data** under the `Balance` key. The **fee debit never appears** in
`stateChanges` — it is reported only in `FeeEstimate`, never as a balance effect.
A real A→B testnet transfer in the fixtures confirms the event and the account
diff agree and the fee does not contaminate the diff.
Sources: [CAP-67 classic→event discussion][cap67],
[wallet-backend state changes][wb719], [wallet-backend SAC trustline][wb734].

**Amounts are raw, unscaled, smallest-unit integers, as strings.** `"5000000000"`
is 500 of a 7-decimal asset, not 5 billion of it. Scaling needs the asset's
decimals; `BalanceEffect::asset_decimals` is populated for native/SAC assets
(7) and left `None` for custom tokens. Treating the raw amount as already scaled
is a silent 10⁷ error.

**Custom SEP-41 token decimals** can be resolved on the `rpc` path by setting
`DecodeConfig::resolve_token_decimals` (default off). For each distinct custom
token with unknown decimals, the decoder simulates the token's read-only
`decimals()` getter (one extra `simulateTransaction` call; no funded account
needed) and fills in `asset_decimals`. It is best-effort: a token that does not
implement `decimals()` is simply left `None`, never failing the decode. You can
also call `resolve_token_decimals(&mut report, &client)` directly.

### Crates and RPC client

- [`stellar-xdr`][x1] `30.0.0` — envelope, auth-tree, ScVal, and ledger-entry
  decoding (feature `base64`).
- [`stellar-strkey`][x2] `1.0` — `G…`/`C…`/`M…` strkey rendering.
- RPC: **`reqwest` + typed JSON-RPC** behind a `SimulateTransaction` trait,
  rather than the official [`stellar-rpc-client`][x3]. The crate's value is
  offline, fixture-driven decoding, so it owns a `serde` response type (fixtures
  are then just recorded JSON), keeps the dependency surface small, and decouples
  from the protocol-pinned release cadence of the official client. The official
  client is a validated drop-in alternative behind the same trait.

## The `IntentReport` schema (stable contract)

`IntentReport` is the contract between fihan-core, fihan-service, and the web UI.
It serializes to stable JSON; treat field names as API surface. It is versioned
via `schema_version` (`REPORT_SCHEMA_VERSION`, currently `0.2.0`): a breaking
change to any field's shape bumps the major, additive fields bump the minor.

| Field | Meaning |
|---|---|
| `schema_version` | the contract version |
| `network` | `{ passphrase, label }` the report was produced against |
| `summary` | one plain-English sentence (descriptive, never a judgment) |
| `source_account` | the transaction source (strkey) |
| `simulation` | `{"status":"success"}` or `{"status":"failed","error":…}` |
| `fee` | inclusion fee, estimated resource fee, and total, in stroops |
| `resources` | CPU / memory / read / write usage (all optional) |
| `invocations` | host functions the tx **directly** calls (see below) |
| `authorizations` | the auth tree — what the signer **consents to allow** (nested) |
| `balance_effects` | per-address, per-asset deltas with derivation + confidence |
| `runtime_trace` | the actual executed call graph from diagnostic events (see below) |
| `warnings` | typed structural observations (never risk scores) |
| `raw` | the untyped simulation response passthrough (see below) |
| `disclaimer` | the standing "prediction, not a guarantee" statement |

Two deliberate boundaries:

- **`invocations` and `authorizations` are not the runtime call graph.**
  `invocations` is what the transaction directly calls (the envelope's host
  functions); it is not expanded with downstream calls. `authorizations` nests
  only calls that reach a `require_auth` check. The *actual* executed call tree —
  including cross-contract calls that reach no auth check — is in `runtime_trace`
  (see below), reconstructed from diagnostic events; `runtime_trace.available`
  tells you whether the RPC returned the diagnostics to build it.
- **`raw` is untyped** (`serde_json::Value`), on purpose: an escape hatch that
  shared the failure mode of the thing it escapes would be no escape hatch. It
  survives fields modeled wrong here and fields a protocol upgrade adds.
  `include_raw` defaults **on** in this crate; **fihan-service should default it
  off** and expose it as an opt-in request parameter, since a full simulation
  payload on every response is heavy.

### Warnings are extensible

Each warning is a typed variant of the `Warning` enum with one detector function
behind it (`warnings::detect_*`). Adding a warning is a self-contained change: a
variant, a `describe` arm, a detector registered in `DETECTORS`, and a test. The
MVP ships `SimulationError`, `AuthorizesNonInvokedContract`,
`TransfersFullBalance`, `BalanceEffectUndetermined`, and `UnrecognizedValue`.

### Runtime call trace

`runtime_trace` is the actual executed call graph, reconstructed by replaying the
`fn_call` / `fn_return` diagnostic events the RPC emits for a simulation (on by
default for `simulateTransaction`). Each `CallTraceNode` has the callee contract,
function, decoded args, return value, and nested `sub_calls`. Unlike
`invocations`/`authorizations`, it captures cross-contract calls that reach no
`require_auth` check. `runtime_trace.available` is `false` when the RPC returned
no diagnostics (or there was no invocation); the real testnet fixtures carry real
diagnostics, so their trace is populated.

## Known gaps

- **Diagnostics-dependent trace.** `runtime_trace` reflects what the RPC's
  diagnostic events reported; against an RPC with diagnostics disabled it is
  marked unavailable rather than guessed at.
- **Custom SEP-41 tokens** that neither emit standard events nor expose a
  readable ledger diff produce a `BalanceEffectUndetermined` warning rather than
  a silent omission.
- **Delegate signatures** on `AddressWithDelegates` credentials are decoded as
  the core address credential; the delegate list is not yet surfaced.
- **256-bit integers** are rendered as `0x`-hex (128-bit and smaller are decimal
  strings); Soroban token amounts are `i128`, so this is an edge case.

## Testing & fixtures

The test suite needs **no network**. Fixtures are envelope + recorded-response
pairs under `tests/fixtures/`:

- Synthetic scenarios (valid XDR built with `stellar-xdr`): `payment`,
  `token_transfer`, `multi_hop`, `nested_auth`, `sim_error`. Regenerate with
  `cargo run --example gen_fixtures`.
- **Real testnet captures**: `testnet_native_self_transfer` and
  `testnet_native_transfer`, captured from live `simulateTransaction` output via
  `fixtures/capture.sh` (friendbot-funded throwaway accounts; unsigned envelopes;
  no secrets).

```sh
cargo test                 # pure core
cargo test --all-features  # + the rpc client path (via a mock, still no network)
```

### Windows toolchain note

The pure core builds everywhere. The `rpc` feature pulls `reqwest`/`tokio`, which
need `windows-sys` import libraries; on the `x86_64-pc-windows-gnu` toolchain that
requires a full MinGW (`dlltool` **and** an assembler). Use the
`x86_64-pc-windows-msvc` toolchain (with VS C++ build tools), or build on
Linux/macOS. CI builds `--all-features` on Linux.

## License

Apache-2.0. See [LICENSE](LICENSE). Contributions welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

[sim-ref]: https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/simulateTransaction
[auth-ref]: https://docs.rs/soroban-sdk/latest/soroban_sdk/xdr/struct.SorobanAuthorizationEntry.html
[cap64]: https://github.com/stellar/stellar-protocol/blob/master/core/cap-0064.md
[cap67]: https://github.com/orgs/stellar/discussions/1553
[wb719]: https://github.com/stellar/wallet-backend/pull/719
[wb734]: https://github.com/stellar/wallet-backend/pull/734
[x1]: https://crates.io/crates/stellar-xdr
[x2]: https://crates.io/crates/stellar-strkey
[x3]: https://crates.io/crates/stellar-rpc-client
