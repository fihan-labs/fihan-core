# Contributing to fihan-core

Thanks for your interest. fihan-core aims to be a small, auditable decoding engine
that other projects can build on. Contributions that keep it that way are very
welcome.

## The one rule that shapes everything

fihan-core **describes**; it does not **judge**. Output states what a transaction
does. It never scores risk, consults a blocklist, or labels a transaction safe or
malicious. If a change would make the crate assert intent or safety, it belongs in
a different project. "Transfers the full balance" is a description we accept;
"this is a drainer" is not.

A simulation is a prediction against current ledger state, not a guarantee. Keep
that framing in docs, field names, and output.

## Getting started

```sh
cargo test                 # pure core; no network
cargo test --all-features  # also builds the rpc client path (mocked, no network)
cargo clippy --all-targets --all-features
cargo fmt --all
```

All four must be clean before a PR. CI runs them on Linux, plus
`cargo doc --all-features` with warnings denied.

On Windows, the `rpc` feature needs the MSVC toolchain or a full MinGW; the pure
core builds anywhere. See the README's toolchain note.

## Project layout

```
src/lib.rs          public API and crate docs (incl. the "what this is not" boundary)
src/report.rs       IntentReport types, serde, and the Display impl
src/warnings.rs     the Warning enum and its detectors (one fn per pattern)
src/decode/         envelope, scval-to-human, auth tree, balance effects
src/rpc.rs          the SimulateTransaction trait + reqwest client (feature `rpc`)
src/sim.rs          the typed simulateTransaction response (internal)
tests/fixtures/     envelope + recorded-response pairs; no network in tests
```

## Adding a warning detector (a self-contained contribution)

1. Add a variant to `Warning` in `src/warnings.rs` carrying the data it reports.
2. Add its arm to `Warning::describe`.
3. Write one detector: `fn detect_<thing>(ctx: &DetectorContext) -> Vec<Warning>`.
   A detector reads only `DetectorContext` and returns what it found — no other
   side effects.
4. Register it in the `DETECTORS` array.
5. Add a unit test for it in the `tests` module.

Keep detectors structural and descriptive. A detector that encodes a risk opinion
will be declined.

## Changing `IntentReport`

`IntentReport` is a published contract consumed by other repos. Any change to an
existing field's shape is a breaking change: bump the major in
`REPORT_SCHEMA_VERSION` and call it out in the PR. Additive, optional fields bump
the minor. New big integers are strings; amounts are raw/unscaled.

## Fixtures

- Synthetic fixtures are generated: edit `examples/gen_fixtures.rs` and run
  `cargo run --example gen_fixtures`. The XDR inside them is built with
  `stellar-xdr`, so it is real and round-trips.
- Real testnet fixtures come from `fixtures/capture.sh` (friendbot-funded
  throwaway accounts, unsigned envelopes). Commit both the `.envelope.txt` and the
  `.response.json`. Never commit secrets; simulation needs none.

## Commits

Small, focused commits with clear messages. Verify `cargo test`,
`cargo clippy --all-features`, and `cargo fmt` locally first.

## Verify, don't guess

This crate decodes a live protocol. When adding decoding logic, confirm field
names and shapes against current official sources (developers.stellar.org, the
`stellar-xdr` docs, the protocol CAPs) and cite them in the PR. The README's
"Decoding notes" is the model: a claim, then its source.
