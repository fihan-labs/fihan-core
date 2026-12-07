# Security Policy

## Scope and trust model

fihan-core is a **decoding library**. It reads an unsigned transaction envelope
and a simulation response and produces a descriptive report. It does not sign,
submit, hold keys, or make network calls except via the optional `rpc` feature's
`simulateTransaction` client. It makes **no safety or risk judgment** — consumers
must not treat its output as a safety verdict.

A simulation is a prediction against current ledger state, not a guarantee. A
report describes a transaction's likely effect at simulation time; actual on-chain
effect can differ if state changes before submission.

## What counts as a security issue

- A decoding result that **misrepresents** what a transaction does in a way a
  consumer could reasonably act on (e.g. a wrong address, wrong asset, wrong
  amount, or a balance effect shown as certain when it is not derivable).
- A panic, unbounded allocation, or hang reachable from untrusted envelope or
  simulation input.
- A balance change that is **silently dropped** rather than surfaced as a
  `BalanceEffectUndetermined` warning.

Decoding accuracy is the core promise; a correctness bug in the decoder is a
security bug.

## Reporting

Please report suspected vulnerabilities privately via GitHub's **"Report a
vulnerability"** (Security → Advisories) on this repository, rather than opening a
public issue. Include the envelope and/or simulation response that reproduces it
(testnet data preferred; never include secrets or mainnet signing material).

We aim to acknowledge reports within a few days and will coordinate a fix and
disclosure timeline with you.

## Audit status

fihan-core is **unaudited**. Review it before relying on it in a security-
sensitive flow.
