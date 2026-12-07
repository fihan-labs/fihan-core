//! # fihan-core
//!
//! **fi hàn** — Yoruba for *"to show"* or *"to reveal"*.
//!
//! A transaction intent decoder for Stellar/Soroban. Given an unsigned
//! transaction envelope (XDR), fihan-core simulates it and decodes what it would
//! actually do into a structured, human-readable [`IntentReport`]: which
//! contracts get invoked, what the authorization tree commits the signer to,
//! what balances move, and what it costs.
//!
//! ## What this is, and is not
//!
//! fihan-core **decodes and explains**. It does **not** score risk, maintain a
//! threat or blocklist, or declare a transaction "safe" or "malicious." Those are
//! different products with different trust models. Every field of the output
//! describes *what a transaction does*; none asserts intent, and none is a safety
//! judgment. "Transfers the full balance of an asset" is a description the crate
//! will make; "this is a drainer" is not.
//!
//! A simulation is a **prediction against current ledger state, not a
//! guarantee**: state can change between simulation and submission. This is
//! stated in [`report::IntentReport::disclaimer`], carried inside the data.
//!
//! ## Two entry points
//!
//! * [`decode_from_rpc_json`] — the pure core. Takes an already-captured
//!   `simulateTransaction` response and needs no network. This is what the test
//!   fixtures exercise, and what CI pipelines can use against recorded responses.
//! * `decode` / `decode_with` (the `rpc` feature) — simulate over the network
//!   and decode. `decode_with` takes any `rpc::SimulateTransaction`
//!   implementation, so the network is mockable.
//!
//! The pure core, decoding a recorded response with no network:
//!
//! ```no_run
//! use fihan_core::{decode_from_rpc_json, DecodeConfig};
//!
//! # fn run() -> Result<(), fihan_core::DecodeError> {
//! let envelope_xdr = "AAAAAgAAAAA...";
//! let recorded_response = r#"{"jsonrpc":"2.0","id":1,"result":{"latestLedger":42}}"#;
//! let report = decode_from_rpc_json(envelope_xdr, recorded_response, &DecodeConfig::default())?;
//! println!("{report}");
//! # Ok(())
//! # }
//! ```
//!
//! With the `rpc` feature, `decode` fetches the simulation itself:
//! `let report = decode(envelope_xdr, &config).await?;`.
//!
//! ## Decoding notes & known gaps
//!
//! See the project README for the verified decoding notes (with sources) and the
//! "Known gaps" section. In short: balance effects are **best-effort**, derived
//! from SAC events and ledger-entry diffs and cross-checked, with a per-effect
//! derivation and confidence; [`report::IntentReport::invocations`] and
//! [`report::IntentReport::authorizations`] are not the runtime call graph, while
//! [`report::IntentReport::runtime_trace`] is the actual executed call tree
//! reconstructed from diagnostic events (when the RPC returned them).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod error;
pub mod report;
pub mod sim;
pub mod warnings;

pub(crate) mod decode;

#[cfg(feature = "rpc")]
pub mod rpc;

pub use config::{DecodeConfig, NetworkConfig};
pub use decode::decode_from_rpc_json;
pub use error::DecodeError;
pub use report::{IntentReport, REPORT_SCHEMA_VERSION};

#[cfg(feature = "rpc")]
pub use rpc::{decode, decode_with, resolve_token_decimals, ReqwestRpcClient, SimulateTransaction};
