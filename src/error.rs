//! Error types.
//!
//! A [`DecodeError`] is reserved for failures that prevent producing **any**
//! report: an unparseable envelope, a transport failure, or a malformed RPC
//! response. A simulation that *itself returns an error* is **not** a
//! `DecodeError`; it yields a report with
//! [`SimulationStatus::Failed`](crate::report::SimulationStatus::Failed) and a
//! [`Warning::SimulationError`](crate::warnings::Warning::SimulationError).

use thiserror::Error;

/// An error that prevented producing a report.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The transaction envelope could not be parsed from the provided XDR.
    #[error("could not parse transaction envelope from XDR: {0}")]
    EnvelopeParse(String),

    /// A base64/XDR value inside the simulation or envelope could not be read.
    #[error("could not decode XDR value ({context}): {source}")]
    Xdr {
        /// Where the failure occurred.
        context: String,
        /// The underlying XDR error.
        #[source]
        source: stellar_xdr::Error,
    },

    /// The RPC response JSON did not match the expected JSON-RPC shape.
    #[error("could not parse simulation response JSON: {0}")]
    ResponseParse(String),

    /// The JSON-RPC call returned a protocol-level error object.
    #[error("RPC returned an error (code {code}): {message}")]
    RpcError {
        /// The JSON-RPC error code.
        code: i64,
        /// The JSON-RPC error message.
        message: String,
    },

    /// The RPC transport failed (only possible via the `rpc` feature).
    #[error("RPC transport error: {0}")]
    Transport(String),
}

impl DecodeError {
    /// Helper to build an [`DecodeError::Xdr`] with context.
    pub(crate) fn xdr(context: impl Into<String>, source: stellar_xdr::Error) -> Self {
        DecodeError::Xdr {
            context: context.into(),
            source,
        }
    }
}
