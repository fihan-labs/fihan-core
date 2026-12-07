//! The [`IntentReport`] type: the stable contract between fihan-core and its
//! consumers (fihan-service, the web UI, CI pipelines).
//!
//! # What this report is, and is not
//!
//! An [`IntentReport`] **describes what a transaction would do** if submitted
//! against the ledger state the simulation ran against. It does not score risk,
//! consult a blocklist, or assert that a transaction is safe or malicious. Every
//! field is descriptive. See the crate-level documentation for the full boundary.
//!
//! A simulation is a **prediction against current ledger state, not a guarantee**:
//! state can change between simulation and submission. [`IntentReport::disclaimer`]
//! carries this statement inside the data itself so it travels with the report.
//!
//! # Call graph completeness (read before using `invocations` or `authorizations`)
//!
//! Neither [`IntentReport::invocations`] nor [`IntentReport::authorizations`] is a
//! complete runtime call graph.
//!
//! * `invocations` is **what the transaction directly calls** — the host
//!   function(s) carried in the envelope's operations. It is not expanded with
//!   downstream cross-contract calls, because those are not present in the
//!   envelope.
//! * `authorizations` is **what the signer consents to allow** — the authorization
//!   tree. Its nesting (`sub_invocations`) covers only calls that reach a
//!   `require_auth` / `require_auth_for_args` check. A contract-to-contract call
//!   with no auth check appears in neither field.
//!
//! The actual executed call graph is a separate field, [`RuntimeTrace`],
//! reconstructed from diagnostic `fn_call` / `fn_return` events. It **is** the
//! complete runtime trace (including no-auth cross-contract calls) when the RPC
//! returned diagnostics; check [`RuntimeTrace::available`].

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::warnings::Warning;

/// Schema version of the [`IntentReport`] contract.
///
/// Consumers should check this. It follows semantic versioning: a breaking change
/// to the shape of any field bumps the major; additive fields bump the minor.
pub const REPORT_SCHEMA_VERSION: &str = "0.2.0";

/// The standing disclaimer embedded in every report.
pub const DISCLAIMER: &str = "This report describes what the transaction would do based on a \
simulation against current ledger state. It is a prediction, not a guarantee: state can change \
before submission. It describes behavior only and makes no safety or risk judgment.";

/// The decoded intent of a Stellar/Soroban transaction.
///
/// Serializes to stable JSON. This is the contract consumed by downstream repos;
/// treat field names as API surface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntentReport {
    /// Schema version; equal to [`REPORT_SCHEMA_VERSION`] at the time of writing.
    pub schema_version: String,

    /// The network the simulation was interpreted against.
    pub network: NetworkRef,

    /// A short, plain-English sentence describing the transaction.
    pub summary: String,

    /// The transaction's source account (strkey, `G...` or `M...`).
    pub source_account: String,

    /// Whether the simulation succeeded. A failed simulation still yields a
    /// report (with a [`Warning::SimulationError`]); it is not a hard error.
    pub simulation: SimulationStatus,

    /// Fee estimate. Resource fees come from simulation and are themselves an
    /// estimate.
    pub fee: FeeEstimate,

    /// Resource usage reported by simulation. All fields are optional because
    /// availability varies by response and protocol version.
    pub resources: ResourceUsage,

    /// The host function(s) the transaction directly invokes. **Not** a complete
    /// call graph; see the module docs.
    pub invocations: Vec<Invocation>,

    /// The authorization tree: what the signer is being asked to allow. Nesting
    /// lives here (`AuthorizedInvocation::sub_invocations`) and covers only
    /// auth-checked calls; see the module docs.
    pub authorizations: Vec<Authorization>,

    /// Per-address, per-asset balance deltas, each annotated with how it was
    /// derived and a confidence. Best-effort: see [`BalanceEffect`] and the
    /// README for what is and is not derivable.
    pub balance_effects: Vec<BalanceEffect>,

    /// The runtime call graph reconstructed from diagnostic `fn_call`/`fn_return`
    /// events. Unlike `invocations` and `authorizations`, this **is** the actual
    /// executed call tree — when diagnostics were available (see
    /// [`RuntimeTrace::available`]).
    pub runtime_trace: RuntimeTrace,

    /// Structural observations. Never risk scores. Each is a typed [`Warning`].
    pub warnings: Vec<Warning>,

    /// The underlying simulation response, untyped, for consumers that need to go
    /// deeper than this report models. Present when
    /// [`DecodeConfig::include_raw`](crate::DecodeConfig::include_raw) is set
    /// (the default in this crate). A full payload is heavy; fihan-service should
    /// default this OFF behind an opt-in parameter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<serde_json::Value>,

    /// The standing disclaimer ([`DISCLAIMER`]), carried in the data so it is
    /// not lost when the report is forwarded.
    pub disclaimer: String,
}

/// The network a report was produced against.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkRef {
    /// Network passphrase, e.g. `"Test SDF Network ; September 2015"`.
    pub passphrase: String,
    /// A friendly label (`"testnet"`, `"public"`, or `"custom"`).
    pub label: String,
}

/// Outcome of the simulation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SimulationStatus {
    /// Simulation succeeded.
    Success,
    /// Simulation returned an error. The report is still produced, describing as
    /// much as could be read from the envelope and any partial response.
    Failed {
        /// The error string the RPC returned.
        error: String,
    },
}

/// Fee estimate, in stroops (1 XLM = 10,000,000 stroops).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeEstimate {
    /// The inclusion fee declared in the envelope.
    pub inclusion_fee_stroops: u64,
    /// The recommended minimum resource fee from simulation (`minResourceFee`).
    /// `None` when simulation errored or did not report one.
    pub min_resource_fee_stroops: Option<u64>,
    /// `inclusion_fee_stroops + min_resource_fee_stroops`, when the latter is known.
    pub total_estimated_stroops: Option<u64>,
    /// Human note on how to read this estimate.
    pub note: String,
}

/// Resource usage from simulation. All optional; availability varies.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResourceUsage {
    /// CPU instructions.
    pub cpu_instructions: Option<u64>,
    /// Memory bytes.
    pub mem_bytes: Option<u64>,
    /// Ledger bytes read.
    pub read_bytes: Option<u64>,
    /// Ledger bytes written.
    pub write_bytes: Option<u64>,
}

/// The runtime call graph reconstructed from diagnostic events.
///
/// Stellar RPC emits `fn_call` / `fn_return` diagnostic events for a simulated
/// invocation (when diagnostics are enabled, which is the default for
/// `simulateTransaction`). Replaying them reconstructs the actual executed call
/// tree — including cross-contract calls that reach no `require_auth` check and
/// so appear in neither `invocations` nor `authorizations`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeTrace {
    /// Whether `fn_call`/`fn_return` diagnostics were present to reconstruct from.
    /// When `false`, `roots` is empty and no runtime trace could be derived (the
    /// RPC did not return diagnostics, or there was no invocation).
    pub available: bool,
    /// The root call(s), in execution order. Each node nests the calls it made.
    pub roots: Vec<CallTraceNode>,
    /// Human note on how to read the trace.
    pub note: String,
}

/// One node in the runtime call graph: a single contract-function call and the
/// calls it in turn made.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallTraceNode {
    /// The contract called (strkey `C...`), when resolvable.
    pub contract_id: Option<String>,
    /// The function invoked.
    pub function_name: Option<String>,
    /// Decoded call arguments.
    pub args: Vec<DecodedValue>,
    /// The decoded return value, if a matching `fn_return` was observed.
    pub return_value: Option<DecodedValue>,
    /// The calls this call made, in execution order.
    pub sub_calls: Vec<CallTraceNode>,
}

/// A host function the transaction directly invokes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invocation {
    /// What kind of host function this is.
    pub kind: InvocationKind,
    /// The contract called (strkey `C...`), for [`InvocationKind::InvokeContract`].
    pub contract_id: Option<String>,
    /// The function name, for [`InvocationKind::InvokeContract`].
    pub function_name: Option<String>,
    /// Decoded arguments.
    pub args: Vec<DecodedValue>,
}

/// The kind of host function.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InvocationKind {
    /// A call to a contract function.
    InvokeContract,
    /// Deployment of a new contract instance.
    CreateContract,
    /// Upload of contract Wasm bytecode.
    UploadWasm,
}

/// An authorization the signer is asked to grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Authorization {
    /// Who authorizes this subtree.
    pub credentials: AuthCredentials,
    /// The root of the authorized invocation tree.
    pub root: AuthorizedInvocation,
    /// A plain-English summary of what is being authorized.
    pub summary: String,
}

/// The credentials that authorize an [`Authorization`] subtree.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthCredentials {
    /// Authorized implicitly by the transaction's source account signature.
    SourceAccount,
    /// Authorized by a specific address, with its own nonce and expiration.
    Address {
        /// The authorizing address (strkey `G...` or `C...`).
        address: String,
        /// The authorization nonce.
        nonce: i64,
        /// The ledger past which the authorization signature is no longer valid.
        signature_expiration_ledger: u32,
    },
}

/// A node in the authorized invocation tree.
///
/// `sub_invocations` covers only calls that reach a `require_auth` check; it is
/// not a complete call graph (see the module docs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizedInvocation {
    /// What is being authorized at this node.
    pub kind: AuthorizedFunctionKind,
    /// The contract (strkey `C...`), for a contract-function authorization.
    pub contract_id: Option<String>,
    /// The function name, for a contract-function authorization.
    pub function_name: Option<String>,
    /// Decoded arguments.
    pub args: Vec<DecodedValue>,
    /// Authorized sub-invocations (auth-checked calls only).
    pub sub_invocations: Vec<AuthorizedInvocation>,
}

/// The kind of function authorized at an [`AuthorizedInvocation`] node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizedFunctionKind {
    /// A contract function call.
    ContractFn,
    /// A contract-creation host function.
    CreateContractHostFn,
}

/// A per-address, per-asset balance delta.
///
/// Best-effort. The `amount` is the **raw, unscaled, smallest-unit integer** as a
/// decimal string (e.g. `"5000000000"` for 500 of a 7-decimal asset) — it is
/// **never** scaled to a display value, because scaling requires the asset's
/// decimals. Use [`BalanceEffect::asset_decimals`] to scale when present. Treating
/// the raw amount as already-scaled is a silent 10^7 error.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalanceEffect {
    /// Whose balance moves (strkey `G...` or `C...`).
    pub address: String,
    /// Which asset moves.
    pub asset: AssetRef,
    /// The magnitude of the change, raw smallest-unit integer, as a decimal
    /// string. Unsigned; see [`BalanceEffect::direction`] for the sign.
    pub amount: String,
    /// Whether the address gains (`Credit`) or loses (`Debit`) the asset.
    pub direction: BalanceDirection,
    /// The asset's decimals, when resolvable (7 for native and SAC-wrapped
    /// classic assets). `None` means the consumer must resolve decimals itself
    /// before scaling.
    pub asset_decimals: Option<u32>,
    /// How this effect was derived.
    pub derivation: Derivation,
    /// Confidence in this effect given its derivation.
    pub confidence: Confidence,
    /// Human note on the derivation.
    pub note: String,
}

/// Direction of a [`BalanceEffect`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BalanceDirection {
    /// The address receives the asset.
    Credit,
    /// The address sends the asset.
    Debit,
}

/// How a [`BalanceEffect`] was derived from the simulation output.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Derivation {
    /// From a Stellar Asset Contract event (`transfer`/`mint`/`burn`/`clawback`).
    SacEvent,
    /// From a ledger-entry diff in `stateChanges` (`before`/`after`).
    LedgerEntryDiff,
    /// From a SAC event and a ledger-entry diff that agree. Highest confidence.
    EventAndDiffAgree,
}

/// Confidence in a derived [`BalanceEffect`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Corroborated across both channels, or an exact ledger diff.
    High,
    /// Derived from a single channel.
    Medium,
    /// Derived with assumptions that may not hold.
    Low,
}

/// A reference to an asset that moves in a [`BalanceEffect`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetRef {
    /// The asset's category.
    pub kind: AssetKind,
    /// The token/SAC contract id (strkey `C...`), when known.
    pub contract_id: Option<String>,
    /// The classic asset code, when known.
    pub code: Option<String>,
    /// The classic asset issuer (strkey `G...`), when known.
    pub issuer: Option<String>,
}

impl AssetRef {
    /// Native XLM.
    pub fn native() -> Self {
        AssetRef {
            kind: AssetKind::Native,
            contract_id: None,
            code: None,
            issuer: None,
        }
    }

    /// A token or SAC identified only by its contract id.
    pub fn contract_token(contract_id: impl Into<String>) -> Self {
        AssetRef {
            kind: AssetKind::ContractToken,
            contract_id: Some(contract_id.into()),
            code: None,
            issuer: None,
        }
    }

    /// A classic asset identified by code and issuer.
    pub fn classic_credit(code: impl Into<String>, issuer: impl Into<String>) -> Self {
        AssetRef {
            kind: AssetKind::ClassicCredit,
            contract_id: None,
            code: Some(code.into()),
            issuer: Some(issuer.into()),
        }
    }

    /// True if two refs plausibly name the same asset (shared contract id, shared
    /// code+issuer, or both native).
    pub fn same_asset(&self, other: &AssetRef) -> bool {
        if self.kind == AssetKind::Native && other.kind == AssetKind::Native {
            return true;
        }
        if let (Some(a), Some(b)) = (&self.contract_id, &other.contract_id) {
            if a == b {
                return true;
            }
        }
        self.code.is_some() && self.code == other.code && self.issuer == other.issuer
    }

    /// A short label for display.
    pub fn label(&self) -> String {
        match self.kind {
            AssetKind::Native => "XLM".to_string(),
            AssetKind::ClassicCredit => match (&self.code, &self.issuer) {
                (Some(c), Some(i)) => format!("{c}:{i}"),
                (Some(c), None) => c.clone(),
                _ => "classic asset".to_string(),
            },
            AssetKind::ContractToken => match &self.contract_id {
                Some(c) => c.clone(),
                None => "token".to_string(),
            },
        }
    }
}

/// The category of an [`AssetRef`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    /// Native XLM.
    Native,
    /// A token addressed by contract id (a SAC or a SEP-41 token).
    ContractToken,
    /// A classic asset addressed by code and issuer.
    ClassicCredit,
}

/// A decoded `ScVal`, in a JSON-safe, human-readable form.
///
/// Adjacently tagged: serializes as `{ "kind": "...", "value": ... }`, with
/// `value` omitted for unit variants. 128-bit integers are decimal strings;
/// 256-bit integers are `0x`-prefixed big-endian hex (MVP); byte strings are hex.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum DecodedValue {
    /// A boolean.
    Bool(bool),
    /// The absence of a value.
    Void,
    /// Unsigned 32-bit.
    U32(u32),
    /// Signed 32-bit.
    I32(i32),
    /// Unsigned 64-bit.
    U64(u64),
    /// Signed 64-bit.
    I64(i64),
    /// A point in time (seconds since epoch), unsigned 64-bit.
    Timepoint(u64),
    /// A duration in seconds, unsigned 64-bit.
    Duration(u64),
    /// Unsigned 128-bit, as a decimal string.
    U128(String),
    /// Signed 128-bit, as a decimal string.
    I128(String),
    /// Unsigned 256-bit, as `0x`-hex.
    U256(String),
    /// Signed 256-bit, as `0x`-hex (two's complement bytes).
    I256(String),
    /// A byte string, as hex.
    Bytes(String),
    /// A UTF-8 (or lossy) string.
    String(String),
    /// A symbol.
    Symbol(String),
    /// A homogeneous-ish ordered list.
    Vec(Vec<DecodedValue>),
    /// A map of key/value pairs.
    Map(Vec<MapEntry>),
    /// An address (strkey `G...` or `C...`).
    Address(String),
    /// A value this version does not model, preserved as base64 XDR so nothing
    /// is silently dropped.
    Unknown {
        /// The original value, base64-encoded XDR.
        raw_xdr_base64: String,
    },
}

/// A single entry in a [`DecodedValue::Map`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MapEntry {
    /// The key.
    pub key: DecodedValue,
    /// The value.
    pub value: DecodedValue,
}

// ---------------------------------------------------------------------------
// Display: a compact, human-readable terminal rendering of the report.
// ---------------------------------------------------------------------------

impl fmt::Display for DecodedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodedValue::Bool(b) => write!(f, "{b}"),
            DecodedValue::Void => write!(f, "void"),
            DecodedValue::U32(v) => write!(f, "{v}"),
            DecodedValue::I32(v) => write!(f, "{v}"),
            DecodedValue::U64(v) => write!(f, "{v}"),
            DecodedValue::I64(v) => write!(f, "{v}"),
            DecodedValue::Timepoint(v) => write!(f, "timepoint({v})"),
            DecodedValue::Duration(v) => write!(f, "duration({v})"),
            DecodedValue::U128(v) | DecodedValue::I128(v) => write!(f, "{v}"),
            DecodedValue::U256(v) | DecodedValue::I256(v) => write!(f, "{v}"),
            DecodedValue::Bytes(v) => write!(f, "0x{v}"),
            DecodedValue::String(v) => write!(f, "{v:?}"),
            DecodedValue::Symbol(v) => write!(f, "{v}"),
            DecodedValue::Address(v) => write!(f, "{v}"),
            DecodedValue::Vec(items) => {
                let parts: Vec<String> = items.iter().map(|i| i.to_string()).collect();
                write!(f, "[{}]", parts.join(", "))
            }
            DecodedValue::Map(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|e| format!("{}: {}", e.key, e.value))
                    .collect();
                write!(f, "{{{}}}", parts.join(", "))
            }
            DecodedValue::Unknown { .. } => write!(f, "<unmodeled value>"),
        }
    }
}

fn fmt_authorized(
    f: &mut fmt::Formatter<'_>,
    node: &AuthorizedInvocation,
    depth: usize,
) -> fmt::Result {
    let pad = "  ".repeat(depth + 2);
    match node.kind {
        AuthorizedFunctionKind::ContractFn => {
            let contract = node.contract_id.as_deref().unwrap_or("<unknown contract>");
            let func = node.function_name.as_deref().unwrap_or("<unknown fn>");
            let args: Vec<String> = node.args.iter().map(|a| a.to_string()).collect();
            writeln!(f, "{pad}{contract} . {func}({})", args.join(", "))?;
        }
        AuthorizedFunctionKind::CreateContractHostFn => {
            writeln!(f, "{pad}<create contract>")?;
        }
    }
    for sub in &node.sub_invocations {
        fmt_authorized(f, sub, depth + 1)?;
    }
    Ok(())
}

fn fmt_call(f: &mut fmt::Formatter<'_>, node: &CallTraceNode, depth: usize) -> fmt::Result {
    let pad = "  ".repeat(depth + 1);
    let contract = node.contract_id.as_deref().unwrap_or("<unknown contract>");
    let func = node.function_name.as_deref().unwrap_or("<unknown fn>");
    let args: Vec<String> = node.args.iter().map(|a| a.to_string()).collect();
    writeln!(f, "{pad}{contract} . {func}({})", args.join(", "))?;
    for sub in &node.sub_calls {
        fmt_call(f, sub, depth + 1)?;
    }
    Ok(())
}

impl fmt::Display for IntentReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "fihan intent report (schema {})", self.schema_version)?;
        writeln!(f, "network: {}", self.network.label)?;
        writeln!(f, "summary: {}", self.summary)?;
        writeln!(f, "source:  {}", self.source_account)?;
        match &self.simulation {
            SimulationStatus::Success => writeln!(f, "sim:     ok")?,
            SimulationStatus::Failed { error } => writeln!(f, "sim:     FAILED: {error}")?,
        }

        match self.fee.total_estimated_stroops {
            Some(total) => writeln!(f, "fee:     ~{total} stroops (estimate)")?,
            None => writeln!(
                f,
                "fee:     {} stroops inclusion (resource fee unknown)",
                self.fee.inclusion_fee_stroops
            )?,
        }

        if !self.invocations.is_empty() {
            writeln!(f, "\ninvokes (direct calls):")?;
            for inv in &self.invocations {
                match inv.kind {
                    InvocationKind::InvokeContract => {
                        let c = inv.contract_id.as_deref().unwrap_or("<unknown>");
                        let func = inv.function_name.as_deref().unwrap_or("<unknown>");
                        let args: Vec<String> = inv.args.iter().map(|a| a.to_string()).collect();
                        writeln!(f, "  {c} . {func}({})", args.join(", "))?;
                    }
                    InvocationKind::CreateContract => writeln!(f, "  <create contract>")?,
                    InvocationKind::UploadWasm => writeln!(f, "  <upload wasm>")?,
                }
            }
        }

        if !self.authorizations.is_empty() {
            writeln!(f, "\nauthorizes (signer consents to allow):")?;
            for auth in &self.authorizations {
                writeln!(f, "  - {}", auth.summary)?;
                fmt_authorized(f, &auth.root, 0)?;
            }
        }

        if self.runtime_trace.available && !self.runtime_trace.roots.is_empty() {
            writeln!(f, "\nruntime call trace (actual executed calls):")?;
            for root in &self.runtime_trace.roots {
                fmt_call(f, root, 0)?;
            }
        }

        if !self.balance_effects.is_empty() {
            writeln!(f, "\nbalance effects (best-effort):")?;
            for e in &self.balance_effects {
                let sign = match e.direction {
                    BalanceDirection::Credit => "+",
                    BalanceDirection::Debit => "-",
                };
                writeln!(
                    f,
                    "  {} {}{} {} [{:?}/{:?}]",
                    e.address,
                    sign,
                    e.amount,
                    e.asset.label(),
                    e.derivation,
                    e.confidence
                )?;
            }
        }

        if !self.warnings.is_empty() {
            writeln!(f, "\nwarnings (structural observations, not risk scores):")?;
            for w in &self.warnings {
                writeln!(f, "  ! {}", w.describe())?;
            }
        }

        writeln!(f, "\n{}", self.disclaimer)?;
        Ok(())
    }
}
