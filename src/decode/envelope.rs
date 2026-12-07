//! Envelope decoding: source account, inclusion fee, and the direct host-function
//! invocations carried by the transaction's operations.

use stellar_xdr::{
    HostFunction, Operation, OperationBody, SorobanAuthorizationEntry, Transaction,
    TransactionEnvelope, Uint256,
};

use crate::decode::scval::{self, muxed_account_to_string, sc_address_to_string};
use crate::error::DecodeError;
use crate::report::{DecodedValue, Invocation, InvocationKind};

/// The parts of an envelope fihan-core reads directly (no simulation needed).
pub(crate) struct ParsedEnvelope {
    /// Source account strkey (`G...` or `M...`).
    pub source_account: String,
    /// Declared inclusion fee, in stroops.
    pub inclusion_fee_stroops: u64,
    /// Direct host-function invocations from the operations.
    pub invocations: Vec<Invocation>,
    /// Authorization entries carried in the envelope (usually empty for an
    /// unsigned tx; simulation recomputes them).
    pub envelope_auth: Vec<SorobanAuthorizationEntry>,
}

/// Parse a base64 transaction envelope.
pub(crate) fn parse(envelope_xdr: &str) -> Result<ParsedEnvelope, DecodeError> {
    let envelope: TransactionEnvelope = scval::from_b64(envelope_xdr.trim())
        .map_err(|e| DecodeError::EnvelopeParse(e.to_string()))?;

    match envelope {
        TransactionEnvelope::Tx(env) => Ok(parse_v1(env.tx)),
        TransactionEnvelope::TxFeeBump(env) => {
            // Decode the inner transaction; note the fee source separately.
            let fee_source = muxed_account_to_string(&env.tx.fee_source);
            let stellar_xdr::FeeBumpTransactionInnerTx::Tx(inner) = env.tx.inner_tx;
            let mut parsed = parse_v1(inner.tx);
            parsed.source_account =
                format!("{} (fee-bumped by {})", parsed.source_account, fee_source);
            // The fee-bump outer fee is the fee actually charged.
            parsed.inclusion_fee_stroops = env.tx.fee.max(0) as u64;
            Ok(parsed)
        }
        TransactionEnvelope::TxV0(env) => Ok(parse_v0(
            env.tx.source_account_ed25519,
            env.tx.fee,
            env.tx.operations.to_vec(),
        )),
    }
}

fn parse_v1(tx: Transaction) -> ParsedEnvelope {
    let source_account = muxed_account_to_string(&tx.source_account);
    let inclusion_fee_stroops = tx.fee as u64;
    let (invocations, envelope_auth) = decode_operations(tx.operations.to_vec());
    ParsedEnvelope {
        source_account,
        inclusion_fee_stroops,
        invocations,
        envelope_auth,
    }
}

fn parse_v0(source_ed25519: Uint256, fee: u32, operations: Vec<Operation>) -> ParsedEnvelope {
    let source_account = scval::ed25519_to_g(source_ed25519.0);
    let (invocations, envelope_auth) = decode_operations(operations);
    ParsedEnvelope {
        source_account,
        inclusion_fee_stroops: fee as u64,
        invocations,
        envelope_auth,
    }
}

fn decode_operations(
    operations: Vec<Operation>,
) -> (Vec<Invocation>, Vec<SorobanAuthorizationEntry>) {
    let mut invocations = Vec::new();
    let mut envelope_auth = Vec::new();

    for op in operations {
        if let OperationBody::InvokeHostFunction(op) = op.body {
            invocations.push(decode_host_function(&op.host_function));
            envelope_auth.extend(op.auth.to_vec());
        }
    }

    (invocations, envelope_auth)
}

/// Decode a single host function into an [`Invocation`].
pub(crate) fn decode_host_function(host_fn: &HostFunction) -> Invocation {
    match host_fn {
        HostFunction::InvokeContract(args) => Invocation {
            kind: InvocationKind::InvokeContract,
            contract_id: Some(sc_address_to_string(&args.contract_address)),
            function_name: Some(scval::sc_symbol_to_string(&args.function_name)),
            args: args.args.iter().map(scval::decode_scval).collect(),
        },
        HostFunction::CreateContract(_) | HostFunction::CreateContractV2(_) => Invocation {
            kind: InvocationKind::CreateContract,
            contract_id: None,
            function_name: None,
            args: Vec::new(),
        },
        HostFunction::UploadContractWasm(bytes) => Invocation {
            kind: InvocationKind::UploadWasm,
            contract_id: None,
            function_name: None,
            args: vec![DecodedValue::Bytes(scval::to_hex(bytes.as_slice()))],
        },
    }
}
