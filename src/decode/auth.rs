//! Authorization-tree decoding.
//!
//! Turns each `SorobanAuthorizationEntry` into an [`Authorization`]: who
//! consents, the nested authorized invocation tree, and a plain-English summary.
//! The nesting here reflects only auth-checked calls; it is not a complete call
//! graph (see [`crate::report`] module docs).

use stellar_xdr::{
    SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials,
};

use crate::decode::scval::{self, sc_address_to_string};
use crate::report::{
    AuthCredentials, Authorization, AuthorizedFunctionKind, AuthorizedInvocation, DecodedValue,
};

/// Decode one authorization entry.
pub(crate) fn decode_entry(entry: &SorobanAuthorizationEntry) -> Authorization {
    let credentials = decode_credentials(&entry.credentials);
    let root = decode_invocation(&entry.root_invocation);
    let summary = summarize(&credentials, &root);
    Authorization {
        credentials,
        root,
        summary,
    }
}

fn decode_credentials(creds: &SorobanCredentials) -> AuthCredentials {
    // CAP-0064 (Protocol 23) added `AddressV2` and `AddressWithDelegates`
    // alongside the original `Address`. All carry `SorobanAddressCredentials`
    // (the delegates variant wraps it); this crate decodes the core credentials
    // identically. Delegate signatures are not yet modeled in the report.
    match creds {
        SorobanCredentials::SourceAccount => AuthCredentials::SourceAccount,
        SorobanCredentials::Address(addr) | SorobanCredentials::AddressV2(addr) => {
            address_credentials(addr)
        }
        SorobanCredentials::AddressWithDelegates(w) => address_credentials(&w.address_credentials),
    }
}

fn address_credentials(addr: &SorobanAddressCredentials) -> AuthCredentials {
    AuthCredentials::Address {
        address: sc_address_to_string(&addr.address),
        nonce: addr.nonce,
        signature_expiration_ledger: addr.signature_expiration_ledger,
    }
}

fn decode_invocation(node: &SorobanAuthorizedInvocation) -> AuthorizedInvocation {
    let (kind, contract_id, function_name, args) = match &node.function {
        SorobanAuthorizedFunction::ContractFn(args) => (
            AuthorizedFunctionKind::ContractFn,
            Some(sc_address_to_string(&args.contract_address)),
            Some(scval::sc_symbol_to_string(&args.function_name)),
            args.args
                .iter()
                .map(scval::decode_scval)
                .collect::<Vec<_>>(),
        ),
        SorobanAuthorizedFunction::CreateContractHostFn(_)
        | SorobanAuthorizedFunction::CreateContractV2HostFn(_) => (
            AuthorizedFunctionKind::CreateContractHostFn,
            None,
            None,
            Vec::new(),
        ),
    };

    let sub_invocations = node
        .sub_invocations
        .iter()
        .map(decode_invocation)
        .collect::<Vec<_>>();

    AuthorizedInvocation {
        kind,
        contract_id,
        function_name,
        args,
        sub_invocations,
    }
}

/// Build a plain-English summary of what an entry authorizes.
fn summarize(creds: &AuthCredentials, root: &AuthorizedInvocation) -> String {
    let who = match creds {
        AuthCredentials::SourceAccount => "the source account".to_string(),
        AuthCredentials::Address { address, .. } => address.clone(),
    };

    let action = match root.kind {
        AuthorizedFunctionKind::CreateContractHostFn => "deploy a contract".to_string(),
        AuthorizedFunctionKind::ContractFn => {
            let contract = root.contract_id.as_deref().unwrap_or("a contract");
            let func = root.function_name.as_deref().unwrap_or("a function");
            match transfer_amount(root) {
                Some(amount) => {
                    format!("allow {contract} to {func} up to {amount} (raw units)")
                }
                None => format!("call {func} on {contract}"),
            }
        }
    };

    let nested = count_nested(root);
    if nested > 0 {
        format!("{who} authorizes: {action} (+{nested} nested authorized call(s))")
    } else {
        format!("{who} authorizes: {action}")
    }
}

/// If the node looks like a token `transfer`/`approve` with a trailing amount,
/// return the amount as a string. Descriptive heuristic only.
fn transfer_amount(node: &AuthorizedInvocation) -> Option<String> {
    let func = node.function_name.as_deref()?;
    if func != "transfer" && func != "approve" && func != "transfer_from" {
        return None;
    }
    node.args.iter().rev().find_map(|a| match a {
        DecodedValue::I128(v) | DecodedValue::U128(v) => Some(v.clone()),
        DecodedValue::I64(v) => Some(v.to_string()),
        DecodedValue::U64(v) => Some(v.to_string()),
        _ => None,
    })
}

fn count_nested(node: &AuthorizedInvocation) -> usize {
    node.sub_invocations.len() + node.sub_invocations.iter().map(count_nested).sum::<usize>()
}
