//! Structural warnings.
//!
//! A [`Warning`] is a **structural observation**, never a risk score and never a
//! safety judgment. "Transfers the full balance of an asset" is a description;
//! "this is a drainer" is not something this crate says. Keep every variant and
//! every detector descriptive.
//!
//! # Adding a warning (self-contained contribution)
//!
//! 1. Add a variant to [`Warning`] with the data the observation carries.
//! 2. Add its arm to [`Warning::describe`].
//! 3. Add one detector: a free function `detect_*(ctx: &DetectorContext) ->
//!    Vec<Warning>` in this module. A detector reads only [`DetectorContext`] and
//!    returns the warnings it found; it has no other side effects.
//! 4. Register the detector in [`DETECTORS`].
//! 5. Add a focused test for the detector.
//!
//! Each detector is independent, so a new one is an additive change that cannot
//! disturb the others.

use serde::{Deserialize, Serialize};

use crate::report::{
    AssetRef, Authorization, AuthorizedFunctionKind, AuthorizedInvocation, BalanceDirection,
    BalanceEffect, Invocation, SimulationStatus,
};

/// A structural observation about a transaction. Not a risk score.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Warning {
    /// The simulation returned an error.
    SimulationError {
        /// The error reported by the RPC.
        message: String,
    },
    /// The signer authorizes a contract that is not among the contracts the
    /// transaction directly invokes.
    AuthorizesNonInvokedContract {
        /// The authorized-but-not-directly-invoked contract (strkey `C...`).
        authorized_contract: String,
    },
    /// A balance effect moves the entire known balance of an asset for an
    /// address. Descriptive only.
    TransfersFullBalance {
        /// The address whose full balance moves.
        address: String,
        /// The asset moved in full.
        asset: AssetRef,
    },
    /// A transfer-shaped event or state change was observed but its balance
    /// effect could not be determined (e.g. a non-SAC SEP-41 token that does
    /// not expose its change in a readable channel).
    BalanceEffectUndetermined {
        /// Why the effect could not be determined.
        reason: String,
    },
    /// A value in the transaction could not be decoded into a modeled form and
    /// was preserved as raw XDR.
    UnrecognizedValue {
        /// Where the unmodeled value appeared.
        context: String,
    },
}

impl Warning {
    /// A one-line, plain-English description.
    pub fn describe(&self) -> String {
        match self {
            Warning::SimulationError { message } => {
                format!("simulation returned an error: {message}")
            }
            Warning::AuthorizesNonInvokedContract {
                authorized_contract,
            } => {
                format!("authorizes a contract that is not directly invoked: {authorized_contract}")
            }
            Warning::TransfersFullBalance { address, asset } => {
                format!(
                    "transfers the full known balance of {} from {address}",
                    asset.label()
                )
            }
            Warning::BalanceEffectUndetermined { reason } => {
                format!("a balance change could not be determined: {reason}")
            }
            Warning::UnrecognizedValue { context } => {
                format!("a value could not be fully decoded ({context}); preserved as raw XDR")
            }
        }
    }
}

/// Everything a detector may read. Detectors are pure functions of this context.
pub struct DetectorContext<'a> {
    /// The simulation outcome.
    pub simulation: &'a SimulationStatus,
    /// The direct invocations.
    pub invocations: &'a [Invocation],
    /// The authorization tree.
    pub authorizations: &'a [Authorization],
    /// The derived balance effects.
    pub balance_effects: &'a [BalanceEffect],
    /// Balances known to the decoder as (address, asset, raw balance string),
    /// used by full-balance detection. Empty when unknown.
    pub known_balances: &'a [(String, AssetRef, String)],
}

/// The registered detectors. Adding a detector means adding one line here.
pub const DETECTORS: &[fn(&DetectorContext) -> Vec<Warning>] = &[
    detect_simulation_error,
    detect_authorizes_non_invoked_contract,
    detect_transfers_full_balance,
];

/// Run every registered detector and collect their warnings, in registration
/// order.
pub fn run_detectors(ctx: &DetectorContext) -> Vec<Warning> {
    let mut out = Vec::new();
    for detector in DETECTORS {
        out.extend(detector(ctx));
    }
    out
}

/// Detector: the simulation returned an error.
pub fn detect_simulation_error(ctx: &DetectorContext) -> Vec<Warning> {
    match ctx.simulation {
        SimulationStatus::Failed { error } => {
            vec![Warning::SimulationError {
                message: error.clone(),
            }]
        }
        SimulationStatus::Success => Vec::new(),
    }
}

/// Collect every contract id named anywhere in an authorized invocation tree.
fn collect_authorized_contracts(node: &AuthorizedInvocation, out: &mut Vec<String>) {
    if node.kind == AuthorizedFunctionKind::ContractFn {
        if let Some(c) = &node.contract_id {
            out.push(c.clone());
        }
    }
    for sub in &node.sub_invocations {
        collect_authorized_contracts(sub, out);
    }
}

/// Detector: the signer authorizes a contract that the transaction does not
/// directly invoke. Structural: it describes a shape, not a verdict.
pub fn detect_authorizes_non_invoked_contract(ctx: &DetectorContext) -> Vec<Warning> {
    let invoked: Vec<&String> = ctx
        .invocations
        .iter()
        .filter_map(|i| i.contract_id.as_ref())
        .collect();

    let mut authorized = Vec::new();
    for auth in ctx.authorizations {
        collect_authorized_contracts(&auth.root, &mut authorized);
    }

    let mut seen = Vec::new();
    let mut out = Vec::new();
    for contract in authorized {
        if !invoked.iter().any(|i| **i == contract) && !seen.contains(&contract) {
            seen.push(contract.clone());
            out.push(Warning::AuthorizesNonInvokedContract {
                authorized_contract: contract,
            });
        }
    }
    out
}

/// Detector: a debit moves the full known balance of an asset for an address.
/// Requires `known_balances`; with none it reports nothing.
pub fn detect_transfers_full_balance(ctx: &DetectorContext) -> Vec<Warning> {
    let mut out = Vec::new();
    for effect in ctx.balance_effects {
        if effect.direction != BalanceDirection::Debit {
            continue;
        }
        let matches_full = ctx.known_balances.iter().any(|(addr, asset, bal)| {
            *addr == effect.address && asset.same_asset(&effect.asset) && *bal == effect.amount
        });
        if matches_full {
            out.push(Warning::TransfersFullBalance {
                address: effect.address.clone(),
                asset: effect.asset.clone(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{
        AuthorizedFunctionKind, AuthorizedInvocation, BalanceEffect, Confidence, Derivation,
        InvocationKind,
    };

    fn invocation(contract: &str) -> Invocation {
        Invocation {
            kind: InvocationKind::InvokeContract,
            contract_id: Some(contract.to_string()),
            function_name: Some("transfer".to_string()),
            args: vec![],
        }
    }

    fn auth_to(contract: &str) -> Authorization {
        Authorization {
            credentials: crate::report::AuthCredentials::SourceAccount,
            root: AuthorizedInvocation {
                kind: AuthorizedFunctionKind::ContractFn,
                contract_id: Some(contract.to_string()),
                function_name: Some("transfer".to_string()),
                args: vec![],
                sub_invocations: vec![],
            },
            summary: String::new(),
        }
    }

    fn debit(address: &str, amount: &str) -> BalanceEffect {
        BalanceEffect {
            address: address.to_string(),
            asset: AssetRef::native(),
            amount: amount.to_string(),
            direction: BalanceDirection::Debit,
            asset_decimals: Some(7),
            derivation: Derivation::SacEvent,
            confidence: Confidence::Medium,
            note: String::new(),
        }
    }

    fn ctx<'a>(
        simulation: &'a SimulationStatus,
        invocations: &'a [Invocation],
        authorizations: &'a [Authorization],
        balance_effects: &'a [BalanceEffect],
        known_balances: &'a [(String, AssetRef, String)],
    ) -> DetectorContext<'a> {
        DetectorContext {
            simulation,
            invocations,
            authorizations,
            balance_effects,
            known_balances,
        }
    }

    #[test]
    fn simulation_error_detected() {
        let sim = SimulationStatus::Failed {
            error: "boom".into(),
        };
        let out = detect_simulation_error(&ctx(&sim, &[], &[], &[], &[]));
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0], Warning::SimulationError { .. }));
    }

    #[test]
    fn no_warning_when_simulation_ok() {
        let sim = SimulationStatus::Success;
        assert!(detect_simulation_error(&ctx(&sim, &[], &[], &[], &[])).is_empty());
    }

    #[test]
    fn authorizes_non_invoked_contract_detected() {
        let sim = SimulationStatus::Success;
        let invs = [invocation("CONTRACT_A")];
        let auths = [auth_to("CONTRACT_B")]; // authorized but not invoked
        let out = detect_authorizes_non_invoked_contract(&ctx(&sim, &invs, &auths, &[], &[]));
        assert_eq!(out.len(), 1);
        match &out[0] {
            Warning::AuthorizesNonInvokedContract {
                authorized_contract,
            } => {
                assert_eq!(authorized_contract, "CONTRACT_B")
            }
            _ => panic!("wrong warning"),
        }
    }

    #[test]
    fn authorizing_the_invoked_contract_is_not_flagged() {
        let sim = SimulationStatus::Success;
        let invs = [invocation("CONTRACT_A")];
        let auths = [auth_to("CONTRACT_A")];
        assert!(
            detect_authorizes_non_invoked_contract(&ctx(&sim, &invs, &auths, &[], &[])).is_empty()
        );
    }

    #[test]
    fn transfers_full_balance_detected() {
        let sim = SimulationStatus::Success;
        let effects = [debit("GADDR", "1000")];
        let known = [("GADDR".to_string(), AssetRef::native(), "1000".to_string())];
        let out = detect_transfers_full_balance(&ctx(&sim, &[], &[], &effects, &known));
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0], Warning::TransfersFullBalance { .. }));
    }

    #[test]
    fn partial_transfer_is_not_full_balance() {
        let sim = SimulationStatus::Success;
        let effects = [debit("GADDR", "600")];
        let known = [("GADDR".to_string(), AssetRef::native(), "1000".to_string())];
        assert!(detect_transfers_full_balance(&ctx(&sim, &[], &[], &effects, &known)).is_empty());
    }
}
