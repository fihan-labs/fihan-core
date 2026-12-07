//! Balance-effect derivation.
//!
//! Best-effort, from two channels, cross-checked:
//!
//! * **Events** (`transfer`/`mint`/`burn`/`clawback`) — the primary, clearest
//!   signal. Covers native XLM and Stellar Asset Contract (SAC) assets reliably,
//!   and SEP-41 tokens that follow the standard event interface.
//! * **Ledger-entry diffs** (`stateChanges` `before`/`after`) — exact where
//!   present. Used to (a) raise confidence when they corroborate an event, and
//!   (b) fill gaps events miss (e.g. a trustline created without an event).
//!
//! What this cannot do: a SEP-41 token that neither emits standard events nor
//! exposes a readable ledger diff yields a [`Warning::BalanceEffectUndetermined`]
//! rather than a silent omission. The fee debit is never a balance effect; it
//! lives in the fee estimate. Amounts are raw, unscaled smallest-unit integers.

use stellar_xdr::{
    ContractEvent, ContractEventBody, DiagnosticEvent, LedgerEntry, LedgerEntryData, ScVal,
    TrustLineAsset,
};

use crate::decode::scval::{self, account_id_to_string, sc_address_to_string};
use crate::error::DecodeError;
use crate::report::{AssetKind, AssetRef, BalanceDirection, BalanceEffect, Confidence, Derivation};
use crate::warnings::Warning;

/// The result of balance derivation: the effects, plus any warnings raised.
pub(crate) struct BalanceOutcome {
    pub effects: Vec<BalanceEffect>,
    pub warnings: Vec<Warning>,
}

/// Derive balance effects from base64 event XDR and ledger-entry diffs.
pub(crate) fn derive(
    events_b64: &[String],
    state_changes: &[crate::sim::LedgerEntryChange],
) -> Result<BalanceOutcome, DecodeError> {
    let mut warnings = Vec::new();

    let mut event_effects = effects_from_events(events_b64, &mut warnings)?;
    let diff_effects = effects_from_diffs(state_changes, &mut warnings)?;

    // Cross-check: a diff that corroborates an event raises that event's
    // confidence and is not added again; a diff with no matching event is a gap
    // the events missed and is added on its own.
    let mut extra = Vec::new();
    for diff in diff_effects {
        match event_effects.iter_mut().find(|e| corroborates(e, &diff)) {
            Some(matched) => {
                matched.derivation = Derivation::EventAndDiffAgree;
                matched.confidence = Confidence::High;
                matched.note =
                    "corroborated by a ledger-entry diff that matches the event".to_string();
                if matched.asset.code.is_none() && diff.asset.code.is_some() {
                    matched.asset.code = diff.asset.code.clone();
                    matched.asset.issuer = diff.asset.issuer.clone();
                }
            }
            None => extra.push(diff),
        }
    }
    event_effects.extend(extra);

    Ok(BalanceOutcome {
        effects: event_effects,
        warnings,
    })
}

/// Two effects describe the same movement if same address, same direction, and
/// same magnitude. Asset representations may differ (a native-SAC event vs a
/// native account diff name the same movement), so identity is not required.
fn corroborates(a: &BalanceEffect, b: &BalanceEffect) -> bool {
    a.address == b.address && a.direction == b.direction && a.amount == b.amount
}

// ---------------------------------------------------------------------------
// Events channel.
// ---------------------------------------------------------------------------

fn effects_from_events(
    events_b64: &[String],
    warnings: &mut Vec<Warning>,
) -> Result<Vec<BalanceEffect>, DecodeError> {
    let mut out = Vec::new();
    for (i, b64) in events_b64.iter().enumerate() {
        let event = parse_event(b64).map_err(|e| DecodeError::xdr(format!("event[{i}]"), e))?;
        push_event_effects(&event, warnings, &mut out);
    }
    Ok(out)
}

/// Stellar RPC returns `events` as base64 `DiagnosticEvent` (a `ContractEvent`
/// wrapped with an `in_successful_contract_call` flag). Some tooling emits a bare
/// `ContractEvent`, so accept either: try `DiagnosticEvent` first, then fall
/// back. (Confirmed against real testnet simulation output.)
pub(crate) fn parse_event(b64: &str) -> Result<ContractEvent, stellar_xdr::Error> {
    match scval::from_b64::<DiagnosticEvent>(b64) {
        Ok(d) => Ok(d.event),
        Err(_) => scval::from_b64::<ContractEvent>(b64),
    }
}

fn push_event_effects(
    event: &ContractEvent,
    warnings: &mut Vec<Warning>,
    out: &mut Vec<BalanceEffect>,
) {
    let ContractEventBody::V0(body) = &event.body;
    let topics: Vec<&ScVal> = body.topics.iter().collect();
    let Some(event_type) = topics.first().and_then(|t| scval::as_symbol(t)) else {
        return;
    };
    if !matches!(
        event_type.as_str(),
        "transfer" | "mint" | "burn" | "clawback"
    ) {
        return;
    }

    let contract_id = event
        .contract_id
        .as_ref()
        .map(|c| scval::contract_to_c(c.0 .0));
    let addresses: Vec<String> = topics
        .iter()
        .filter_map(|t| scval::as_address_string(t))
        .collect();
    let classic = topics
        .iter()
        .find_map(|t| scval::as_string(t))
        .and_then(parse_sep11_asset);

    let amount = match scval::amount_from_data(&body.data) {
        Some(a) => a,
        None => {
            warnings.push(Warning::BalanceEffectUndetermined {
                reason: format!("`{event_type}` event had no readable amount"),
            });
            return;
        }
    };

    let asset = build_asset(contract_id, classic);
    let decimals = default_decimals(&asset);
    let mag = amount.unsigned_abs().to_string();

    let mut add = |address: String, direction: BalanceDirection| {
        out.push(BalanceEffect {
            address,
            asset: asset.clone(),
            amount: mag.clone(),
            direction,
            asset_decimals: decimals,
            derivation: Derivation::SacEvent,
            confidence: Confidence::Medium,
            note: format!("from a `{event_type}` contract event"),
        });
    };

    match event_type.as_str() {
        "transfer" => {
            if addresses.len() >= 2 {
                add(addresses[0].clone(), BalanceDirection::Debit);
                add(addresses[1].clone(), BalanceDirection::Credit);
            } else if let Some(from) = addresses.first() {
                add(from.clone(), BalanceDirection::Debit);
            }
        }
        "mint" => {
            if let Some(to) = addresses.last() {
                add(to.clone(), BalanceDirection::Credit);
            }
        }
        "burn" | "clawback" => {
            if let Some(from) = addresses.first() {
                add(from.clone(), BalanceDirection::Debit);
            }
        }
        _ => {}
    }
}

/// Parse a SEP-11 asset string (`"CODE:ISSUER"` or `"native"`) into (code, issuer).
fn parse_sep11_asset(s: String) -> Option<(Option<String>, Option<String>)> {
    if s == "native" {
        return Some((None, None));
    }
    let (code, issuer) = s.split_once(':')?;
    Some((Some(code.to_string()), Some(issuer.to_string())))
}

fn build_asset(
    contract_id: Option<String>,
    classic: Option<(Option<String>, Option<String>)>,
) -> AssetRef {
    match classic {
        Some((None, None)) => {
            // "native" per SEP-11
            AssetRef {
                kind: AssetKind::Native,
                contract_id,
                code: None,
                issuer: None,
            }
        }
        Some((code, issuer)) => AssetRef {
            kind: AssetKind::ClassicCredit,
            contract_id,
            code,
            issuer,
        },
        None => match contract_id {
            Some(c) => AssetRef::contract_token(c),
            None => AssetRef {
                kind: AssetKind::ContractToken,
                contract_id: None,
                code: None,
                issuer: None,
            },
        },
    }
}

/// Decimals are 7 for native and classic (SAC-wrapped) assets. Unknown for a
/// bare custom token.
fn default_decimals(asset: &AssetRef) -> Option<u32> {
    match asset.kind {
        AssetKind::Native | AssetKind::ClassicCredit => Some(7),
        AssetKind::ContractToken => None,
    }
}

// ---------------------------------------------------------------------------
// Ledger-diff channel.
// ---------------------------------------------------------------------------

fn effects_from_diffs(
    changes: &[crate::sim::LedgerEntryChange],
    _warnings: &mut [Warning],
) -> Result<Vec<BalanceEffect>, DecodeError> {
    let mut out = Vec::new();
    for change in changes {
        let before = decode_entry(change.before.as_deref(), "stateChanges.before")?;
        let after = decode_entry(change.after.as_deref(), "stateChanges.after")?;

        let before_bal = before.as_ref().and_then(entry_balance);
        let after_bal = after.as_ref().and_then(entry_balance);

        // Need at least one side to identify the (address, asset).
        let (address, asset) = match (&before_bal, &after_bal) {
            (Some((a, s, _)), _) | (_, Some((a, s, _))) => (a.clone(), s.clone()),
            _ => continue,
        };

        let b = before_bal.map(|(_, _, v)| v).unwrap_or(0);
        let a = after_bal.map(|(_, _, v)| v).unwrap_or(0);
        let delta = a - b;
        if delta == 0 {
            continue;
        }

        let direction = if delta > 0 {
            BalanceDirection::Credit
        } else {
            BalanceDirection::Debit
        };
        out.push(BalanceEffect {
            address,
            asset: asset.clone(),
            amount: delta.unsigned_abs().to_string(),
            direction,
            asset_decimals: default_decimals(&asset),
            derivation: Derivation::LedgerEntryDiff,
            confidence: Confidence::High,
            note: "from an exact ledger-entry diff".to_string(),
        });
    }
    Ok(out)
}

/// The pre-transaction balances visible in the ledger diffs, as
/// `(address, asset, raw balance string)`. Used by full-balance detection.
pub(crate) fn known_balances(
    changes: &[crate::sim::LedgerEntryChange],
) -> Vec<(String, AssetRef, String)> {
    let mut out = Vec::new();
    for change in changes {
        if let Ok(Some(entry)) = decode_entry(change.before.as_deref(), "known_balances") {
            if let Some((addr, asset, bal)) = entry_balance(&entry) {
                out.push((addr, asset, bal.to_string()));
            }
        }
    }
    out
}

fn decode_entry(b64: Option<&str>, ctx: &str) -> Result<Option<LedgerEntry>, DecodeError> {
    match b64 {
        Some(s) => {
            let e: LedgerEntry = scval::from_b64(s).map_err(|e| DecodeError::xdr(ctx, e))?;
            Ok(Some(e))
        }
        None => Ok(None),
    }
}

/// Extract `(address, asset, raw balance)` from a ledger entry, for the entry
/// kinds that carry an asset balance.
fn entry_balance(entry: &LedgerEntry) -> Option<(String, AssetRef, i128)> {
    match &entry.data {
        LedgerEntryData::Account(acc) => Some((
            account_id_to_string(&acc.account_id),
            AssetRef::native(),
            acc.balance as i128,
        )),
        LedgerEntryData::Trustline(tl) => {
            let asset = trustline_asset(&tl.asset)?;
            Some((
                account_id_to_string(&tl.account_id),
                asset,
                tl.balance as i128,
            ))
        }
        LedgerEntryData::ContractData(cd) => {
            let (holder, amount) = sac_balance(&cd.key, &cd.val)?;
            let asset = AssetRef::contract_token(sc_address_to_string(&cd.contract));
            Some((holder, asset, amount))
        }
        _ => None,
    }
}

fn trustline_asset(asset: &TrustLineAsset) -> Option<AssetRef> {
    match asset {
        TrustLineAsset::CreditAlphanum4(a) => Some(AssetRef::classic_credit(
            asset_code(a.asset_code.0.as_slice()),
            account_id_to_string(&a.issuer),
        )),
        TrustLineAsset::CreditAlphanum12(a) => Some(AssetRef::classic_credit(
            asset_code(a.asset_code.0.as_slice()),
            account_id_to_string(&a.issuer),
        )),
        _ => None,
    }
}

fn asset_code(bytes: &[u8]) -> String {
    let trimmed: Vec<u8> = bytes.iter().copied().take_while(|b| *b != 0).collect();
    String::from_utf8_lossy(&trimmed).into_owned()
}

/// Recognize a SAC `Balance` contract-data entry: key `[Symbol("Balance"),
/// Address(holder)]`, value a map (or struct) carrying an `amount`.
fn sac_balance(key: &ScVal, val: &ScVal) -> Option<(String, i128)> {
    let ScVal::Vec(Some(items)) = key else {
        return None;
    };
    let parts: Vec<&ScVal> = items.iter().collect();
    if parts.len() < 2 || scval::as_symbol(parts[0]).as_deref() != Some("Balance") {
        return None;
    }
    let holder = scval::as_address_string(parts[1])?;
    let amount = scval::amount_from_data(val)?;
    Some((holder, amount))
}
