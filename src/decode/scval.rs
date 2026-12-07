//! `ScVal`-to-human conversion, and strkey rendering of addresses.
//!
//! Every conversion is total: anything this version does not model is preserved
//! as [`DecodedValue::Unknown`] carrying the original base64 XDR, so nothing is
//! silently dropped.

use stellar_xdr::{
    AccountId, Limits, MuxedAccount, PublicKey, ReadXdr, ScAddress, ScSymbol, ScVal, WriteXdr,
};

use crate::report::{DecodedValue, MapEntry};

/// XDR read/write limits. Simulation output is trusted and bounded, so no limit.
pub(crate) fn limits() -> Limits {
    Limits::none()
}

/// Decode a base64 XDR string into a type.
pub(crate) fn from_b64<T: ReadXdr>(s: &str) -> Result<T, stellar_xdr::Error> {
    T::from_xdr_base64(s, limits())
}

/// Lowercase hex, no prefix.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Render a 32-byte ed25519 public key as a `G...` strkey.
pub(crate) fn ed25519_to_g(bytes: [u8; 32]) -> String {
    // stellar-strkey's `to_string` returns a no_std `heapless::String`; copy into
    // a std `String`.
    stellar_strkey::ed25519::PublicKey(bytes)
        .to_string()
        .as_str()
        .to_owned()
}

/// Render a 32-byte contract id as a `C...` strkey.
pub(crate) fn contract_to_c(bytes: [u8; 32]) -> String {
    stellar_strkey::Contract(bytes)
        .to_string()
        .as_str()
        .to_owned()
}

/// Render an [`AccountId`] as a `G...` strkey.
pub(crate) fn account_id_to_string(id: &AccountId) -> String {
    let PublicKey::PublicKeyTypeEd25519(key) = &id.0;
    ed25519_to_g(key.0)
}

/// Render a [`MuxedAccount`] as a `G...` or `M...` strkey.
pub(crate) fn muxed_account_to_string(m: &MuxedAccount) -> String {
    match m {
        MuxedAccount::Ed25519(key) => ed25519_to_g(key.0),
        MuxedAccount::MuxedEd25519(med) => stellar_strkey::ed25519::MuxedAccount {
            ed25519: med.ed25519.0,
            id: med.id,
        }
        .to_string()
        .as_str()
        .to_owned(),
    }
}

/// Render an [`ScAddress`] as a strkey. Falls back to hex for address kinds this
/// version does not model.
pub(crate) fn sc_address_to_string(addr: &ScAddress) -> String {
    match addr {
        ScAddress::Account(id) => account_id_to_string(id),
        ScAddress::Contract(contract) => contract_to_c(contract.0 .0),
        other => {
            // Newer protocol address kinds (muxed, claimable balance, liquidity
            // pool). Preserve as hex-ish XDR rather than guess a strkey.
            match other.to_xdr_base64(limits()) {
                Ok(b64) => format!("<address:{b64}>"),
                Err(_) => "<address>".to_string(),
            }
        }
    }
}

/// Convert an [`ScVal`] into a JSON-safe [`DecodedValue`].
pub(crate) fn decode_scval(val: &ScVal) -> DecodedValue {
    match val {
        ScVal::Bool(b) => DecodedValue::Bool(*b),
        ScVal::Void => DecodedValue::Void,
        ScVal::U32(v) => DecodedValue::U32(*v),
        ScVal::I32(v) => DecodedValue::I32(*v),
        ScVal::U64(v) => DecodedValue::U64(*v),
        ScVal::I64(v) => DecodedValue::I64(*v),
        ScVal::Timepoint(t) => DecodedValue::Timepoint(t.0),
        ScVal::Duration(d) => DecodedValue::Duration(d.0),
        ScVal::U128(parts) => DecodedValue::U128(u128_from_parts(parts.hi, parts.lo).to_string()),
        ScVal::I128(parts) => DecodedValue::I128(i128_from_parts(parts.hi, parts.lo).to_string()),
        ScVal::U256(parts) => DecodedValue::U256(format!(
            "0x{}",
            to_hex(&u256_bytes(
                parts.hi_hi,
                parts.hi_lo,
                parts.lo_hi,
                parts.lo_lo
            ))
        )),
        ScVal::I256(parts) => DecodedValue::I256(format!(
            "0x{}",
            to_hex(&i256_bytes(
                parts.hi_hi,
                parts.hi_lo,
                parts.lo_hi,
                parts.lo_lo
            ))
        )),
        ScVal::Bytes(b) => DecodedValue::Bytes(to_hex(b.0.as_slice())),
        ScVal::String(s) => DecodedValue::String(scstring_to_string(s.0.as_slice())),
        ScVal::Symbol(s) => DecodedValue::Symbol(scstring_to_string(s.0.as_slice())),
        ScVal::Vec(Some(items)) => DecodedValue::Vec(items.iter().map(decode_scval).collect()),
        ScVal::Vec(None) => DecodedValue::Vec(Vec::new()),
        ScVal::Map(Some(entries)) => DecodedValue::Map(
            entries
                .iter()
                .map(|e| MapEntry {
                    key: decode_scval(&e.key),
                    value: decode_scval(&e.val),
                })
                .collect(),
        ),
        ScVal::Map(None) => DecodedValue::Map(Vec::new()),
        ScVal::Address(addr) => DecodedValue::Address(sc_address_to_string(addr)),
        other => DecodedValue::Unknown {
            raw_xdr_base64: other.to_xdr_base64(limits()).unwrap_or_default(),
        },
    }
}

/// The signed 128-bit value of an `Int128Parts`.
pub(crate) fn i128_from_parts(hi: i64, lo: u64) -> i128 {
    ((hi as i128) << 64) | (lo as i128)
}

/// The unsigned 128-bit value of a `UInt128Parts`.
pub(crate) fn u128_from_parts(hi: u64, lo: u64) -> u128 {
    ((hi as u128) << 64) | (lo as u128)
}

fn u256_bytes(hi_hi: u64, hi_lo: u64, lo_hi: u64, lo_lo: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&hi_hi.to_be_bytes());
    out[8..16].copy_from_slice(&hi_lo.to_be_bytes());
    out[16..24].copy_from_slice(&lo_hi.to_be_bytes());
    out[24..32].copy_from_slice(&lo_lo.to_be_bytes());
    out
}

fn i256_bytes(hi_hi: i64, hi_lo: u64, lo_hi: u64, lo_lo: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&hi_hi.to_be_bytes());
    out[8..16].copy_from_slice(&hi_lo.to_be_bytes());
    out[16..24].copy_from_slice(&lo_hi.to_be_bytes());
    out[24..32].copy_from_slice(&lo_lo.to_be_bytes());
    out
}

fn scstring_to_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Render an [`ScSymbol`] as a string.
pub(crate) fn sc_symbol_to_string(s: &ScSymbol) -> String {
    scstring_to_string(s.0.as_slice())
}

/// If the value is a 128/64-bit integer, return it as `i128`.
pub(crate) fn as_i128(val: &ScVal) -> Option<i128> {
    match val {
        ScVal::I128(p) => Some(i128_from_parts(p.hi, p.lo)),
        ScVal::U128(p) => i128::try_from(u128_from_parts(p.hi, p.lo)).ok(),
        ScVal::I64(v) => Some(*v as i128),
        ScVal::U64(v) => Some(*v as i128),
        ScVal::I32(v) => Some(*v as i128),
        ScVal::U32(v) => Some(*v as i128),
        _ => None,
    }
}

/// If the value is a symbol, return it as a string.
pub(crate) fn as_symbol(val: &ScVal) -> Option<String> {
    match val {
        ScVal::Symbol(s) => Some(scstring_to_string(s.0.as_slice())),
        _ => None,
    }
}

/// If the value is a string, return it.
pub(crate) fn as_string(val: &ScVal) -> Option<String> {
    match val {
        ScVal::String(s) => Some(scstring_to_string(s.0.as_slice())),
        _ => None,
    }
}

/// If the value is an address, return its strkey.
pub(crate) fn as_address_string(val: &ScVal) -> Option<String> {
    match val {
        ScVal::Address(addr) => Some(sc_address_to_string(addr)),
        _ => None,
    }
}

/// Find the `i128`/`u64` amount in a SAC event `data` value, whether it is a bare
/// integer or a map containing an `"amount"` key.
pub(crate) fn amount_from_data(val: &ScVal) -> Option<i128> {
    if let Some(v) = as_i128(val) {
        return Some(v);
    }
    if let ScVal::Map(Some(entries)) = val {
        for e in entries.iter() {
            if as_symbol(&e.key).as_deref() == Some("amount") {
                return as_i128(&e.val);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn i128_parts_roundtrip() {
        assert_eq!(i128_from_parts(0, 5_000_000_000), 5_000_000_000i128);
        assert_eq!(i128_from_parts(-1, u64::MAX), -1i128);
    }

    #[test]
    fn u128_parts_high_word() {
        assert_eq!(u128_from_parts(1, 0), 1u128 << 64);
    }

    #[test]
    fn hex_encodes_lowercase() {
        assert_eq!(to_hex(&[0x00, 0x0a, 0xff]), "000aff");
    }
}
