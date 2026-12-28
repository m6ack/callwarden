//! Strict JSON entry parsing (ADR-0002) and Canonical JSON serialization
//! (byte-level contract pinned by `specs/conformance/README.md`).
//!
//! Strict profile: duplicate keys at any depth, non-finite numbers,
//! invalid UTF-8 and trailing content are all illegal — a validator that
//! accepts a different parse than the downstream executor gets bypassed.

use serde::de::{self, Deserializer, MapAccess, SeqAccess};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::fmt;

use crate::WardenError;

/// Deserialize a strict [`Value`] from any serde deserializer.
fn strict_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Value, D::Error> {
    deserializer.deserialize_any(StrictValueVisitor)
}

/// Newtype so nested values recurse through the strict visitor.
struct StrictBox(Value);

impl<'de> Deserialize<'de> for StrictBox {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictValueVisitor).map(StrictBox)
    }
}

struct StrictValueVisitor;

impl<'de> de::Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any strict JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        // Non-finite numbers are illegal at entry (ADR-0002); serde_json
        // itself cannot produce them from valid JSON literals, but guard
        // the visitor boundary regardless.
        if !v.is_finite() {
            return Err(de::Error::custom("non-finite number is not allowed"));
        }
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite number is not allowed"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        strict_value(d)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(StrictBox(elem)) = access.next_element::<StrictBox>()? {
            out.push(elem);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if map.contains_key(&key) {
                // Duplicate keys anywhere (including nested objects) are
                // rejected — never last-wins (ADR-0002).
                return Err(de::Error::custom(format!("duplicate key `{key}`")));
            }
            let StrictBox(value) = access.next_value::<StrictBox>()?;
            map.insert(key, value);
        }
        Ok(Value::Object(map))
    }
}

/// Strictly parse one JSON document from bytes (ADR-0002 profile):
///
/// - invalid UTF-8 → [`WardenError::StrictParse`];
/// - duplicate keys at any nesting depth → [`WardenError::StrictParse`];
/// - `NaN` / `Infinity` / `-Infinity` literals → [`WardenError::StrictParse`];
/// - non-whitespace trailing content → [`WardenError::StrictParse`];
/// - NUL bytes (`0x00`) are **stripped before parsing** — pure lexical
///   normalization per ARCHITECTURE §3.1 (GV-ENTRY-007); every other raw
///   control character stays illegal.
///
/// Stripping NUL bytes cannot split a multi-byte UTF-8 sequence (NUL is a
/// single-byte codepoint), so the UTF-8 check below stays exact.
pub fn parse_strict_json(input: &[u8]) -> Result<Value, WardenError> {
    let stripped: Vec<u8> = input.iter().copied().filter(|&b| b != 0x00).collect();
    let text = std::str::from_utf8(&stripped).map_err(|e| {
        WardenError::StrictParse(format!("invalid UTF-8 at byte {}", e.valid_up_to()))
    })?;
    let mut de = serde_json::Deserializer::from_str(text);
    let value = strict_value(&mut de).map_err(|e| {
        WardenError::StrictParse(format!("{} (line {}, column {})", e, e.line(), e.column()))
    })?;
    de.end().map_err(|e| {
        WardenError::StrictParse(format!("{} (line {}, column {})", e, e.line(), e.column()))
    })?;
    Ok(value)
}

/// Serialize a [`Value`] to Canonical JSON (RFC 8785-aligned subset pinned
/// by `specs/conformance/README.md`):
///
/// - object keys sorted lexicographically at every depth (serde_json's
///   `BTreeMap`-backed map iterates in that order);
/// - object entries whose value is `null` are omitted entirely;
/// - compact separators `,` and `:` with no insignificant whitespace;
/// - non-ASCII characters kept raw (no `\u` escaping of printable text).
///
/// Deterministic: the same value always yields the same byte string; the
/// audit chain and the confirmation MAC consume this form.
pub fn to_canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&json_string(s)),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            // Sort explicitly instead of relying on serde_json's internal
            // map ordering: if any crate in the workspace ever enables the
            // `serde_json/preserve_order` feature the map silently becomes
            // insertion-ordered and canonical output would degrade.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut first = true;
            for k in keys {
                let v = &map[k];
                if v.is_null() {
                    // Null-valued keys are omitted in canonical form.
                    continue;
                }
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str(&json_string(k));
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
    }
}

/// Minimal JSON string escaping (control characters and the two mandatory
/// escapes); printable non-ASCII stays raw.
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
