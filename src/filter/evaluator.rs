use super::{CompareOp, ExistenceCheck, FilterExpr, LogicalOp, Number, StringOp, Value};
use crate::address::ExplicitAddress;
use crate::error::{GhidraError, Result};
use serde_json::Value as JsonValue;
use std::borrow::Cow;

pub fn evaluate(expr: &FilterExpr, data: &JsonValue) -> Result<bool> {
    match expr {
        FilterExpr::Compare { field, op, value } => evaluate_compare(field, *op, value, data),
        FilterExpr::StringOp { field, op, value } => {
            Ok(evaluate_string_op(field, *op, value, data))
        }
        FilterExpr::Regex { field, pattern } => {
            Ok(any_text(field, data, |text| pattern.is_match(text)))
        }
        FilterExpr::Logical { op, exprs } => evaluate_logical(*op, exprs, data),
        FilterExpr::Not(inner) => Ok(!evaluate(inner, data)?),
        FilterExpr::Exists { field, check } => Ok(evaluate_exists(field, *check, data)),
        FilterExpr::In { field, values } => evaluate_in(field, values, data),
    }
}

fn get_field_value<'a>(field: &str, data: &'a JsonValue) -> Option<&'a JsonValue> {
    let mut current = data;

    for part in field.split('.') {
        let mut segments = part.split('[');
        current = current.get(segments.next()?)?;
        for segment in segments {
            let index = segment.strip_suffix(']')?.parse::<usize>().ok()?;
            current = current.get(index)?;
        }
    }

    Some(current)
}

fn evaluate_compare(field: &str, op: CompareOp, value: &Value, data: &JsonValue) -> Result<bool> {
    let Some(field_value) = get_field_value(field, data) else {
        return Ok(false);
    };

    match (field_value, value) {
        (JsonValue::Number(n), val) => match val.number() {
            Some(val) => Ok(op.accepts(Number::from(n).compare(val))),
            None => Err(GhidraError::InvalidFilter(format!(
                "Cannot compare number with {:?}",
                val
            ))),
        },
        (JsonValue::String(s), Value::String(val)) => Ok(match op {
            CompareOp::Equal => strings_equal(field, s, val),
            CompareOp::NotEqual => !strings_equal(field, s, val),
            _ => {
                return Err(GhidraError::InvalidFilter(
                    "Cannot use numeric comparison on strings".to_string(),
                ))
            }
        }),
        (JsonValue::String(s), val) => match (parse_numeric_field(field, s), val.number()) {
            (_, None) => Ok(false),
            (Some(n), Some(val)) => Ok(op.accepts(n.compare(val))),
            (None, Some(_)) => Err(GhidraError::InvalidFilter(format!(
                "Cannot compare non-numeric string field {:?} numerically",
                s
            ))),
        },
        (JsonValue::Bool(b), Value::Boolean(val)) => Ok(match op {
            CompareOp::Equal => *b == *val,
            CompareOp::NotEqual => *b != *val,
            _ => {
                return Err(GhidraError::InvalidFilter(
                    "Cannot use numeric comparison on booleans".to_string(),
                ))
            }
        }),
        (JsonValue::Array(elems), val) => {
            // Array fields (e.g. `tags`): `=` is any-element-equals; `!=` is
            // NO-element-equals (i.e. `tags != 'x'` ≡ `NOT(tags = 'x')` —
            // naive any-element `!=` would be true for nearly every
            // multi-element array). Ordering comparisons on arrays are false.
            match op {
                CompareOp::Equal | CompareOp::NotEqual => {
                    let any_equal = elems.iter().any(|elem| scalar_equals(field, elem, val));
                    Ok(if matches!(op, CompareOp::Equal) {
                        any_equal
                    } else {
                        !any_equal
                    })
                }
                _ => Ok(false),
            }
        }
        _ => Ok(false),
    }
}

/// Element-vs-value equality for array-field filters. Mirrors the scalar `=`
/// semantics (address-aware, otherwise exact for strings); type mismatches are simply
/// not-equal rather than errors, since arrays can hold mixed content.
fn scalar_equals(field: &str, elem: &JsonValue, val: &Value) -> bool {
    let number = match (elem, val) {
        (JsonValue::String(s), Value::String(v)) => return strings_equal(field, s, v),
        (JsonValue::Bool(b), Value::Boolean(v)) => return b == v,
        (JsonValue::String(s), _) => parse_numeric_field(field, s),
        (JsonValue::Number(n), _) => Some(Number::from(n)),
        _ => None,
    };
    number
        .zip(val.number())
        .is_some_and(|(a, b)| a.compare(b).is_eq())
}

/// Address strings compare explicit components, preserving spaces and segments.
/// Other string fields use exact equality.
fn strings_equal(field: &str, field_val: &str, filter_val: &str) -> bool {
    if !is_address_field(field) {
        return field_val == filter_val;
    }
    let actual = ExplicitAddress::parse_canonical(field_val);
    actual.is_some() && actual == ExplicitAddress::parse_canonical(filter_val)
}

/// Structured fields containing addresses rather than arbitrary text.
pub(crate) fn is_address_field(field: &str) -> bool {
    let leaf = field.rsplit('.').next().unwrap_or(field);
    matches!(
        leaf.split('[').next().unwrap_or(leaf),
        "address"
            | "entry_point"
            | "from"
            | "to"
            | "min_address"
            | "max_address"
            | "image_base"
            | "start"
            | "end"
            | "call_site"
            | "caller_address"
            | "callee_address"
            | "function_address"
            | "thunk_address"
            | "effective_address"
            | "string_address"
            | "instruction_address"
            | "field_instruction_address"
            | "target_address"
            | "code_address"
            | "table_address"
            | "slot_address"
            | "slot_load_sites"
            | "index_address"
            | "switch_address"
            | "destination"
            | "site"
            | "relative_base"
            | "source_at"
            | "block_start"
            | "old_start"
            | "old_end"
            | "new_start"
            | "new_end"
            | "old_base"
            | "new_base"
            | "via"
            | "disasm_at"
            | "first_use"
            | "conflicting_start"
            | "conflicting_end"
            | "containing_function_entry"
    )
}

/// Flat explicit addresses can be compared numerically. Segmented and word
/// offsets require their space semantics; never silently drop a component.
fn parse_numeric_field(field: &str, s: &str) -> Option<Number> {
    if is_address_field(field) {
        return ExplicitAddress::parse_canonical(s)?
            .flat_offset()
            .map(|offset| Number::Integer(i128::from(offset)));
    }
    // IDs and other numeric strings follow the CLI's decimal/explicit-hex
    // grammar. Keep integers exact instead of rounding them through f64.
    if let Some(n) = integer_text(s) {
        return Some(Number::Integer(n));
    }
    // Do not reinterpret an out-of-range integer as a rounded float.
    if !s.contains(['.', 'e', 'E']) {
        return None;
    }
    s.parse::<f64>()
        .ok()
        .filter(|n| n.is_finite())
        .map(Number::from)
}

/// Integers that the bridge spells as text to keep their full width.
pub(crate) fn integer_text(s: &str) -> Option<i128> {
    crate::cli::numeric::ranged::<i128>(s, i64::MIN as i128, u64::MAX as i128).ok()
}

fn evaluate_string_op(field: &str, op: StringOp, value: &str, data: &JsonValue) -> bool {
    let value = value.to_lowercase();
    any_text(field, data, |text| {
        let text = text.to_lowercase();
        match op {
            StringOp::Contains => text.contains(&value),
            StringOp::StartsWith => text.starts_with(&value),
            StringOp::EndsWith => text.ends_with(&value),
        }
    })
}

/// Test a scalar field, or any scalar element of an array field (e.g. `tags`).
fn any_text(field: &str, data: &JsonValue, matches: impl Fn(&str) -> bool) -> bool {
    let matches = |scalar| scalar_to_string(scalar).is_some_and(|text| matches(&text));
    match get_field_value(field, data) {
        Some(JsonValue::Array(elems)) => elems.iter().any(matches),
        Some(scalar) => matches(scalar),
        None => false,
    }
}

fn scalar_to_string(v: &JsonValue) -> Option<Cow<'_, str>> {
    match v {
        JsonValue::String(s) => Some(Cow::Borrowed(s)),
        JsonValue::Number(n) => Some(Cow::Owned(n.to_string())),
        JsonValue::Bool(b) => Some(Cow::Owned(b.to_string())),
        _ => None,
    }
}

fn evaluate_logical(op: LogicalOp, exprs: &[FilterExpr], data: &JsonValue) -> Result<bool> {
    match op {
        LogicalOp::And => {
            for expr in exprs {
                if !evaluate(expr, data)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        LogicalOp::Or => {
            for expr in exprs {
                if evaluate(expr, data)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

fn evaluate_exists(field: &str, check: ExistenceCheck, data: &JsonValue) -> bool {
    let field_value = get_field_value(field, data);

    match check {
        ExistenceCheck::Exists => field_value.is_some(),
        ExistenceCheck::Empty => match field_value {
            None => true,
            Some(JsonValue::Null) => true,
            Some(JsonValue::String(s)) => s.is_empty(),
            Some(JsonValue::Array(a)) => a.is_empty(),
            Some(JsonValue::Object(o)) => o.is_empty(),
            _ => false,
        },
        ExistenceCheck::Null => {
            matches!(field_value, None | Some(JsonValue::Null))
        }
    }
}

fn evaluate_in(field: &str, values: &[Value], data: &JsonValue) -> Result<bool> {
    // Address membership shares `=` semantics, including full-width numeric
    // offsets and exact space/segment identity for explicit address strings.
    if is_address_field(field) {
        for value in values {
            if evaluate_compare(field, CompareOp::Equal, value, data)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    let Some(field_value) = get_field_value(field, data) else {
        return Ok(false);
    };

    // Array fields (e.g. `tags`): any-element semantics.
    if let JsonValue::Array(elems) = field_value {
        return Ok(elems
            .iter()
            .any(|elem| values.iter().any(|v| scalar_matches_in(field, elem, v))));
    }

    Ok(values
        .iter()
        .any(|v| scalar_matches_in(field, field_value, v)))
}

/// `IN`-list membership for one scalar. Strings compare case-insensitively,
/// matching the operator's pre-existing scalar semantics.
fn scalar_matches_in(field: &str, field_value: &JsonValue, val: &Value) -> bool {
    match (field_value, val) {
        (JsonValue::String(s), Value::String(v)) => s.eq_ignore_ascii_case(v),
        _ => scalar_equals(field, field_value, val),
    }
}

#[cfg(test)]
mod tests;
