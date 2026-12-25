use super::{CompareOp, Value};
use std::cmp::Ordering;

/// A finite number from a filter literal or a result row.
///
/// Every integral value is `Integer`: i128 holds signed JSON integers and the
/// complete u64 address range, so neither side is rounded through f64.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Number {
    Integer(i128),
    Fraction(f64),
}

impl Number {
    pub fn compare(self, other: Self) -> Ordering {
        match (self, other) {
            (Self::Integer(a), Self::Integer(b)) => a.cmp(&b),
            _ => self.as_f64().total_cmp(&other.as_f64()),
        }
    }

    fn as_f64(self) -> f64 {
        match self {
            Self::Integer(n) => n as f64,
            Self::Fraction(n) => n,
        }
    }
}

impl From<f64> for Number {
    fn from(n: f64) -> Self {
        if n.fract() == 0.0 && n >= i128::MIN as f64 && n < -(i128::MIN as f64) {
            Self::Integer(n as i128)
        } else {
            Self::Fraction(n)
        }
    }
}

impl From<&serde_json::Number> for Number {
    fn from(n: &serde_json::Number) -> Self {
        n.as_i128().map_or_else(
            || Self::from(n.as_f64().expect("JSON numbers are finite")),
            Self::Integer,
        )
    }
}

impl Value {
    pub(crate) fn number(&self) -> Option<Number> {
        match self {
            Value::Number(n) => Some(Number::from(*n)),
            Value::Integer(n) => Some(Number::Integer(i128::from(*n))),
            Value::Hex(n) => Some(Number::Integer(i128::from(*n))),
            Value::String(_) | Value::Boolean(_) => None,
        }
    }
}

impl CompareOp {
    pub(crate) fn accepts(self, ordering: Ordering) -> bool {
        match self {
            CompareOp::Equal => ordering.is_eq(),
            CompareOp::NotEqual => ordering.is_ne(),
            CompareOp::Greater => ordering.is_gt(),
            CompareOp::GreaterEqual => ordering.is_ge(),
            CompareOp::Less => ordering.is_lt(),
            CompareOp::LessEqual => ordering.is_le(),
        }
    }
}
