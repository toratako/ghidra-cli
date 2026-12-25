pub mod evaluator;
mod number;
pub mod parser;

use crate::error::Result;
pub(crate) use number::Number;

#[derive(Debug, Clone)]
pub enum FilterExpr {
    Compare {
        field: String,
        op: CompareOp,
        value: Value,
    },
    StringOp {
        field: String,
        op: StringOp,
        value: String,
    },
    Regex {
        field: String,
        pattern: regex::Regex,
    },
    Logical {
        op: LogicalOp,
        exprs: Vec<FilterExpr>,
    },
    Not(Box<FilterExpr>),
    Exists {
        field: String,
        check: ExistenceCheck,
    },
    In {
        field: String,
        values: Vec<Value>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareOp {
    Equal,
    NotEqual,
    Greater,
    GreaterEqual,
    Less,
    LessEqual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringOp {
    Contains,   // ~
    StartsWith, // ^
    EndsWith,   // $
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogicalOp {
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExistenceCheck {
    Exists,
    Empty,
    Null,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    String(String),
    Number(f64),
    Integer(i64),
    Boolean(bool),
    Hex(u64),
}

pub struct Filter {
    pub expr: FilterExpr,
}

impl Filter {
    pub fn parse(input: &str) -> Result<Self> {
        parser::parse_filter(input)
    }

    pub fn evaluate(&self, data: &serde_json::Value) -> Result<bool> {
        evaluator::evaluate(&self.expr, data)
    }
}
