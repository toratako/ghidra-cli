use super::{CompareOp, ExistenceCheck, Filter, FilterExpr, LogicalOp, StringOp, Value};
use crate::error::{GhidraError, Result};
use pest::iterators::Pair;
use pest::Parser;
use pest_derive::Parser;
use regex::RegexBuilder;

#[derive(Parser)]
#[grammar = "filter.pest"]
struct FilterParser;

pub fn parse_filter(input: &str) -> Result<Filter> {
    let expr = FilterParser::parse(Rule::expr, input)
        .map_err(|e| GhidraError::FilterParseError(format!("{}", e)))?
        .next()
        .expect("a parsed filter has one expression");
    Ok(Filter {
        expr: parse_logical_expr(operand(expr))?,
    })
}

/// The first nested pair of a rule whose grammar always produces one.
fn operand(pair: Pair<Rule>) -> Pair<Rule> {
    pair.into_inner()
        .next()
        .expect("grammar requires an operand")
}

// The grammar groups AND terms inside OR terms; parentheses recurse here.
fn parse_logical_expr(pair: Pair<Rule>) -> Result<FilterExpr> {
    logical_group(LogicalOp::Or, pair, |group| {
        logical_group(LogicalOp::And, group, parse_logical_term)
    })
}

fn logical_group(
    op: LogicalOp,
    group: Pair<Rule>,
    parse: impl Fn(Pair<Rule>) -> Result<FilterExpr>,
) -> Result<FilterExpr> {
    let mut exprs = group.into_inner().map(parse).collect::<Result<Vec<_>>>()?;
    Ok(if exprs.len() == 1 {
        exprs.remove(0)
    } else {
        FilterExpr::Logical { op, exprs }
    })
}

fn parse_logical_term(pair: Pair<Rule>) -> Result<FilterExpr> {
    let term = operand(pair);
    match term.as_rule() {
        Rule::logical_not => {
            // `NOT` is a pair of its own, `!` is not; the negated term is last.
            let negated = term.into_inner().next_back().expect("NOT has an operand");
            Ok(FilterExpr::Not(Box::new(parse_logical_term(negated)?)))
        }
        Rule::logical_expr => parse_logical_expr(term),
        Rule::comparison => parse_comparison(term),
        rule => unreachable!("{rule:?} is not a logical term"),
    }
}

fn parse_comparison(pair: Pair<Rule>) -> Result<FilterExpr> {
    let mut parts = pair.into_inner();
    let mut part = || {
        parts
            .next()
            .expect("grammar requires every comparison part")
    };
    let field = part().as_str().to_string();
    let check = part();
    match check.as_rule() {
        Rule::compare_op => {
            let op = match check.as_str() {
                "=" => CompareOp::Equal,
                "!=" => CompareOp::NotEqual,
                ">" => CompareOp::Greater,
                ">=" => CompareOp::GreaterEqual,
                "<" => CompareOp::Less,
                "<=" => CompareOp::LessEqual,
                op => unreachable!("{op} is not a comparison operator"),
            };
            let value = parse_value(part())?;
            validate_address_literal(&field, &value)?;
            Ok(FilterExpr::Compare { field, op, value })
        }
        Rule::string_op => {
            let text = parse_text(operand(part()));
            let op = match check.as_str() {
                "~" => StringOp::Contains,
                "^" => StringOp::StartsWith,
                "$" => StringOp::EndsWith,
                "=~" => return parse_regex(field, &text),
                op => unreachable!("{op} is not a string operator"),
            };
            Ok(FilterExpr::StringOp {
                field,
                op,
                value: text,
            })
        }
        Rule::existence_check => {
            let check = match check.as_str() {
                "EXISTS" => ExistenceCheck::Exists,
                "EMPTY" => ExistenceCheck::Empty,
                "NULL" => ExistenceCheck::Null,
                check => unreachable!("{check} is not an existence check"),
            };
            Ok(FilterExpr::Exists { field, check })
        }
        Rule::value_list => {
            let values = check
                .into_inner()
                .map(parse_value)
                .collect::<Result<Vec<_>>>()?;
            for value in &values {
                validate_address_literal(&field, value)?;
            }
            Ok(FilterExpr::In { field, values })
        }
        rule => unreachable!("{rule:?} does not follow a field"),
    }
}

/// Rows are matched as written: case-insensitive by default, with any case
/// flags in the pattern taking precedence.
fn parse_regex(field: String, pattern: &str) -> Result<FilterExpr> {
    let pattern = RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .map_err(|e| GhidraError::InvalidFilter(format!("Invalid regex: {}", e)))?;
    Ok(FilterExpr::Regex { field, pattern })
}

fn validate_address_literal(field: &str, value: &Value) -> Result<()> {
    if !super::evaluator::is_address_field(field) {
        return Ok(());
    }
    let valid = match value {
        Value::Hex(_) => true,
        Value::String(address) => crate::address::ExplicitAddress::parse(address).is_some(),
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(GhidraError::FilterParseError(format!(
            "Invalid address literal {value:?} for field '{field}': use a 0x-prefixed hexadecimal literal or an explicit address string"
        )))
    }
}

fn parse_value(pair: Pair<Rule>) -> Result<Value> {
    let literal = operand(pair);
    let text = literal.as_str();
    Ok(match literal.as_rule() {
        Rule::number if text.contains('.') => Value::Number(
            text.parse::<f64>()
                .ok()
                .filter(|num| num.is_finite())
                .ok_or_else(|| GhidraError::FilterParseError(format!("Invalid number: {text}")))?,
        ),
        Rule::number => Value::Integer(
            text.parse()
                .map_err(|_| GhidraError::FilterParseError(format!("Invalid integer: {text}")))?,
        ),
        Rule::hex_number => {
            Value::Hex(u64::from_str_radix(&text[2..], 16).map_err(|_| {
                GhidraError::FilterParseError(format!("Invalid hex number: {text}"))
            })?)
        }
        Rule::boolean => Value::Boolean(text.eq_ignore_ascii_case("true")),
        _ => Value::String(parse_text(literal)),
    })
}

fn parse_text(literal: Pair<Rule>) -> String {
    let text = literal.as_str();
    match literal.as_rule() {
        // The grammar guarantees one matching pair of ASCII delimiters.
        Rule::quoted_string => text[1..text.len() - 1].to_string(),
        Rule::identifier => text.to_string(),
        rule => unreachable!("{rule:?} is not text"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple() {
        let filter = parse_filter("name=test").unwrap();
        assert!(matches!(filter.expr, FilterExpr::Compare { .. }));
    }

    #[test]
    fn test_parse_and() {
        let filter = parse_filter("name=test AND size>100").unwrap();
        assert!(matches!(filter.expr, FilterExpr::Logical { .. }));
    }

    #[test]
    fn not_prefix_does_not_change_field_selection() {
        let data = serde_json::json!({
            "NOT_count": 1,
            "NOTable": true,
            "_count": 1,
            "able": true,
        });
        for (input, expected) in [
            ("NOT_count=1", true),
            ("NOTable=true", true),
            ("NOT NOT_count=1", false),
            ("NOT(NOTable=false)", true),
        ] {
            assert_eq!(
                parse_filter(input).unwrap().evaluate(&data).unwrap(),
                expected,
                "{input}"
            );
        }
    }

    #[test]
    fn rejects_non_finite_decimal_literals_before_evaluating_rows() {
        let overflow = format!("{}.0", "9".repeat(400));
        for input in [format!("size>{overflow}"), format!("size IN [-{overflow}]")] {
            let error = parse_filter(&input).err().expect(&input);
            assert!(error.to_string().contains("Invalid number"), "{error}");
        }
    }

    #[test]
    fn invalid_regex_is_rejected_before_rows_are_evaluated() {
        for input in ["name=~'['", "name=valid OR name=~'['", "NOT (name=~'[')"] {
            let error = parse_filter(input).err().expect(input);
            assert!(error.to_string().contains("Invalid regex"), "{error}");
        }
    }

    #[test]
    fn test_parse_hex() {
        for input in ["address=0x401000", "address=0X401000", "size=0X401000"] {
            let filter = parse_filter(input).unwrap();
            if let FilterExpr::Compare { value, .. } = filter.expr {
                assert!(matches!(value, Value::Hex(0x401000)));
            } else {
                panic!("Expected Compare expression");
            }
        }
    }

    #[test]
    fn rejects_invalid_address_literals_before_evaluating_any_rows() {
        for field in [
            "address",
            "entry_point",
            "function_address",
            "items[0].call_site",
            "address[0]",
        ] {
            for literal in [
                "16",
                "16.0",
                "-1",
                "true",
                "dead",
                "'00401000'",
                "'FUN_00401000'",
                "'ram:1234'",
                "'0x'",
                "'0xGG'",
                "'0x10000000000000000'",
                "'ram:0x1234:5'",
                "'overlay::0x1000'",
                "'ram:0x1.9'",
            ] {
                for comparison in [
                    format!("{field}={literal}"),
                    format!("{field}!={literal}"),
                    format!("{field}>={literal}"),
                    format!("{field} IN [0x1, {literal}]"),
                ] {
                    let error = parse_filter(&comparison).err().expect(&comparison);
                    let message = error.to_string();
                    assert!(message.contains(field), "{comparison}: {message}");
                    assert!(message.contains("0x-prefixed"), "{comparison}: {message}");
                }
            }
        }

        // Parsing rejects invalid branches even if later evaluation would
        // short-circuit or receive an empty result set.
        for input in [
            "name=ok OR address='ff90'",
            "name=missing AND address=16",
            "NOT (address IN [0x1, 'ram:1'])",
        ] {
            assert!(parse_filter(input).is_err(), "{input}");
        }
    }

    #[test]
    fn address_literal_checks_preserve_patterns_existence_and_other_field_types() {
        let data = serde_json::json!({
            "address": "0x00ff90", "size": 16, "name": "dead", "flag": true,
        });
        for input in [
            "address=0XFF90",
            "address IN [0XFF90]",
            "address~'ff90'",
            "address^'0x'",
            "address$'90'",
            "address=~'^0X0*FF90$'",
            "address EXISTS",
            "NOT address EMPTY",
            "NOT address NULL",
            "size=16",
            "size IN [16, 32]",
            "name=dead",
            "flag=true",
        ] {
            assert!(
                parse_filter(input).unwrap().evaluate(&data).unwrap(),
                "{input}"
            );
        }
    }

    #[test]
    fn rejects_incomplete_or_trailing_input() {
        for input in [
            "name=test garbage",
            "size>0 AND",
            "size>0 OR name=",
            "name=test)",
            "(name=test",
            "size>0 &&",
            "name IN []",
            "name EXISTS garbage",
            "name='unterminated",
            "",
        ] {
            assert!(parse_filter(input).is_err(), "accepted {input:?}");
        }
        assert!(parse_filter(" \n (name=test AND size>0) \t ").is_ok());
    }

    #[test]
    fn logical_precedence_parentheses_and_short_circuit() {
        let data = serde_json::json!({"a": 1, "b": 0, "c": 0, "name": "text"});
        for (input, expected) in [
            ("a=1 OR b=1 AND c=1", true),
            ("a=1 || b=1 && c=1", true),
            ("(a=1 OR b=1) AND c=1", false),
            ("NOT a=1 OR b=0 AND NOT c=1", true),
            ("!(a=1 OR b=1)", false),
            ("a=1 OR name>1", true),
            ("a=0 AND name>1", false),
        ] {
            assert_eq!(
                parse_filter(input).unwrap().evaluate(&data).unwrap(),
                expected,
                "{input}"
            );
        }
    }

    #[test]
    fn parses_existence_and_membership_through_evaluation() {
        let data = serde_json::json!({
            "name": "test", "empty": "", "nil": null, "tags": ["Crypto", "reviewed"],
            "size": 16, "flag": true, "object": {}, "array": []
        });
        for (input, expected) in [
            ("name EXISTS", true),
            ("missing EXISTS", false),
            ("nil EXISTS", true),
            ("name EMPTY", false),
            ("empty EMPTY", true),
            ("nil EMPTY", true),
            ("object EMPTY", true),
            ("array EMPTY", true),
            ("missing EMPTY", true),
            ("nil NULL", true),
            ("missing NULL", true),
            ("empty NULL", false),
            ("tags IN ['network', 'CRYPTO']", true),
            ("tags IN ['network']", false),
            ("name IN ['TEST']", true),
            ("size IN [1, 0x10]", true),
            ("flag IN [false, true]", true),
            ("NOT missing EXISTS AND tags IN ['crypto']", true),
        ] {
            assert_eq!(
                parse_filter(input).unwrap().evaluate(&data).unwrap(),
                expected,
                "{input}"
            );
        }
    }

    #[test]
    fn removes_only_outer_quotes_and_keeps_identifier_values() {
        for (input, name) in [
            (r#"name="'test'""#, "'test'"),
            (r#"name='"test"'"#, "\"test\""),
            (r#"name="''日本語''""#, "''日本語''"),
            (r#"name=''"#, ""),
            ("name=trueish", "trueish"),
            ("name=FALSE_name", "FALSE_name"),
        ] {
            let data = serde_json::json!({"name": name});
            assert!(
                parse_filter(input).unwrap().evaluate(&data).unwrap(),
                "{input}"
            );
        }
    }
}
