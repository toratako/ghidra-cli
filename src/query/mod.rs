mod planner;

pub(crate) use planner::{FetchParams, FetchSupport, Page, QueryPlan};

use crate::address::{AddressLocation, ExplicitAddress};
use crate::cli::QueryOptions;
use crate::error::{GhidraError, Result};
use crate::filter::evaluator::{integer_text, is_address_field};
use crate::filter::Filter;
use serde_json::Value as JsonValue;

#[derive(Default)]
pub struct Query {
    pub filter: Option<Filter>,
    pub fields: Option<FieldSelector>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub sort: Option<Vec<SortKey>>,
    pub count_only: bool,
}

impl Query {
    /// Build a Query from CLI QueryOptions. Returns None if no query processing is needed.
    pub fn from_options(opts: &QueryOptions) -> Result<Option<Self>> {
        let has_filter = opts.filter.is_some();
        let has_fields = opts.fields.is_some() || opts.exclude_fields.is_some();
        let has_sort = opts.sort.is_some();
        let has_count = opts.count;
        let has_offset = opts.skip.is_some();
        let has_limit = opts.limit.is_some();

        // Pagination also needs client-side processing when the caller fetches
        // all rows. Reapplying a limit to already capped data is idempotent.
        if !has_filter && !has_fields && !has_sort && !has_count && !has_offset && !has_limit {
            return Ok(None);
        }

        let filter = opts.filter.as_ref().map(|f| Filter::parse(f)).transpose()?;
        let fields =
            FieldSelector::from_options(opts.fields.as_deref(), opts.exclude_fields.as_deref())?;
        let sort = opts.sort.as_ref().map(|s| SortKey::parse(s));

        Ok(Some(Self {
            filter,
            fields,
            // QueryPlan removes any offset already applied by the bridge.
            limit: opts.limit,
            offset: opts.skip,
            sort,
            count_only: has_count,
        }))
    }

    /// Process query results from pre-fetched data.
    ///
    /// The caller owns fetching via IPC; this method filters, sorts, paginates,
    /// selects output fields, and returns the resulting JSON value.
    pub fn apply(&self, data: Vec<JsonValue>) -> Result<JsonValue> {
        let paginated = self.select_rows(data)?;

        // Return count if requested
        if self.count_only {
            return Ok(serde_json::json!(paginated.len()));
        }

        let selected = if let Some(fields) = &self.fields {
            self.select_fields(paginated, fields)?
        } else {
            paginated
        };

        Ok(JsonValue::Array(selected))
    }

    /// Select rows before projection so structured responses can retain their relationships.
    pub(crate) fn select_rows(&self, data: Vec<JsonValue>) -> Result<Vec<JsonValue>> {
        let mut rows = if let Some(filter) = &self.filter {
            Self::apply_filter(data, filter)?
        } else {
            data
        };

        // Sort original rows: projection must not erase sort keys.
        if let Some(sort) = &self.sort {
            rows = Self::apply_sort(rows, sort);
        }

        Ok(self.apply_pagination(rows))
    }

    fn apply_filter(data: Vec<JsonValue>, filter: &Filter) -> Result<Vec<JsonValue>> {
        data.into_iter().try_fold(Vec::new(), |mut rows, row| {
            if filter.evaluate(&row)? {
                rows.push(row);
            }
            Ok(rows)
        })
    }

    pub(crate) fn select_fields(
        &self,
        mut data: Vec<JsonValue>,
        selector: &FieldSelector,
    ) -> Result<Vec<JsonValue>> {
        for item in &mut data {
            if let JsonValue::Object(map) = item {
                if let Some(include) = &selector.include {
                    let mut selected = serde_json::Map::new();
                    for field in include {
                        if let Some(value) = map.remove(field) {
                            selected.insert(field.clone(), value);
                        }
                    }
                    *map = selected;
                } else if selector.exclude.is_some() {
                    map.retain(|key, _| selector.keeps(key));
                }
            }
        }

        Ok(data)
    }

    fn apply_sort(mut rows: Vec<JsonValue>, sort_keys: &[SortKey]) -> Vec<JsonValue> {
        // Parse spelled values once per row instead of once per comparison.
        let columns: Vec<_> = sort_keys
            .iter()
            .map(|key| spelled_values(&key.field, &rows))
            .collect();
        let mut order: Vec<usize> = (0..rows.len()).collect();
        order.sort_by(|&a, &b| {
            for (sort_key, spelled) in sort_keys.iter().zip(&columns) {
                let a_val = rows[a].get(&sort_key.field);
                let b_val = rows[b].get(&sort_key.field);
                let cmp = match (&spelled[a], &spelled[b]) {
                    (Some(a), Some(b)) => a.cmp(b),
                    // Keep other text after every spelled value: comparing it
                    // with a spelling would contradict the values' own order.
                    (a_spelled, b_spelled) => sort_value_kind(a_val)
                        .cmp(&sort_value_kind(b_val))
                        .then(b_spelled.is_some().cmp(&a_spelled.is_some()))
                        .then_with(|| compare_values(a_val, b_val)),
                };
                let final_cmp = if sort_key.descending {
                    cmp.reverse()
                } else {
                    cmp
                };

                if final_cmp != std::cmp::Ordering::Equal {
                    return final_cmp;
                }
            }

            std::cmp::Ordering::Equal
        });
        order
            .into_iter()
            .map(|index| std::mem::take(&mut rows[index]))
            .collect()
    }

    fn apply_pagination(&self, data: Vec<JsonValue>) -> Vec<JsonValue> {
        let offset = self.offset.unwrap_or(0);
        // `--limit 0` means "no limit", matching the bridge's convention
        // (its list handlers only cap when limit > 0).
        let limit = match self.limit {
            None | Some(0) => usize::MAX,
            Some(n) => n,
        };

        data.into_iter().skip(offset).take(limit).collect()
    }
}

/// Text ordered by the address or integer it spells, not by its characters.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SpelledValue {
    Address(AddressLocation),
    Integer(i128),
}

fn spelled_values(field: &str, rows: &[JsonValue]) -> Vec<Option<SpelledValue>> {
    let texts = rows
        .iter()
        .map(|row| row.get(field).and_then(JsonValue::as_str));
    if is_address_field(field) {
        return texts
            .map(|text| {
                let address = ExplicitAddress::parse_canonical(text?)?;
                Some(SpelledValue::Address(address.location()))
            })
            .collect();
    }
    // Names and strings can contain individual numbers. Only a column whose
    // every text is an integer, such as IDs and constants, is numeric.
    texts
        .map(|text| match text {
            Some(text) => integer_text(text).map(|n| Some(SpelledValue::Integer(n))),
            None => Some(None),
        })
        .collect::<Option<Vec<_>>>()
        .unwrap_or_else(|| vec![None; rows.len()])
}

fn compare_values(a: Option<&JsonValue>, b: Option<&JsonValue>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(JsonValue::Number(a)), Some(JsonValue::Number(b))) => compare_numbers(a, b),
        (Some(JsonValue::Bool(a)), Some(JsonValue::Bool(b))) => a.cmp(b),
        (Some(JsonValue::String(a)), Some(JsonValue::String(b))) => a.cmp(b),
        _ => sort_value_kind(a).cmp(&sort_value_kind(b)),
    }
}

// Missing/null values form one group. Distinct JSON types must not compare
// equal: doing so would make equality non-transitive and leave known scalar
// values unsorted when a null or another type separates them.
fn sort_value_kind(value: Option<&JsonValue>) -> u8 {
    match value {
        None | Some(JsonValue::Null) => 0,
        Some(JsonValue::Bool(_)) => 1,
        Some(JsonValue::Number(_)) => 2,
        Some(JsonValue::String(_)) => 3,
        Some(JsonValue::Array(_)) => 4,
        Some(JsonValue::Object(_)) => 5,
    }
}

fn compare_numbers(a: &serde_json::Number, b: &serde_json::Number) -> std::cmp::Ordering {
    fn integer(number: &serde_json::Number) -> Option<i128> {
        number
            .as_i64()
            .map(i128::from)
            .or_else(|| number.as_u64().map(i128::from))
            .or_else(|| {
                // Integral floats can also be compared exactly to JSON integers.
                let value = number.as_f64()?;
                (value.fract() == 0.0 && value >= i128::MIN as f64 && value < -(i128::MIN as f64))
                    .then_some(value as i128)
            })
    }
    match (integer(a), integer(b)) {
        (Some(a), Some(b)) => a.cmp(&b),
        _ => a
            .as_f64()
            .partial_cmp(&b.as_f64())
            .unwrap_or(std::cmp::Ordering::Equal),
    }
}

pub struct FieldSelector {
    pub include: Option<Vec<String>>,
    pub exclude: Option<Vec<String>>,
}

impl FieldSelector {
    pub(crate) fn keeps(&self, field: &str) -> bool {
        if let Some(include) = &self.include {
            include.iter().any(|name| name == field)
        } else if let Some(exclude) = &self.exclude {
            !exclude.iter().any(|name| name == field)
        } else {
            true
        }
    }

    pub fn include(fields: Vec<String>) -> Self {
        Self {
            include: Some(fields),
            exclude: None,
        }
    }

    pub fn exclude(fields: Vec<String>) -> Self {
        Self {
            include: None,
            exclude: Some(fields),
        }
    }

    pub fn from_options(include: Option<&str>, exclude: Option<&str>) -> Result<Option<Self>> {
        let (input, excluding) = match (include, exclude) {
            (Some(_), Some(_)) => {
                return Err(GhidraError::InvalidFormat(
                    "--fields and --exclude-fields cannot be combined".into(),
                ));
            }
            (Some(input), None) => (input, false),
            (None, Some(input)) => (input, true),
            (None, None) => return Ok(None),
        };
        let fields = input
            .split(',')
            .map(|field| field.trim().to_string())
            .collect();
        Ok(Some(if excluding {
            Self::exclude(fields)
        } else {
            Self::include(fields)
        }))
    }
}

pub struct SortKey {
    pub field: String,
    pub descending: bool,
}

impl SortKey {
    pub fn parse(input: &str) -> Vec<Self> {
        input
            .split(',')
            .map(|s| {
                let s = s.trim();
                if s.starts_with('-') {
                    SortKey {
                        field: s.trim_start_matches('-').to_string(),
                        descending: true,
                    }
                } else {
                    SortKey {
                        field: s.to_string(),
                        descending: false,
                    }
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query() -> Query {
        Query {
            filter: None,
            fields: None,
            limit: None,
            offset: None,
            sort: None,
            count_only: false,
        }
    }

    #[test]
    fn test_sort_key_parse() {
        let keys = SortKey::parse("name,-size");
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].field, "name");
        assert!(!keys[0].descending);
        assert_eq!(keys[1].field, "size");
        assert!(keys[1].descending);
    }

    #[test]
    fn boolean_sort_selects_the_page_before_projection() {
        let query = Query {
            sort: Some(SortKey::parse("-no_return,name")),
            limit: Some(1),
            fields: Some(FieldSelector::include(vec!["name".into()])),
            ..Query::default()
        };
        let result = query
            .apply(vec![
                serde_json::json!({"name": "ordinary", "no_return": false}),
                serde_json::json!({"name": "exit", "no_return": true}),
                serde_json::json!({"name": "abort", "no_return": true}),
            ])
            .unwrap();
        assert_eq!(result, serde_json::json!([{"name": "abort"}]));
    }

    #[test]
    fn nullable_sort_keys_do_not_interrupt_known_values_or_secondary_keys() {
        let input = vec![
            serde_json::json!({"callee": "z", "call_site": "0x1003"}),
            serde_json::json!({"callee": null, "call_site": "0x1002"}),
            serde_json::json!({"call_site": "0x1001"}),
            serde_json::json!({"callee": "a", "call_site": "0x1000"}),
        ];
        for (sort, order) in [
            ("callee,call_site", [2, 1, 3, 0]),
            ("-callee,call_site", [0, 3, 2, 1]),
        ] {
            let query = Query {
                sort: Some(SortKey::parse(sort)),
                ..Query::default()
            };
            let expected: Vec<_> = order
                .into_iter()
                .map(|index| input[index].clone())
                .collect();
            assert_eq!(
                query.apply(input.clone()).unwrap(),
                serde_json::json!(expected)
            );
        }
    }

    #[test]
    fn address_sort_follows_spaces_and_numeric_offsets_across_widths() {
        let ascending = [
            serde_json::json!({"address": null}),
            serde_json::json!({"address": "0x00001000"}),
            serde_json::json!({"address": "0xfffff000"}),
            serde_json::json!({"address": "0x100000000"}),
            serde_json::json!({"address": "0xffffffff81000000"}),
            serde_json::json!({"address": "ram:0x1000:0x0010"}),
            serde_json::json!({"address": "ram:0x2000:0x0000"}),
            serde_json::json!({"address": "0x2 unresolved"}),
        ];
        for (sort, reverse) in [("address", false), ("-address", true)] {
            let query = Query {
                sort: Some(SortKey::parse(sort)),
                ..Query::default()
            };
            let mut expected = ascending.to_vec();
            if reverse {
                expected.reverse();
            }
            let mut input = ascending.to_vec();
            input.rotate_left(3);
            assert_eq!(query.apply(input).unwrap(), serde_json::json!(expected));
        }
    }

    #[test]
    fn integer_text_sorts_by_value_only_when_the_whole_column_is_numeric() {
        for (values, expected) in [
            (["0x10", "0x9", "0xffffffffffffffff"], [1, 0, 2]),
            (["10", "-5", "9"], [1, 2, 0]),
            (["10", "9", "main"], [0, 1, 2]),
        ] {
            let rows: Vec<_> = values
                .iter()
                .map(|value| serde_json::json!({"value": value}))
                .collect();
            let query = Query {
                sort: Some(SortKey::parse("value")),
                ..Query::default()
            };
            let expected: Vec<_> = expected.iter().map(|&index| rows[index].clone()).collect();
            assert_eq!(query.apply(rows).unwrap(), serde_json::json!(expected));
        }
    }

    #[test]
    fn mixed_scalar_types_keep_each_group_in_order() {
        let input = vec![
            serde_json::json!({"value": 9007199254740993_u64}),
            serde_json::json!({"value": "z"}),
            serde_json::json!({"value": true}),
            serde_json::json!({"value": 9007199254740992_u64}),
            serde_json::json!({"value": "a"}),
            serde_json::json!({"value": false}),
        ];
        let expected = vec![
            input[5].clone(),
            input[2].clone(),
            input[3].clone(),
            input[0].clone(),
            input[4].clone(),
            input[1].clone(),
        ];
        let query = Query {
            sort: Some(SortKey::parse("value")),
            ..Query::default()
        };
        assert_eq!(query.apply(input).unwrap(), serde_json::json!(expected));
    }

    #[test]
    fn numeric_sort_preserves_integer_precision_and_mixed_numeric_order() {
        let expected = vec![
            serde_json::json!({"value": i64::MIN}),
            serde_json::json!({"value": -1}),
            serde_json::json!({"value": -0.5}),
            serde_json::json!({"value": 0}),
            serde_json::json!({"value": 0.5}),
            serde_json::json!({"value": 9007199254740992.0}),
            serde_json::json!({"value": 9007199254740993_u64}),
            serde_json::json!({"value": u64::MAX}),
        ];
        for descending in [false, true] {
            let mut expected = expected.clone();
            if descending {
                expected.reverse();
            }
            let mut input = expected.clone();
            input.reverse();
            let query = Query {
                sort: Some(SortKey::parse(if descending { "-value" } else { "value" })),
                ..Query::default()
            };
            assert_eq!(query.apply(input).unwrap(), serde_json::json!(expected));
        }
    }

    fn rows(n: usize) -> Vec<JsonValue> {
        (0..n).map(|i| serde_json::json!({ "id": i })).collect()
    }

    #[test]
    fn test_limit_zero_means_all_rows() {
        // Regression: `--limit 0` used to produce take(0) => empty output
        let mut query = query();
        query.limit = Some(0);
        assert_eq!(query.apply_pagination(rows(5)).len(), 5);
    }

    #[test]
    fn test_limit_none_means_all_rows() {
        let query = query();
        assert_eq!(query.apply_pagination(rows(5)).len(), 5);
    }

    #[test]
    fn test_limit_applies_after_offset() {
        let mut query = query();
        query.limit = Some(2);
        query.offset = Some(1);
        let page = query.apply_pagination(rows(5));
        assert_eq!(page.len(), 2);
        assert_eq!(page[0]["id"], 1);
    }

    #[test]
    fn test_limit_zero_with_offset_returns_remainder() {
        let mut query = query();
        query.limit = Some(0);
        query.offset = Some(2);
        assert_eq!(query.apply_pagination(rows(5)).len(), 3);
    }

    #[test]
    fn projection_preserves_nested_values_and_non_object_rows() {
        let nested = serde_json::json!({"evidence": [1, {"text": "解析結果"}]});
        let data = vec![
            serde_json::json!({"name": "item", "nested": nested, "ignored": true}),
            serde_json::json!({"name": "other", "ignored": false}),
            serde_json::json!([{"name": "inside an array"}]),
            serde_json::json!(7),
            JsonValue::Null,
        ];
        let expected = serde_json::json!([
            {"nested": nested},
            {},
            [{"name": "inside an array"}],
            7,
            null
        ]);
        for fields in [
            FieldSelector::include(vec!["nested".into(), "nested".into(), "missing".into()]),
            FieldSelector::exclude(vec!["name".into(), "ignored".into(), "missing".into()]),
        ] {
            let query = Query {
                fields: Some(fields),
                ..Query::default()
            };
            assert_eq!(query.apply(data.clone()).unwrap(), expected);
        }
    }

    #[test]
    fn projection_does_not_change_filter_sort_or_page_selection() {
        let data = vec![
            serde_json::json!({"name": "small", "size": 1}),
            serde_json::json!({"name": "z", "size": 100}),
            serde_json::json!({"name": "a", "size": 100}),
            serde_json::json!({"name": "medium", "size": 50}),
        ];
        for (include, exclude) in [(Some("name"), None), (None, Some("size"))] {
            let opts = QueryOptions {
                program: None,
                project: None,
                filter: Some("size>1".to_string()),
                fields: include.map(str::to_string),
                exclude_fields: exclude.map(str::to_string),
                format: None,
                json: false,
                sort: Some("-size,name".to_string()),
                skip: Some(1),
                limit: Some(1),
                count: false,
            };
            let mut query = Query::from_options(&opts).unwrap().unwrap();
            let result: JsonValue = query.apply(data.clone()).unwrap();
            assert_eq!(result, serde_json::json!([{"name": "z"}]));
            query.count_only = true;
            assert_eq!(query.apply(data.clone()).unwrap(), serde_json::json!(1));
            query.count_only = false;
            query.limit = Some(0);
            let result: JsonValue = query.apply(data.clone()).unwrap();
            assert_eq!(
                result,
                serde_json::json!([{"name": "z"}, {"name": "medium"}])
            );
        }
    }
}
