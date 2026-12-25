//! `--where` target selection. It reads every candidate the bridge returned,
//! before any output projection or limit.

use crate::app::output::describe_selector_error;
use crate::filter::Filter;
use anyhow::Result;
use serde_json::Value;
use std::fmt::Display;

pub(super) struct Selector<'a> {
    expression: &'a str,
    filter: Filter,
}

impl<'a> Selector<'a> {
    pub(super) fn parse(expression: Option<&'a str>) -> Result<Option<Self>> {
        expression
            .map(|expression| {
                Ok(Self {
                    expression,
                    filter: Filter::parse(expression).map_err(describe_selector_error)?,
                })
            })
            .transpose()
    }

    /// The candidates the expression accepts, at least one. A candidate it cannot
    /// evaluate fails the selection, since dropping it could hide an intended target.
    /// `nothing` starts the error for an empty selection, up to the word "match".
    pub(super) fn select<'v>(
        &self,
        candidates: impl IntoIterator<Item = &'v Value>,
        nothing: impl Display,
    ) -> Result<Vec<&'v Value>> {
        let mut selected = Vec::new();
        for candidate in candidates {
            if self
                .filter
                .evaluate(candidate)
                .map_err(describe_selector_error)?
            {
                selected.push(candidate);
            }
        }
        anyhow::ensure!(
            !selected.is_empty(),
            "{nothing} --where '{}'",
            self.expression
        );
        Ok(selected)
    }
}
