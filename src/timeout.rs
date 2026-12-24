//! Timeout budgets from the environment, in whole seconds.
//!
//! An unusable value is an error. Substituting the default would silently
//! replace the caller's budget, in some cases with an unbounded wait.

use crate::error::{GhidraError, Result};
use std::env::VarError;
use std::ops::RangeInclusive;
use std::time::Duration;

const LAUNCH: &str = "GHIDRA_CLI_LAUNCH_TIMEOUT";
const CONNECT: &str = "GHIDRA_CLI_CONNECT_DEADLINE";
const READ: &str = "GHIDRA_CLI_READ_TIMEOUT";
const OPERATION: &str = "GHIDRA_CLI_OP_TIMEOUT";
const SHUTDOWN: &str = "GHIDRA_CLI_SHUTDOWN_TIMEOUT";
const DECOMPILE: &str = "GHIDRA_CLI_DECOMPILE_TIMEOUT";

/// Check the budgets shared by all bridge commands before one can start a
/// bridge or save an import. The decompiler budget affects only its own commands.
#[allow(dead_code)] // CLI preflight; library callers validate each budget on use.
pub(crate) fn validate_bridge_budgets() -> Result<()> {
    launch(None)?;
    connect()?;
    read()?;
    operation()?;
    Ok(())
}

/// Bridge readiness. The environment overrides the configured value.
pub(crate) fn launch(configured: Option<u64>) -> Result<Duration> {
    let seconds = match seconds(LAUNCH, 1..=u64::MAX)? {
        Some(seconds) => seconds,
        None => configured.unwrap_or(180),
    };
    if seconds == 0 {
        return Err(GhidraError::ConfigError(
            "launch_timeout_secs must be at least 1".to_string(),
        ));
    }
    Ok(Duration::from_secs(seconds))
}

/// Connection retries while the bridge is starting, restarting, or its accept
/// backlog is momentarily saturated.
pub(crate) fn connect() -> Result<Duration> {
    Ok(Duration::from_secs(
        seconds(CONNECT, 1..=u64::MAX)?.unwrap_or(60),
    ))
}

/// Response wait for short, interactive commands; `None` blocks indefinitely.
///
/// Ghidra program access is serialized through the bridge's explicit job queue,
/// so a command that arrives while another is in flight waits its turn while
/// control requests remain responsive. This budget must therefore be generous
/// enough to outlast whatever is ahead of it.
pub(crate) fn read() -> Result<Option<Duration>> {
    zero_is_unbounded(READ, 300)
}

/// Response wait for operations that can legitimately exceed any fixed cap,
/// such as importing or analyzing a large binary; `None` blocks indefinitely.
pub(crate) fn operation() -> Result<Option<Duration>> {
    zero_is_unbounded(OPERATION, 0)
}

/// Requesting shutdown and letting Ghidra drain accepted jobs and close the
/// project. Expiry preserves the live process and its project state.
pub(crate) fn shutdown() -> Result<Option<Duration>> {
    zero_is_unbounded(SHUTDOWN, 300)
}

/// Native per-function decompiler budget sent to Ghidra, which defines zero as
/// unbounded. That is the default because large, valid functions routinely take
/// longer than its historical 30-second background-analysis default.
pub(crate) fn decompile() -> Result<u64> {
    // Ghidra converts seconds to milliseconds with signed 32-bit arithmetic.
    Ok(seconds(DECOMPILE, 0..=i32::MAX as u64 / 1000)?.unwrap_or(0))
}

fn zero_is_unbounded(variable: &str, default: u64) -> Result<Option<Duration>> {
    let seconds = seconds(variable, 0..=u64::MAX)?.unwrap_or(default);
    Ok((seconds > 0).then(|| Duration::from_secs(seconds)))
}

fn seconds(variable: &str, range: RangeInclusive<u64>) -> Result<Option<u64>> {
    parse(variable, std::env::var(variable), range)
}

fn parse(
    variable: &str,
    value: std::result::Result<String, VarError>,
    range: RangeInclusive<u64>,
) -> Result<Option<u64>> {
    if matches!(value, Err(VarError::NotPresent)) {
        return Ok(None);
    }
    value
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .filter(|seconds| range.contains(seconds))
        .map(Some)
        .ok_or_else(|| {
            GhidraError::ConfigError(format!(
                "{variable} must be a whole number of seconds from {} to {}",
                range.start(),
                range.end()
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The process environment is shared by concurrent tests, so check parsing
    // with explicit values; routing tests cover the variables themselves.
    #[test]
    fn unset_values_are_absent_and_whole_seconds_are_accepted() {
        assert_eq!(parse("V", Err(VarError::NotPresent), 0..=9).unwrap(), None);
        for (text, expected) in [("0", 0), (" 7 ", 7), ("9", 9)] {
            assert_eq!(
                parse("V", Ok(text.to_string()), 0..=9).unwrap(),
                Some(expected)
            );
        }
    }

    #[test]
    fn unusable_values_name_the_variable_instead_of_selecting_a_default() {
        for text in ["", "-1", "1.5", "10m", "10", "18446744073709551616"] {
            let error = parse("V", Ok(text.to_string()), 0..=9).unwrap_err();
            assert!(error.to_string().contains("V must be"), "{text}: {error}");
        }
        assert!(parse("V", Ok("0".to_string()), 1..=9).is_err());
        assert!(parse("V", Err(VarError::NotUnicode("7".into())), 0..=9).is_err());
    }
}
