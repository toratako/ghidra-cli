//! Request identity, response validation, and the boundary of unknown outcomes.

mod connection;

use super::BridgeClient;
use crate::ipc::protocol::{
    BridgeCommandError, BridgeJob, BridgeOutcomeUnknownError, BridgeRequest, BridgeResponse,
    BridgeTimeoutError, Reply, Selected,
};
use crate::timeout;
use anyhow::Result;
use connection::Connection;
use serde_json::json;
use std::time::{Duration, Instant};
use tracing::debug;

/// Controls are answered from bridge snapshots. Every other command queues for
/// Ghidra's program thread under a client-generated job ID.
enum Request {
    Control,
    Program { job_id: String },
}

impl Request {
    fn new(command: &str) -> Self {
        match command {
            "ping" | "status" | "bridge_info" | "job_status" | "job_cancel" | "job_result"
            | "shutdown_wait" => Self::Control,
            _ => Self::Program {
                job_id: uuid::Uuid::new_v4().to_string(),
            },
        }
    }
}

/// Parse a response line and check that it answers this request. The selection
/// is reported only by a program request that the bridge executed.
fn accept(line: &str, command: &str, request: &Request) -> Result<(Reply, Option<Selected>)> {
    let response: BridgeResponse = serde_json::from_str(line)?;
    let reply = match response.status.as_str() {
        "success" => Reply::Success(response.data.unwrap_or_else(|| json!({}))),
        "error" => Reply::Failure {
            message: response
                .message
                .unwrap_or_else(|| "Unknown error".to_string()),
            detail: response.detail,
        },
        "shutdown" if command == "shutdown_wait" => Reply::Shutdown,
        "shutdown" => anyhow::bail!("Unexpected shutdown response to '{command}'"),
        status => anyhow::bail!("Invalid bridge response status: '{status}'"),
    };
    let mismatch = "Bridge response job ID does not match the sent request";
    let selected = match request {
        Request::Control => {
            anyhow::ensure!(response.job_id.is_none(), mismatch);
            None
        }
        Request::Program { job_id } => {
            let succeeded = matches!(reply, Reply::Success(_));
            // An admission failure carries neither field.
            let unidentified =
                response.job_id.is_none() && !succeeded && response.selected_program.is_none();
            anyhow::ensure!(
                unidentified || response.job_id.as_ref() == Some(job_id),
                mismatch
            );
            anyhow::ensure!(
                !succeeded || response.selected_program.is_some(),
                "Bridge program success response does not report selected_program"
            );
            response.selected_program
        }
    };
    Ok((reply, selected))
}

impl BridgeClient {
    /// Send a command to the bridge and return the result.
    ///
    /// Uses [`timeout::read`] for the response wait — suitable for short,
    /// interactive commands. Long-running ops should use
    /// [`Self::send_command_with_timeout`] with an unbounded read timeout.
    pub fn send_command(
        &self,
        command: &str,
        args: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        self.send_command_with_timeout(command, args, timeout::read()?)
    }

    /// Send a command with an explicit socket read timeout.
    ///
    /// `read_timeout = None` blocks until the bridge responds or the connection
    /// drops — required for operations whose duration is unbounded (e.g. analysis
    /// of a large binary), which would otherwise spuriously time out.
    pub fn send_command_with_timeout(
        &self,
        command: &str,
        args: Option<serde_json::Value>,
        read_timeout: Option<Duration>,
    ) -> Result<serde_json::Value> {
        self.send_command_inner(command, args, read_timeout, None)
    }

    /// Bound connection, request writes and response reads by one wall-clock deadline.
    /// `None` keeps the response wait unbounded.
    pub fn send_command_with_deadline(
        &self,
        command: &str,
        args: Option<serde_json::Value>,
        deadline: Option<Instant>,
    ) -> Result<serde_json::Value> {
        self.send_command_inner(command, args, None, deadline)
    }

    fn send_command_inner(
        &self,
        command: &str,
        args: Option<serde_json::Value>,
        read_timeout: Option<Duration>,
        deadline: Option<Instant>,
    ) -> Result<serde_json::Value> {
        let timeout_description = deadline
            .map(|end| end.saturating_duration_since(Instant::now()))
            .or(read_timeout);
        let mut connection = Connection::connect(self.port, read_timeout, deadline)?;

        let request = Request::new(command);
        let (job_id, program) = match &request {
            Request::Control => (None, None),
            Request::Program { job_id } => (Some(job_id.clone()), self.program.clone()),
        };
        let envelope = BridgeRequest {
            command: command.to_string(),
            job_id,
            program,
            args,
        };

        let request_json = serde_json::to_string(&envelope)?;
        debug!("Sending: {}", request_json);

        let wire = format!("{request_json}\n");
        // From the first write onward, a transport/protocol failure cannot prove
        // that the bridge did not execute the command. Never replay it.
        let mut write_attempted = false;
        let (reply, selected) = (|| {
            connection.write_request(&wire, || write_attempted = true)?;
            let response_line = match connection.read_line() {
                // EOF before any response: bridge closed the socket without replying.
                Ok(line) if line.is_empty() => {
                    anyhow::bail!("Bridge closed the connection without responding to '{command}'")
                }
                Ok(line) => line,
                // A read timeout here means the bridge is up (we connected) but hasn't
                // reached our queued request in time — almost always because it is busy
                // serving another agent. Surface that plainly, with the knob to wait longer.
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(BridgeTimeoutError {
                        command: command.to_string(),
                        timeout_secs: timeout_description.map(|d| d.as_secs()).unwrap_or(0),
                    }
                    .into())
                }
                Err(e) => return Err(e.into()),
            };

            debug!("Received: {}", response_line.trim());

            accept(&response_line, command, &request)
        })()
        .map_err(|error| {
            if !write_attempted {
                return error;
            }
            let error = if error.downcast_ref::<BridgeTimeoutError>().is_some() {
                error
            } else {
                error.context(BridgeOutcomeUnknownError {
                    command: command.to_owned(),
                })
            };
            match &request {
                Request::Program { job_id } => error.context(BridgeJob {
                    id: job_id.clone(),
                    command: command.to_owned(),
                }),
                Request::Control => error,
            }
        })?;

        if let Some(selected) = selected {
            self.selection.record(selected);
        }

        match reply {
            Reply::Success(data) => Ok(data),
            Reply::Failure {
                message,
                detail: Some(detail),
            } => Err(BridgeCommandError { message, detail }.into()),
            Reply::Failure {
                message,
                detail: None,
            } => anyhow::bail!("{}", message),
            Reply::Shutdown => Ok(json!({"status": "shutdown"})),
        }
    }
}

#[cfg(test)]
mod tests;
