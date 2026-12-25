//! The whole CLI. The `ghidra-cli` binary only calls [`run`]; developer tasks and
//! integration tests use the public modules.

mod address;
mod app;
pub mod cli;
pub mod config;
mod entry;
pub mod error;
mod filter;
mod format;
pub mod ghidra;
pub mod ipc;
mod query;
mod terminal;
mod timeout;

pub use entry::run;
