//! Diagnosis-only Qoder CLI integration. Nothing returned by the model is executed.
//!
//! Use a dedicated, application-owned isolation root. Configuration and working
//! directories are separate (`config` and `work`); this is NOT an OS sandbox.
//! The user must log in separately with `qodercli --config-dir PATH login`, where
//! PATH is `<isolation_root>/config`. This crate never reads or copies credentials
//! from the user's normal Qoder configuration. Do not install hooks/plugins or put
//! project files in this dedicated root. Only run a trusted native CLI executable.
//!
//! `probe` and `start` perform bounded blocking setup; call them off the UI thread.
//! Then poll `AiJob::try_recv` without blocking. Drain events even after
//! `AiJob::is_finished` becomes true. `Finished` is emitted exactly once, after
//! process cleanup, and cancellation is never reported as success.
//!
//! Context redaction is heuristic: the user MUST review what will be sent, including
//! the question, before starting a job. Tool restrictions and prompt instructions
//! are defense in depth, not a security boundary against an untrusted executable.

mod client;
mod process;
mod prompt;
mod protocol;

pub use client::{
    AiJob, PINNED_QODER_ARCHIVE_SHA256, QoderClient, resolve_controlled_qoder_cli, sha256_file,
};
pub use prompt::{assemble_prompt, redact_context};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiRequest {
    pub question: String,
    pub context: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiEvent {
    Text(String),
    Status(String),
    Error(String),
    Finished { success: bool },
}
