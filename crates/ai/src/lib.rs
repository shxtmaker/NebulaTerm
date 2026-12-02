//! Diagnosis-only multi-CLI AI integration. Nothing returned by the model is executed.
//!
//! Supports auto-discovery and selection across installed AI CLIs (`qodercli`, `claude`,
//! `codex`, `gemini`, `opencode`, `aider`, `copilot`, `gh`) as well as user-specified
//! custom CLI executables via [`discover_installed_clis`], [`validate_cli_executable`],
//! and [`resolve_cli_selection`].
//!
//! Uses a dedicated, application-owned isolation root (`config` and `work` directories);
//! this is NOT an OS sandbox. Never passes prompt contents through shell interpolation.
//!
//! `probe` and `start` perform bounded blocking setup; call them off the UI thread.
//! Then poll [`AiJob::try_recv`] without blocking. Drain events even after
//! [`AiJob::is_finished`] becomes true. [`AiEvent::Finished`] is emitted exactly once,
//! after process cleanup, and cancellation is never reported as success.
//!
//! Context redaction is heuristic: the user MUST review what will be sent, including
//! the question, before starting a job.

mod client;
mod discovery;
mod process;
mod prompt;
mod protocol;

pub use client::{AiClient, AiJob, PromptDeliveryMode, QoderClient};
pub use discovery::{
    CliAdapterKind, CliIsolationLevel, DetectedCli, discover_installed_clis,
    discover_installed_clis_with_data_dir, discover_installed_clis_with_data_dir_cancellable,
    resolve_cli_selection, resolve_cli_selection_cancellable, resolve_controlled_qoder_cli,
    sha256_file, validate_cli_executable, validate_cli_executable_cancellable,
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
