//! Native OpenSSH transports. Constructors only connect when explicitly called.
//! SFTP operations are blocking: invoke them on a UI worker, not the UI thread.

mod args;
mod process;
mod sftp;
mod terminal;
mod tunnel;

pub use args::SshOptions;
pub use sftp::{RemoteEntry, SftpClient};
pub use terminal::{TerminalSession, TerminalViewport, ViewportCell};
pub use tunnel::Tunnel;
// Consumers can use the exact Screen/Cell/Color types used by this crate.
pub use vt100;
