//! Native OpenSSH, Serial, Telnet, RDP, and ZMODEM transports.
//! Constructors only connect when explicitly called.
//! SFTP and monitor operations are blocking: invoke them on a worker thread, not the UI thread.

mod args;
pub mod askpass;
pub mod jump_proxy;
pub mod monitor;
mod process;
pub mod protocols;
mod sftp;
mod terminal;
mod tunnel;
pub mod zmodem;

pub use args::SshOptions;
pub use askpass::{AskpassSecret, AskpassSession, PendingHostKeyPrompt};
pub use monitor::{
    LocalMonitorSampler, RemoteCounters, RemoteMonitorSampler, RemoteProcess, RemoteSignal,
    ResourceSample, kill_remote_process, parse_ps_output, parse_remote_resources,
    sample_remote_resources,
};
pub use protocols::{
    RdpCredentialFallbackReason, RdpSessionHandle, RdpStatus, SerialFlowControl, SerialParams,
    SerialParity, SerialSession, SerialStopBits, TelnetCodec, TelnetSession, launch_rdp_session,
    list_serial_ports,
};
pub use sftp::{
    RemoteEntry, SftpClient, SftpConfinementError, SftpReplaceSemantics, SftpWriteOutcome,
    validate_confined_file_path, validate_confined_remote_path,
};
pub use terminal::{TerminalSession, TerminalViewport, ViewportCell};
pub use tunnel::{Tunnel, TunnelBinding, TunnelManager, TunnelStatus};
pub use zmodem::{
    ZmodemDirection, ZmodemEncoding, ZmodemEngine, ZmodemEvent, ZmodemFrame, ZmodemFrameType,
    ZmodemStep,
};
// Consumers can use the exact Screen/Cell/Color types used by this crate.
pub use vt100;
