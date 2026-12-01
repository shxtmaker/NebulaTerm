//! Pure-Rust ZMODEM frame scanner, codec, and `sz`/`rz` transfer state machine.

use anyhow::{Context, Result, bail, ensure};
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

pub const ZPAD: u8 = b'*';
pub const ZDLE: u8 = 0x18;
pub const ZBIN: u8 = b'A';
pub const ZHEX: u8 = b'B';
pub const ZBIN32: u8 = b'C';

pub const ZCRCE: u8 = b'h';
pub const ZCRCG: u8 = b'i';
pub const ZCRCQ: u8 = b'j';
pub const ZCRCW: u8 = b'k';
pub const ZRUB0: u8 = b'l';
pub const ZRUB1: u8 = b'm';

// ZRINIT capability bits in flags[3] (ZF0)
const CANFDX: u8 = 0x01;
const CANOVIO: u8 = 0x02;
const CANFC32: u8 = 0x20;

const SEND_CHUNK_SIZE: usize = 1024;
const MAX_SUBPACKET_SIZE: usize = 16 * 1024;
const MAX_RENAME_ATTEMPTS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZmodemEncoding {
    Hex,
    Bin16,
    Bin32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZmodemFrameType {
    Zrqinit,
    Zrinit,
    Zsinit,
    Zack,
    Zfile,
    Zskip,
    Znak,
    Zabort,
    Zfin,
    Zrpos,
    Zdata,
    Zeof,
    Zferr,
    Zcrc,
    Zchallenge,
    Zcompl,
    Zcan,
    Zfreecnt,
    Zcommand,
    Unknown(u8),
}

impl ZmodemFrameType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Zrqinit,
            1 => Self::Zrinit,
            2 => Self::Zsinit,
            3 => Self::Zack,
            4 => Self::Zfile,
            5 => Self::Zskip,
            6 => Self::Znak,
            7 => Self::Zabort,
            8 => Self::Zfin,
            9 => Self::Zrpos,
            10 => Self::Zdata,
            11 => Self::Zeof,
            12 => Self::Zferr,
            13 => Self::Zcrc,
            14 => Self::Zchallenge,
            15 => Self::Zcompl,
            16 => Self::Zcan,
            17 => Self::Zfreecnt,
            18 => Self::Zcommand,
            other => Self::Unknown(other),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Zrqinit => 0,
            Self::Zrinit => 1,
            Self::Zsinit => 2,
            Self::Zack => 3,
            Self::Zfile => 4,
            Self::Zskip => 5,
            Self::Znak => 6,
            Self::Zabort => 7,
            Self::Zfin => 8,
            Self::Zrpos => 9,
            Self::Zdata => 10,
            Self::Zeof => 11,
            Self::Zferr => 12,
            Self::Zcrc => 13,
            Self::Zchallenge => 14,
            Self::Zcompl => 15,
            Self::Zcan => 16,
            Self::Zfreecnt => 17,
            Self::Zcommand => 18,
            Self::Unknown(v) => v,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZmodemFrame {
    pub frame_type: ZmodemFrameType,
    pub flags: [u8; 4],
    pub encoding: ZmodemEncoding,
}

impl ZmodemFrame {
    pub fn position(&self) -> u32 {
        u32::from_le_bytes(self.flags)
    }

    pub fn with_position(frame_type: ZmodemFrameType, pos: u32, encoding: ZmodemEncoding) -> Self {
        Self {
            frame_type,
            flags: pos.to_le_bytes(),
            encoding,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZmodemDirection {
    Send,
    Receive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZmodemEvent {
    OfferReceive,
    OfferSend,
    Started {
        direction: ZmodemDirection,
        filename: String,
        total_bytes: Option<u64>,
    },
    Progress {
        direction: ZmodemDirection,
        filename: String,
        transferred_bytes: u64,
        total_bytes: Option<u64>,
    },
    Completed {
        direction: ZmodemDirection,
        filename: String,
        transferred_bytes: u64,
    },
    Failed {
        direction: ZmodemDirection,
        error: String,
    },
    Cancelled,
}

#[derive(Debug, Default)]
pub struct ZmodemStep {
    pub passthrough: Vec<u8>,
    pub reply_bytes: Vec<u8>,
    pub events: Vec<ZmodemEvent>,
}

/// CCITT XMODEM CRC-16 (`poly = 0x1021`, `init = 0`).
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// IEEE 802.3 CRC-32 (`poly = 0xEDB88320`, `init = 0xFFFFFFFF`, final XOR `0xFFFFFFFF`).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn push_zdle_escaped(out: &mut Vec<u8>, byte: u8, last_sent: &mut u8) {
    let needs_escape = matches!(byte, ZDLE | 0x10 | 0x11 | 0x13 | 0x90 | 0x91 | 0x93)
        || (matches!(byte, b'@' | 0xC0) && matches!(*last_sent, 0x0D | 0x8D));
    if needs_escape {
        out.push(ZDLE);
        out.push(byte ^ 0x40);
        *last_sent = byte ^ 0x40;
    } else {
        out.push(byte);
        *last_sent = byte;
    }
}

pub fn encode_hex_header(frame_type: ZmodemFrameType, flags: [u8; 4]) -> Vec<u8> {
    let raw = [frame_type.to_u8(), flags[0], flags[1], flags[2], flags[3]];
    let crc = crc16_ccitt(&raw);
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&[ZPAD, ZPAD, ZDLE, ZHEX]);
    for &b in &raw {
        push_hex_byte(&mut out, b);
    }
    push_hex_byte(&mut out, (crc >> 8) as u8);
    push_hex_byte(&mut out, (crc & 0xFF) as u8);
    out.extend_from_slice(b"\r\n");
    if !matches!(frame_type, ZmodemFrameType::Zfin | ZmodemFrameType::Zack) {
        out.push(0x11); // XON
    }
    out
}

pub fn encode_bin16_header(frame_type: ZmodemFrameType, flags: [u8; 4]) -> Vec<u8> {
    let raw = [frame_type.to_u8(), flags[0], flags[1], flags[2], flags[3]];
    let crc = crc16_ccitt(&raw);
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&[ZPAD, ZDLE, ZBIN]);
    let mut last = 0u8;
    for &b in &raw {
        push_zdle_escaped(&mut out, b, &mut last);
    }
    push_zdle_escaped(&mut out, (crc >> 8) as u8, &mut last);
    push_zdle_escaped(&mut out, (crc & 0xFF) as u8, &mut last);
    out
}

pub fn encode_bin32_header(frame_type: ZmodemFrameType, flags: [u8; 4]) -> Vec<u8> {
    let raw = [frame_type.to_u8(), flags[0], flags[1], flags[2], flags[3]];
    let crc = crc32_ieee(&raw);
    let mut out = Vec::with_capacity(18);
    out.extend_from_slice(&[ZPAD, ZDLE, ZBIN32]);
    let mut last = 0u8;
    for &b in &raw {
        push_zdle_escaped(&mut out, b, &mut last);
    }
    for &b in &crc.to_le_bytes() {
        push_zdle_escaped(&mut out, b, &mut last);
    }
    out
}

pub fn encode_subpacket16(data: &[u8], frame_end: u8) -> Vec<u8> {
    let mut crc_input = Vec::with_capacity(data.len() + 1);
    crc_input.extend_from_slice(data);
    crc_input.push(frame_end);
    let crc = crc16_ccitt(&crc_input);

    let mut out = Vec::with_capacity(data.len() + 8);
    let mut last = 0u8;
    for &b in data {
        push_zdle_escaped(&mut out, b, &mut last);
    }
    out.push(ZDLE);
    out.push(frame_end);
    last = frame_end;
    push_zdle_escaped(&mut out, (crc >> 8) as u8, &mut last);
    push_zdle_escaped(&mut out, (crc & 0xFF) as u8, &mut last);
    out
}

pub fn encode_subpacket32(data: &[u8], frame_end: u8) -> Vec<u8> {
    let mut crc_input = Vec::with_capacity(data.len() + 1);
    crc_input.extend_from_slice(data);
    crc_input.push(frame_end);
    let crc = crc32_ieee(&crc_input);

    let mut out = Vec::with_capacity(data.len() + 10);
    let mut last = 0u8;
    for &b in data {
        push_zdle_escaped(&mut out, b, &mut last);
    }
    out.push(ZDLE);
    out.push(frame_end);
    last = frame_end;
    for &b in &crc.to_le_bytes() {
        push_zdle_escaped(&mut out, b, &mut last);
    }
    out
}

fn push_hex_byte(out: &mut Vec<u8>, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(HEX[(byte >> 4) as usize]);
    out.push(HEX[(byte & 0x0F) as usize]);
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, Clone)]
enum HeaderScanState {
    Idle,
    SawPad(usize),
    SawZdle,
    HexDigits(Vec<u8>),
    HexTrailer,
    Bin16 { bytes: Vec<u8>, escaped: bool },
    Bin32 { bytes: Vec<u8>, escaped: bool },
}

#[derive(Debug, Clone)]
enum SubpacketScanState {
    Data {
        buf: Vec<u8>,
        escaped: bool,
        use_crc32: bool,
    },
    Crc {
        payload: Vec<u8>,
        frame_end: u8,
        crc_bytes: Vec<u8>,
        expected_crc_len: usize,
        escaped: bool,
    },
}

#[derive(Debug)]
enum EngineState {
    Idle {
        pending_offer_send: bool,
        swallow_oo: usize,
    },
    ReceivingWaitHeader {
        download_dir: PathBuf,
        current_file: Option<ReceivingFile>,
        can_count: usize,
    },
    ReceivingSubpacket {
        download_dir: PathBuf,
        current_file: Option<ReceivingFile>,
        kind: ReceiveSubpacketKind,
        subpacket: SubpacketScanState,
        can_count: usize,
    },
    Sending {
        files: Vec<PathBuf>,
        index: usize,
        phase: SendPhase,
        use_crc32: bool,
    },
}

#[derive(Debug)]
enum ReceiveSubpacketKind {
    ZfileInfo,
    Zdata { use_crc32: bool },
}

#[derive(Debug)]
struct ReceivingFile {
    filename: String,
    temp_file: tempfile::NamedTempFile,
    total_bytes: Option<u64>,
    received_bytes: u64,
}

#[derive(Debug)]
enum SendPhase {
    Zrinit,
    Zrpos { filename: String, total_bytes: u64 },
    ZfinAck,
}

pub struct ZmodemEngine {
    header_scan: HeaderScanState,
    state: EngineState,
    auto_download_dir: Option<PathBuf>,
    queued_send_files: Vec<PathBuf>,
}

impl Default for ZmodemEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ZmodemEngine {
    pub fn new() -> Self {
        Self {
            header_scan: HeaderScanState::Idle,
            state: EngineState::Idle {
                pending_offer_send: false,
                swallow_oo: 0,
            },
            auto_download_dir: None,
            queued_send_files: Vec::new(),
        }
    }

    pub fn set_download_dir(&mut self, dir: Option<PathBuf>) {
        self.auto_download_dir = dir;
    }

    pub fn is_active(&self) -> bool {
        !matches!(self.state, EngineState::Idle { .. })
    }

    pub fn accept_receive(&mut self, download_dir: PathBuf) -> Result<Vec<u8>> {
        validate_safe_download_dir(&download_dir)?;
        self.header_scan = HeaderScanState::Idle;
        self.state = EngineState::ReceivingWaitHeader {
            download_dir,
            current_file: None,
            can_count: 0,
        };
        Ok(zrinit_header())
    }

    pub fn queue_send(&mut self, files: Vec<PathBuf>) -> Result<Vec<u8>> {
        ensure!(!files.is_empty(), "Select at least one local file to send");
        for path in &files {
            ensure!(
                path.is_file(),
                "ZMODEM send source is not a file: {}",
                path.display()
            );
        }
        let pending_send = matches!(
            self.state,
            EngineState::Idle {
                pending_offer_send: true,
                ..
            }
        );
        if pending_send {
            self.header_scan = HeaderScanState::Idle;
            self.state = EngineState::Sending {
                files,
                index: 0,
                phase: SendPhase::Zrinit,
                use_crc32: true,
            };
            return self.send_next_file();
        }
        self.queued_send_files = files;
        self.state = EngineState::Sending {
            files: std::mem::take(&mut self.queued_send_files),
            index: 0,
            phase: SendPhase::Zrinit,
            use_crc32: true,
        };
        Ok(encode_hex_header(ZmodemFrameType::Zrqinit, [0; 4]))
    }

    pub fn cancel(&mut self) -> Vec<u8> {
        self.reset_idle(0);
        // Standard 8x CAN followed by 8x BS abort sequence.
        let mut abort = vec![ZDLE; 8];
        abort.extend(std::iter::repeat_n(0x08u8, 8));
        abort
    }

    fn reset_idle(&mut self, swallow_oo: usize) {
        if swallow_oo == 0 {
            self.header_scan = HeaderScanState::Idle;
        }
        self.state = EngineState::Idle {
            pending_offer_send: false,
            swallow_oo,
        };
    }

    pub fn feed_input(&mut self, incoming: &[u8]) -> ZmodemStep {
        let mut step = ZmodemStep::default();
        for &byte in incoming {
            self.process_byte(byte, &mut step);
        }
        step
    }

    fn process_byte(&mut self, byte: u8, step: &mut ZmodemStep) {
        // Handle incoming subpacket payload when receiving ZFILE info or ZDATA chunks.
        if let EngineState::ReceivingSubpacket { .. } = &self.state {
            self.process_subpacket_byte(byte, step);
            return;
        }

        // Consume optional CR/LF/XON trailer after a hex header before passing through bytes.
        if matches!(self.header_scan, HeaderScanState::HexTrailer) {
            if matches!(byte, b'\r' | b'\n' | 0x8A | 0x11) {
                return;
            }
            self.header_scan = HeaderScanState::Idle;
        }

        // Swallow trailing "OO" after ZFIN.
        if let EngineState::Idle { swallow_oo, .. } = &mut self.state
            && *swallow_oo > 0
        {
            if byte == b'O' {
                *swallow_oo -= 1;
                return;
            }
            *swallow_oo = 0;
        }

        // Detect 5 consecutive CAN (0x18) abort during active transfer.
        if let EngineState::ReceivingWaitHeader { can_count, .. } = &mut self.state {
            if byte == ZDLE {
                *can_count += 1;
                if *can_count >= 5 {
                    self.reset_idle(0);
                    step.events.push(ZmodemEvent::Cancelled);
                    return;
                }
            } else {
                *can_count = 0;
            }
        }

        match self.advance_header_scanner(byte) {
            HeaderScanAction::Passthrough(buffered) => {
                if !self.is_active() {
                    step.passthrough.extend_from_slice(&buffered);
                }
            }
            HeaderScanAction::Pending => {}
            HeaderScanAction::Frame(frame) => {
                self.handle_frame(frame, step);
            }
            HeaderScanAction::BadCrc => {
                if self.is_active() {
                    step.reply_bytes
                        .extend_from_slice(&encode_hex_header(ZmodemFrameType::Znak, [0; 4]));
                }
            }
        }
    }

    fn handle_frame(&mut self, frame: ZmodemFrame, step: &mut ZmodemStep) {
        match &mut self.state {
            EngineState::Idle {
                pending_offer_send, ..
            } => match frame.frame_type {
                ZmodemFrameType::Zrqinit => {
                    step.events.push(ZmodemEvent::OfferReceive);
                    if let Some(dir) = self.auto_download_dir.clone() {
                        match validate_safe_download_dir(&dir) {
                            Ok(()) => {
                                self.state = EngineState::ReceivingWaitHeader {
                                    download_dir: dir,
                                    current_file: None,
                                    can_count: 0,
                                };
                                step.reply_bytes.extend_from_slice(&zrinit_header());
                            }
                            Err(err) => {
                                step.events.push(ZmodemEvent::Failed {
                                    direction: ZmodemDirection::Receive,
                                    error: err.to_string(),
                                });
                            }
                        }
                    }
                }
                ZmodemFrameType::Zrinit => {
                    step.events.push(ZmodemEvent::OfferSend);
                    if !self.queued_send_files.is_empty() {
                        let files = std::mem::take(&mut self.queued_send_files);
                        let use_crc32 = (frame.flags[3] & CANFC32) != 0;
                        self.state = EngineState::Sending {
                            files,
                            index: 0,
                            phase: SendPhase::Zrinit,
                            use_crc32,
                        };
                        if let Ok(bytes) = self.send_next_file() {
                            step.reply_bytes.extend_from_slice(&bytes);
                        }
                    } else {
                        *pending_offer_send = true;
                    }
                }
                _ => {}
            },
            EngineState::ReceivingWaitHeader {
                download_dir,
                current_file,
                ..
            } => match frame.frame_type {
                ZmodemFrameType::Zrqinit => {
                    step.reply_bytes.extend_from_slice(&zrinit_header());
                }
                ZmodemFrameType::Zsinit => {
                    step.reply_bytes
                        .extend_from_slice(&encode_hex_header(ZmodemFrameType::Zack, [0; 4]));
                }
                ZmodemFrameType::Zfile => {
                    let dir = download_dir.clone();
                    // 丢弃任何未完成的旧临时文件，确保其 `.part` 被立即清理。
                    let _ = current_file.take();
                    self.state = EngineState::ReceivingSubpacket {
                        download_dir: dir,
                        current_file: None,
                        kind: ReceiveSubpacketKind::ZfileInfo,
                        subpacket: SubpacketScanState::Data {
                            buf: Vec::new(),
                            escaped: false,
                            use_crc32: frame.encoding == ZmodemEncoding::Bin32,
                        },
                        can_count: 0,
                    };
                }
                ZmodemFrameType::Zdata => {
                    let Some(active_file) = current_file.as_ref() else {
                        step.reply_bytes
                            .extend_from_slice(&encode_hex_header(ZmodemFrameType::Zskip, [0; 4]));
                        return;
                    };
                    let pos = frame.position();
                    let expected = active_file.received_bytes as u32;
                    if pos != expected {
                        step.reply_bytes.extend_from_slice(&encode_hex_header(
                            ZmodemFrameType::Zrpos,
                            expected.to_le_bytes(),
                        ));
                        return;
                    }
                    let dir = download_dir.clone();
                    let cur = current_file.take();
                    self.state = EngineState::ReceivingSubpacket {
                        download_dir: dir,
                        current_file: cur,
                        kind: ReceiveSubpacketKind::Zdata {
                            use_crc32: frame.encoding == ZmodemEncoding::Bin32,
                        },
                        subpacket: SubpacketScanState::Data {
                            buf: Vec::new(),
                            escaped: false,
                            use_crc32: frame.encoding == ZmodemEncoding::Bin32,
                        },
                        can_count: 0,
                    };
                }
                ZmodemFrameType::Zeof => {
                    let dir = download_dir.clone();
                    if let Some(recv) = current_file.take() {
                        let eof_pos = frame.position();
                        let expected_pos = recv.received_bytes as u32;
                        if eof_pos != expected_pos {
                            // 偏移量不匹配时丢弃临时文件，绝不将残缺数据落盘。
                            step.events.push(ZmodemEvent::Failed {
                                direction: ZmodemDirection::Receive,
                                error: format!(
                                    "ZMODEM EOF offset mismatch for {}: expected {}, got {}",
                                    recv.filename, expected_pos, eof_pos
                                ),
                            });
                            step.reply_bytes.extend_from_slice(&encode_hex_header(
                                ZmodemFrameType::Znak,
                                [0; 4],
                            ));
                            return;
                        }
                        match commit_receive_target(&dir, recv) {
                            Ok((saved_filename, transferred_bytes)) => {
                                step.events.push(ZmodemEvent::Completed {
                                    direction: ZmodemDirection::Receive,
                                    filename: saved_filename,
                                    transferred_bytes,
                                });
                            }
                            Err(err) => {
                                step.events.push(ZmodemEvent::Failed {
                                    direction: ZmodemDirection::Receive,
                                    error: err.to_string(),
                                });
                                step.reply_bytes.extend_from_slice(&encode_hex_header(
                                    ZmodemFrameType::Zskip,
                                    [0; 4],
                                ));
                                return;
                            }
                        }
                    }
                    step.reply_bytes.extend_from_slice(&zrinit_header());
                }
                ZmodemFrameType::Zfin => {
                    step.reply_bytes
                        .extend_from_slice(&encode_hex_header(ZmodemFrameType::Zfin, [0; 4]));
                    self.reset_idle(2);
                }
                ZmodemFrameType::Zcan | ZmodemFrameType::Zabort => {
                    self.reset_idle(0);
                    step.events.push(ZmodemEvent::Cancelled);
                }
                _ => {}
            },
            EngineState::Sending {
                files,
                index,
                phase,
                use_crc32,
            } => match frame.frame_type {
                ZmodemFrameType::Zrinit => {
                    *use_crc32 = (frame.flags[3] & CANFC32) != 0;
                    if matches!(phase, SendPhase::Zrinit)
                        && let Ok(bytes) = self.send_next_file()
                    {
                        step.reply_bytes.extend_from_slice(&bytes);
                    }
                }
                ZmodemFrameType::Zrpos => {
                    let offset = u64::from(frame.position());
                    if let SendPhase::Zrpos {
                        filename,
                        total_bytes,
                    } = phase
                    {
                        let filename = filename.clone();
                        let total_bytes = *total_bytes;
                        let path = files[*index].clone();
                        let crc32 = *use_crc32;
                        match build_file_data_frames(&path, offset, total_bytes, crc32) {
                            Ok(bytes) => {
                                step.reply_bytes.extend_from_slice(&bytes);
                                step.events.push(ZmodemEvent::Progress {
                                    direction: ZmodemDirection::Send,
                                    filename: filename.clone(),
                                    transferred_bytes: total_bytes,
                                    total_bytes: Some(total_bytes),
                                });
                                step.events.push(ZmodemEvent::Completed {
                                    direction: ZmodemDirection::Send,
                                    filename,
                                    transferred_bytes: total_bytes,
                                });
                                *index += 1;
                                *phase = SendPhase::Zrinit;
                            }
                            Err(err) => {
                                step.events.push(ZmodemEvent::Failed {
                                    direction: ZmodemDirection::Send,
                                    error: err.to_string(),
                                });
                                step.reply_bytes.extend_from_slice(&self.cancel());
                            }
                        }
                    }
                }
                ZmodemFrameType::Zskip => {
                    *index += 1;
                    *phase = SendPhase::Zrinit;
                    if let Ok(bytes) = self.send_next_file() {
                        step.reply_bytes.extend_from_slice(&bytes);
                    }
                }
                ZmodemFrameType::Zfin => {
                    if matches!(phase, SendPhase::ZfinAck) {
                        step.reply_bytes.extend_from_slice(b"OO");
                        self.reset_idle(0);
                    }
                }
                ZmodemFrameType::Zcan | ZmodemFrameType::Zabort => {
                    self.reset_idle(0);
                    step.events.push(ZmodemEvent::Cancelled);
                }
                _ => {}
            },
            EngineState::ReceivingSubpacket { .. } => {}
        }
    }

    fn send_next_file(&mut self) -> Result<Vec<u8>> {
        let EngineState::Sending {
            files,
            index,
            phase,
            use_crc32,
        } = &mut self.state
        else {
            return Ok(Vec::new());
        };
        if *index >= files.len() {
            *phase = SendPhase::ZfinAck;
            return Ok(encode_hex_header(ZmodemFrameType::Zfin, [0; 4]));
        }
        let path = &files[*index];
        let meta = std::fs::metadata(path).context("Stat local ZMODEM file")?;
        let total_bytes = meta.len();
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .context("Local file name must be valid UTF-8")?
            .to_owned();

        let mut info = Vec::new();
        info.extend_from_slice(filename.as_bytes());
        info.push(0);
        info.extend_from_slice(format!("{total_bytes} 0 0 0 1 {total_bytes}").as_bytes());
        info.push(0);

        let out = if *use_crc32 {
            let mut pkt = encode_bin32_header(ZmodemFrameType::Zfile, [0; 4]);
            pkt.extend_from_slice(&encode_subpacket32(&info, ZCRCW));
            pkt
        } else {
            let mut pkt = encode_bin16_header(ZmodemFrameType::Zfile, [0; 4]);
            pkt.extend_from_slice(&encode_subpacket16(&info, ZCRCW));
            pkt
        };
        *phase = SendPhase::Zrpos {
            filename,
            total_bytes,
        };
        Ok(out)
    }

    fn process_subpacket_byte(&mut self, byte: u8, step: &mut ZmodemStep) {
        let EngineState::ReceivingSubpacket {
            download_dir,
            current_file,
            kind,
            subpacket,
            can_count,
        } = &mut self.state
        else {
            return;
        };

        if byte == ZDLE {
            *can_count += 1;
            if *can_count >= 5 {
                self.reset_idle(0);
                step.events.push(ZmodemEvent::Cancelled);
                return;
            }
        } else {
            *can_count = 0;
        }

        let result = match subpacket {
            SubpacketScanState::Data {
                buf,
                escaped,
                use_crc32,
            } => {
                if *escaped {
                    if byte == ZDLE {
                        return;
                    }
                    *escaped = false;
                    match byte {
                        ZCRCE | ZCRCG | ZCRCQ | ZCRCW => {
                            let payload = std::mem::take(buf);
                            let expected_crc_len = if *use_crc32 { 4 } else { 2 };
                            *subpacket = SubpacketScanState::Crc {
                                payload,
                                frame_end: byte,
                                crc_bytes: Vec::with_capacity(expected_crc_len),
                                expected_crc_len,
                                escaped: false,
                            };
                            return;
                        }
                        ZRUB0 => buf.push(0x7F),
                        ZRUB1 => buf.push(0xFF),
                        other => buf.push(other ^ 0x40),
                    }
                } else if byte == ZDLE {
                    *escaped = true;
                } else {
                    buf.push(byte);
                }
                if buf.len() > MAX_SUBPACKET_SIZE {
                    Err("ZMODEM subpacket exceeded maximum size".to_owned())
                } else {
                    return;
                }
            }
            SubpacketScanState::Crc {
                payload,
                frame_end,
                crc_bytes,
                expected_crc_len,
                escaped,
            } => {
                if *escaped {
                    if byte == ZDLE {
                        return;
                    }
                    *escaped = false;
                    let decoded = match byte {
                        ZRUB0 => 0x7F,
                        ZRUB1 => 0xFF,
                        other => other ^ 0x40,
                    };
                    crc_bytes.push(decoded);
                } else if byte == ZDLE {
                    *escaped = true;
                    return;
                } else {
                    crc_bytes.push(byte);
                }
                if crc_bytes.len() < *expected_crc_len {
                    return;
                }
                let mut check = Vec::with_capacity(payload.len() + 1);
                check.extend_from_slice(payload);
                check.push(*frame_end);
                let crc_ok = if *expected_crc_len == 4 {
                    let expected = u32::from_le_bytes([
                        crc_bytes[0],
                        crc_bytes[1],
                        crc_bytes[2],
                        crc_bytes[3],
                    ]);
                    crc32_ieee(&check) == expected
                } else {
                    let expected = u16::from_be_bytes([crc_bytes[0], crc_bytes[1]]);
                    crc16_ccitt(&check) == expected
                };
                if !crc_ok {
                    Err("CRC mismatch in ZMODEM subpacket".to_owned())
                } else {
                    Ok((std::mem::take(payload), *frame_end))
                }
            }
        };

        match result {
            Err(error) => {
                step.events.push(ZmodemEvent::Failed {
                    direction: ZmodemDirection::Receive,
                    error,
                });
                let dir = download_dir.clone();
                // CRC 失败或子包超限时立即丢弃当前临时文件，自动清理 `.part` 且阻止后续 ZEOF 落盘。
                let _ = current_file.take();
                self.state = EngineState::ReceivingWaitHeader {
                    download_dir: dir,
                    current_file: None,
                    can_count: 0,
                };
                step.reply_bytes
                    .extend_from_slice(&encode_hex_header(ZmodemFrameType::Znak, [0; 4]));
            }
            Ok((payload, frame_end)) => match kind {
                ReceiveSubpacketKind::ZfileInfo => {
                    let dir = download_dir.clone();
                    match open_receive_target(&dir, &payload) {
                        Ok(recv) => {
                            step.events.push(ZmodemEvent::Started {
                                direction: ZmodemDirection::Receive,
                                filename: recv.filename.clone(),
                                total_bytes: recv.total_bytes,
                            });
                            step.reply_bytes.extend_from_slice(&encode_hex_header(
                                ZmodemFrameType::Zrpos,
                                0u32.to_le_bytes(),
                            ));
                            self.state = EngineState::ReceivingWaitHeader {
                                download_dir: dir,
                                current_file: Some(recv),
                                can_count: 0,
                            };
                        }
                        Err(err) => {
                            step.events.push(ZmodemEvent::Failed {
                                direction: ZmodemDirection::Receive,
                                error: err.to_string(),
                            });
                            step.reply_bytes.extend_from_slice(&encode_hex_header(
                                ZmodemFrameType::Zskip,
                                [0; 4],
                            ));
                            self.state = EngineState::ReceivingWaitHeader {
                                download_dir: dir,
                                current_file: None,
                                can_count: 0,
                            };
                        }
                    }
                }
                ReceiveSubpacketKind::Zdata { use_crc32 } => {
                    let use_crc32 = *use_crc32;
                    let dir = download_dir.clone();
                    if let Some(recv) = current_file.as_mut() {
                        if let Err(err) = recv.temp_file.as_file_mut().write_all(&payload) {
                            step.events.push(ZmodemEvent::Failed {
                                direction: ZmodemDirection::Receive,
                                error: err.to_string(),
                            });
                            self.reset_idle(0);
                            return;
                        }
                        recv.received_bytes += payload.len() as u64;
                        step.events.push(ZmodemEvent::Progress {
                            direction: ZmodemDirection::Receive,
                            filename: recv.filename.clone(),
                            transferred_bytes: recv.received_bytes,
                            total_bytes: recv.total_bytes,
                        });
                        if matches!(frame_end, ZCRCQ | ZCRCW) {
                            let pos = (recv.received_bytes as u32).to_le_bytes();
                            step.reply_bytes
                                .extend_from_slice(&encode_hex_header(ZmodemFrameType::Zack, pos));
                        }
                    }
                    if matches!(frame_end, ZCRCE | ZCRCW) {
                        let cur = current_file.take();
                        self.state = EngineState::ReceivingWaitHeader {
                            download_dir: dir,
                            current_file: cur,
                            can_count: 0,
                        };
                    } else {
                        *subpacket = SubpacketScanState::Data {
                            buf: Vec::new(),
                            escaped: false,
                            use_crc32,
                        };
                    }
                }
            },
        }
    }

    fn advance_header_scanner(&mut self, byte: u8) -> HeaderScanAction {
        match &mut self.header_scan {
            HeaderScanState::Idle => {
                if byte == ZPAD {
                    self.header_scan = HeaderScanState::SawPad(1);
                    HeaderScanAction::Pending
                } else {
                    HeaderScanAction::Passthrough(vec![byte])
                }
            }
            HeaderScanState::SawPad(count) => {
                if byte == ZPAD {
                    *count += 1;
                    HeaderScanAction::Pending
                } else if byte == ZDLE {
                    self.header_scan = HeaderScanState::SawZdle;
                    HeaderScanAction::Pending
                } else {
                    let mut out = vec![ZPAD; *count];
                    out.push(byte);
                    self.header_scan = HeaderScanState::Idle;
                    HeaderScanAction::Passthrough(out)
                }
            }
            HeaderScanState::SawZdle => match byte {
                ZHEX => {
                    self.header_scan = HeaderScanState::HexDigits(Vec::with_capacity(14));
                    HeaderScanAction::Pending
                }
                ZBIN => {
                    self.header_scan = HeaderScanState::Bin16 {
                        bytes: Vec::with_capacity(7),
                        escaped: false,
                    };
                    HeaderScanAction::Pending
                }
                ZBIN32 => {
                    self.header_scan = HeaderScanState::Bin32 {
                        bytes: Vec::with_capacity(9),
                        escaped: false,
                    };
                    HeaderScanAction::Pending
                }
                _ => {
                    self.header_scan = HeaderScanState::Idle;
                    HeaderScanAction::Passthrough(vec![ZPAD, ZDLE, byte])
                }
            },
            HeaderScanState::HexDigits(digits) => {
                if let Some(n) = hex_nibble(byte) {
                    digits.push(n);
                    if digits.len() == 14 {
                        let mut raw = [0u8; 7];
                        for i in 0..7 {
                            raw[i] = (digits[i * 2] << 4) | digits[i * 2 + 1];
                        }
                        self.header_scan = HeaderScanState::HexTrailer;
                        let crc = u16::from_be_bytes([raw[5], raw[6]]);
                        if crc16_ccitt(&raw[..5]) == crc {
                            HeaderScanAction::Frame(ZmodemFrame {
                                frame_type: ZmodemFrameType::from_u8(raw[0]),
                                flags: [raw[1], raw[2], raw[3], raw[4]],
                                encoding: ZmodemEncoding::Hex,
                            })
                        } else {
                            HeaderScanAction::BadCrc
                        }
                    } else {
                        HeaderScanAction::Pending
                    }
                } else {
                    self.header_scan = HeaderScanState::Idle;
                    HeaderScanAction::Passthrough(vec![byte])
                }
            }
            HeaderScanState::HexTrailer => {
                self.header_scan = HeaderScanState::Idle;
                HeaderScanAction::Pending
            }
            HeaderScanState::Bin16 { bytes, escaped } => {
                if *escaped {
                    *escaped = false;
                    let decoded = match byte {
                        ZRUB0 => 0x7F,
                        ZRUB1 => 0xFF,
                        other => other ^ 0x40,
                    };
                    bytes.push(decoded);
                } else if byte == ZDLE {
                    *escaped = true;
                    return HeaderScanAction::Pending;
                } else {
                    bytes.push(byte);
                }
                if bytes.len() == 7 {
                    let crc = u16::from_be_bytes([bytes[5], bytes[6]]);
                    let frame = if crc16_ccitt(&bytes[..5]) == crc {
                        HeaderScanAction::Frame(ZmodemFrame {
                            frame_type: ZmodemFrameType::from_u8(bytes[0]),
                            flags: [bytes[1], bytes[2], bytes[3], bytes[4]],
                            encoding: ZmodemEncoding::Bin16,
                        })
                    } else {
                        HeaderScanAction::BadCrc
                    };
                    self.header_scan = HeaderScanState::Idle;
                    frame
                } else {
                    HeaderScanAction::Pending
                }
            }
            HeaderScanState::Bin32 { bytes, escaped } => {
                if *escaped {
                    *escaped = false;
                    let decoded = match byte {
                        ZRUB0 => 0x7F,
                        ZRUB1 => 0xFF,
                        other => other ^ 0x40,
                    };
                    bytes.push(decoded);
                } else if byte == ZDLE {
                    *escaped = true;
                    return HeaderScanAction::Pending;
                } else {
                    bytes.push(byte);
                }
                if bytes.len() == 9 {
                    let crc = u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
                    let frame = if crc32_ieee(&bytes[..5]) == crc {
                        HeaderScanAction::Frame(ZmodemFrame {
                            frame_type: ZmodemFrameType::from_u8(bytes[0]),
                            flags: [bytes[1], bytes[2], bytes[3], bytes[4]],
                            encoding: ZmodemEncoding::Bin32,
                        })
                    } else {
                        HeaderScanAction::BadCrc
                    };
                    self.header_scan = HeaderScanState::Idle;
                    frame
                } else {
                    HeaderScanAction::Pending
                }
            }
        }
    }
}

enum HeaderScanAction {
    Pending,
    Passthrough(Vec<u8>),
    Frame(ZmodemFrame),
    BadCrc,
}

fn zrinit_header() -> Vec<u8> {
    encode_hex_header(
        ZmodemFrameType::Zrinit,
        [0, 0, 0, CANFDX | CANOVIO | CANFC32],
    )
}

fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn validate_safe_download_dir(download_dir: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(download_dir).with_context(|| {
        format!(
            "ZMODEM download directory does not exist: {}",
            download_dir.display()
        )
    })?;
    ensure!(
        !is_symlink_or_reparse_point(&meta),
        "ZMODEM download directory must not be a symlink or reparse point: {}",
        download_dir.display()
    );
    ensure!(
        meta.is_dir(),
        "ZMODEM download path is not a directory: {}",
        download_dir.display()
    );
    Ok(())
}

fn ensure_target_not_symlink(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !is_symlink_or_reparse_point(&meta),
                "Refusing ZMODEM receive: target path is a symlink or reparse point: {}",
                path.display()
            );
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("Inspect ZMODEM target metadata {}", path.display()))
        }
    }
}

fn numbered_candidate_name(filename: &str, index: usize) -> String {
    if index == 0 {
        return filename.to_owned();
    }
    let path = Path::new(filename);
    match (
        path.file_stem().and_then(|s| s.to_str()),
        path.extension().and_then(|s| s.to_str()),
    ) {
        (Some(stem), Some(ext)) if !ext.is_empty() => format!("{stem} ({index}).{ext}"),
        _ => format!("{filename} ({index})"),
    }
}

fn sanitize_receive_filename(raw: &str) -> Result<String> {
    let normalized = raw.replace('\\', "/");
    let base = Path::new(&normalized)
        .file_name()
        .and_then(|s| s.to_str())
        .context("Missing ZMODEM filename")?
        .trim();
    ensure!(
        !base.is_empty() && base != "." && base != ".." && !base.chars().any(char::is_control),
        "Unsafe ZMODEM filename"
    );
    #[cfg(windows)]
    ensure!(!base.contains(':'), "Unsafe ZMODEM filename");
    let mut components = Path::new(base).components();
    ensure!(
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none(),
        "Unsafe ZMODEM filename"
    );
    Ok(base.to_owned())
}

fn open_receive_target(download_dir: &Path, zfile_payload: &[u8]) -> Result<ReceivingFile> {
    validate_safe_download_dir(download_dir)?;
    let nul_pos = zfile_payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(zfile_payload.len());
    let raw_name = std::str::from_utf8(&zfile_payload[..nul_pos])
        .context("ZMODEM filename is not valid UTF-8")?;
    let filename = sanitize_receive_filename(raw_name)?;
    let total_bytes = zfile_payload
        .get(nul_pos + 1..)
        .and_then(|rest| {
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            std::str::from_utf8(&rest[..end]).ok()
        })
        .and_then(|meta| meta.split_whitespace().next())
        .and_then(|size_str| size_str.parse::<u64>().ok());

    ensure_target_not_symlink(&download_dir.join(&filename))?;

    let temp_file = tempfile::Builder::new()
        .prefix(".nebulaterm-zmodem-")
        .suffix(".part")
        .rand_bytes(12)
        .tempfile_in(download_dir)
        .with_context(|| {
            format!(
                "Create ZMODEM temporary receive file in {}",
                download_dir.display()
            )
        })?;

    Ok(ReceivingFile {
        filename,
        temp_file,
        total_bytes,
        received_bytes: 0,
    })
}

fn commit_receive_target(download_dir: &Path, mut recv: ReceivingFile) -> Result<(String, u64)> {
    validate_safe_download_dir(download_dir)?;
    recv.temp_file
        .as_file_mut()
        .flush()
        .context("Flush ZMODEM temporary receive file")?;
    recv.temp_file
        .as_file()
        .sync_data()
        .context("Sync ZMODEM temporary receive file")?;
    ensure_target_not_symlink(&download_dir.join(&recv.filename))?;

    let mut temp_file = recv.temp_file;
    for index in 0..=MAX_RENAME_ATTEMPTS {
        let candidate_name = numbered_candidate_name(&recv.filename, index);
        let candidate_path = download_dir.join(&candidate_name);
        match std::fs::symlink_metadata(&candidate_path) {
            Ok(meta) => {
                if index == 0 && is_symlink_or_reparse_point(&meta) {
                    bail!(
                        "Refusing ZMODEM commit: target path is a symlink or reparse point: {}",
                        candidate_path.display()
                    );
                }
                continue;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Inspect ZMODEM commit candidate {}",
                        candidate_path.display()
                    )
                });
            }
        }
        match temp_file.persist_noclobber(&candidate_path) {
            Ok(_persisted) => return Ok((candidate_name, recv.received_bytes)),
            Err(persist_err) if persist_err.error.kind() == ErrorKind::AlreadyExists => {
                temp_file = persist_err.file;
                continue;
            }
            Err(persist_err) => {
                return Err(persist_err.error).with_context(|| {
                    format!("Commit ZMODEM received file {}", candidate_path.display())
                });
            }
        }
    }

    bail!(
        "Unable to allocate unique ZMODEM filename for {} after {} attempts",
        recv.filename,
        MAX_RENAME_ATTEMPTS
    )
}

fn build_file_data_frames(
    path: &Path,
    offset: u64,
    total_bytes: u64,
    use_crc32: bool,
) -> Result<Vec<u8>> {
    let mut file = File::open(path).with_context(|| format!("Open {}", path.display()))?;
    file.seek(SeekFrom::Start(offset))?;
    let mut out = if use_crc32 {
        encode_bin32_header(ZmodemFrameType::Zdata, (offset as u32).to_le_bytes())
    } else {
        encode_bin16_header(ZmodemFrameType::Zdata, (offset as u32).to_le_bytes())
    };
    let mut buf = vec![0u8; SEND_CHUNK_SIZE];
    let mut sent = offset;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            if sent == offset {
                let pkt = if use_crc32 {
                    encode_subpacket32(&[], ZCRCE)
                } else {
                    encode_subpacket16(&[], ZCRCE)
                };
                out.extend_from_slice(&pkt);
            }
            break;
        }
        sent += n as u64;
        let is_last = sent >= total_bytes;
        let frame_end = if is_last { ZCRCE } else { ZCRCG };
        let pkt = if use_crc32 {
            encode_subpacket32(&buf[..n], frame_end)
        } else {
            encode_subpacket16(&buf[..n], frame_end)
        };
        out.extend_from_slice(&pkt);
        if is_last {
            break;
        }
    }
    let eof_hdr = encode_hex_header(ZmodemFrameType::Zeof, (sent as u32).to_le_bytes());
    out.extend_from_slice(&eof_hdr);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_and_hex_header_match_standard_zrinit() {
        let zrinit = zrinit_header();
        assert!(zrinit.starts_with(b"**\x18B0100000023be50"));
        let zrqinit = encode_hex_header(ZmodemFrameType::Zrqinit, [0; 4]);
        assert!(zrqinit.starts_with(b"**\x18B00000000000000"));
    }

    #[test]
    fn bin16_and_bin32_headers_roundtrip_with_zdle_escapes() {
        for encoding in [
            ZmodemEncoding::Hex,
            ZmodemEncoding::Bin16,
            ZmodemEncoding::Bin32,
        ] {
            let flags = [0x18, 0x11, 0x13, 0xFF];
            let wire = match encoding {
                ZmodemEncoding::Hex => encode_hex_header(ZmodemFrameType::Zrpos, flags),
                ZmodemEncoding::Bin16 => encode_bin16_header(ZmodemFrameType::Zrpos, flags),
                ZmodemEncoding::Bin32 => encode_bin32_header(ZmodemFrameType::Zrpos, flags),
            };
            let mut engine = ZmodemEngine::new();
            let mut parsed = None;
            for &b in &wire {
                if let HeaderScanAction::Frame(f) = engine.advance_header_scanner(b) {
                    parsed = Some(f);
                    break;
                }
            }
            let frame = parsed.expect("frame decoded");
            assert_eq!(frame.frame_type, ZmodemFrameType::Zrpos);
            assert_eq!(frame.flags, flags);
            assert_eq!(frame.encoding, encoding);
        }
    }

    #[test]
    fn filename_sanitization_blocks_path_traversal() {
        assert_eq!(
            sanitize_receive_filename("../../etc/passwd").unwrap(),
            "passwd"
        );
        assert_eq!(
            sanitize_receive_filename("C:\\Users\\test\\report.txt").unwrap(),
            "report.txt"
        );
        assert!(sanitize_receive_filename("..").is_err());
        assert!(sanitize_receive_filename("").is_err());
    }

    #[test]
    fn full_send_receive_loopback_transfers_binary_data_accurately() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let src_file = src_dir.path().join("payload.bin");
        // Include ZDLE (0x18), XON (0x11), XOFF (0x13), 0xFF, 0x00, CR+@ across > 1KB chunks.
        let mut payload = Vec::new();
        for i in 0..2500 {
            payload.push((i % 256) as u8);
            if i % 50 == 0 {
                payload.extend_from_slice(&[0x18, 0x11, 0x13, 0x0D, b'@', 0xFF, 0x00]);
            }
        }
        std::fs::write(&src_file, &payload).unwrap();

        let mut sender = ZmodemEngine::new();
        let mut receiver = ZmodemEngine::new();
        receiver.set_download_dir(Some(dst_dir.path().to_path_buf()));

        let mut to_receiver = sender.queue_send(vec![src_file]).unwrap();
        let mut all_sender_events = Vec::new();
        let mut all_receiver_events = Vec::new();

        for _ in 0..16 {
            if to_receiver.is_empty() {
                break;
            }
            // Feed in small unaligned chunks to exercise streaming boundary handling.
            let mut to_sender = Vec::new();
            for chunk in to_receiver.chunks(17) {
                let step = receiver.feed_input(chunk);
                assert!(step.passthrough.is_empty());
                to_sender.extend_from_slice(&step.reply_bytes);
                all_receiver_events.extend(step.events);
            }
            to_receiver.clear();
            for chunk in to_sender.chunks(19) {
                let step = sender.feed_input(chunk);
                to_receiver.extend_from_slice(&step.reply_bytes);
                all_sender_events.extend(step.events);
            }
        }

        assert!(!sender.is_active());
        assert!(!receiver.is_active());
        let received = std::fs::read(dst_dir.path().join("payload.bin")).unwrap();
        assert_eq!(received, payload);
        assert!(all_receiver_events.iter().any(|e| matches!(
            e,
            ZmodemEvent::Completed {
                direction: ZmodemDirection::Receive,
                filename,
                ..
            } if filename == "payload.bin"
        )));
        assert!(all_sender_events.iter().any(|e| matches!(
            e,
            ZmodemEvent::Completed {
                direction: ZmodemDirection::Send,
                filename,
                ..
            } if filename == "payload.bin"
        )));
    }

    fn build_zfile_packet(filename: &str, size: u64, use_crc32: bool) -> Vec<u8> {
        let mut info = Vec::new();
        info.extend_from_slice(filename.as_bytes());
        info.push(0);
        info.extend_from_slice(format!("{size} 0 0 0 1 {size}").as_bytes());
        info.push(0);
        if use_crc32 {
            let mut pkt = encode_bin32_header(ZmodemFrameType::Zfile, [0; 4]);
            pkt.extend_from_slice(&encode_subpacket32(&info, ZCRCW));
            pkt
        } else {
            let mut pkt = encode_bin16_header(ZmodemFrameType::Zfile, [0; 4]);
            pkt.extend_from_slice(&encode_subpacket16(&info, ZCRCW));
            pkt
        }
    }

    fn list_part_files(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("part"))
            .collect()
    }

    fn run_loopback_transfer(src_file: PathBuf, dst_dir: &Path) -> Vec<ZmodemEvent> {
        let mut sender = ZmodemEngine::new();
        let mut receiver = ZmodemEngine::new();

        let zrqinit = sender.queue_send(vec![src_file]).unwrap();
        let offer_step = receiver.feed_input(&zrqinit);
        assert!(offer_step.events.contains(&ZmodemEvent::OfferReceive));
        assert!(offer_step.reply_bytes.is_empty());

        let zrinit = receiver.accept_receive(dst_dir.to_path_buf()).unwrap();
        let mut to_receiver = sender.feed_input(&zrinit).reply_bytes;
        let mut all_receiver_events = Vec::new();

        for _ in 0..16 {
            if to_receiver.is_empty() {
                break;
            }
            let mut to_sender = Vec::new();
            for chunk in to_receiver.chunks(23) {
                let step = receiver.feed_input(chunk);
                to_sender.extend_from_slice(&step.reply_bytes);
                all_receiver_events.extend(step.events);
            }
            to_receiver.clear();
            for chunk in to_sender.chunks(19) {
                let step = sender.feed_input(chunk);
                to_receiver.extend_from_slice(&step.reply_bytes);
            }
        }
        all_receiver_events
    }

    #[test]
    fn zrqinit_without_confirmation_offers_receive_and_does_not_reply_zrinit() {
        let mut receiver = ZmodemEngine::new();
        let zrqinit = encode_hex_header(ZmodemFrameType::Zrqinit, [0; 4]);
        let step = receiver.feed_input(&zrqinit);
        assert_eq!(step.events, vec![ZmodemEvent::OfferReceive]);
        assert!(step.reply_bytes.is_empty());
        assert!(!receiver.is_active());
    }

    #[test]
    fn cancel_after_zfile_metadata_preserves_existing_file_and_cleans_part() {
        let dst_dir = tempfile::tempdir().unwrap();
        let existing = dst_dir.path().join("foo.txt");
        let original = b"ORIGINAL-CONTENT-MUST-NOT-BE-TRUNCATED";
        std::fs::write(&existing, original).unwrap();

        let mut receiver = ZmodemEngine::new();
        let _ = receiver
            .accept_receive(dst_dir.path().to_path_buf())
            .unwrap();
        let zfile = build_zfile_packet("foo.txt", 128, true);
        let step = receiver.feed_input(&zfile);
        assert!(
            step.events
                .iter()
                .any(|e| matches!(e, ZmodemEvent::Started { .. }))
        );

        // Cancel right after ZFILE metadata before any body bytes arrive.
        let _ = receiver.cancel();

        assert_eq!(std::fs::read(&existing).unwrap(), original);
        assert!(list_part_files(dst_dir.path()).is_empty());
    }

    #[test]
    fn cancel_mid_data_transfer_and_drop_preserve_existing_file_and_clean_part() {
        let dst_dir = tempfile::tempdir().unwrap();
        let existing = dst_dir.path().join("foo.txt");
        let original = b"EXISTING-PROTECTED-PAYLOAD";
        std::fs::write(&existing, original).unwrap();

        // Case 1: Remote sends 5x CAN mid-subpacket body.
        {
            let mut receiver = ZmodemEngine::new();
            let _ = receiver
                .accept_receive(dst_dir.path().to_path_buf())
                .unwrap();
            let mut wire = build_zfile_packet("foo.txt", 64, true);
            wire.extend_from_slice(&encode_bin32_header(
                ZmodemFrameType::Zdata,
                0u32.to_le_bytes(),
            ));
            wire.extend_from_slice(&encode_subpacket32(b"partial-chunk-1", ZCRCG));
            wire.extend_from_slice(b"incomplete-body");
            wire.extend_from_slice(&[ZDLE; 5]);

            let step = receiver.feed_input(&wire);
            assert!(step.events.contains(&ZmodemEvent::Cancelled));
            assert!(!receiver.is_active());
            assert_eq!(std::fs::read(&existing).unwrap(), original);
            assert!(list_part_files(dst_dir.path()).is_empty());
        }

        // Case 2: Receiver dropped abruptly mid-transfer.
        {
            let mut receiver = ZmodemEngine::new();
            let _ = receiver
                .accept_receive(dst_dir.path().to_path_buf())
                .unwrap();
            let mut wire = build_zfile_packet("foo.txt", 64, true);
            wire.extend_from_slice(&encode_bin32_header(
                ZmodemFrameType::Zdata,
                0u32.to_le_bytes(),
            ));
            wire.extend_from_slice(&encode_subpacket32(b"partial-chunk-drop", ZCRCG));
            let _ = receiver.feed_input(&wire);
            assert!(!list_part_files(dst_dir.path()).is_empty());
        }
        assert_eq!(std::fs::read(&existing).unwrap(), original);
        assert!(list_part_files(dst_dir.path()).is_empty());
    }

    #[test]
    fn crc_error_in_subpacket_rejects_commit_cleans_part_and_preserves_existing() {
        let dst_dir = tempfile::tempdir().unwrap();
        let existing = dst_dir.path().join("foo.txt");
        let original = b"SAFE-BEFORE-CRC-ERROR";
        std::fs::write(&existing, original).unwrap();

        let mut receiver = ZmodemEngine::new();
        let _ = receiver
            .accept_receive(dst_dir.path().to_path_buf())
            .unwrap();

        let mut wire = build_zfile_packet("foo.txt", 32, true);
        wire.extend_from_slice(&encode_bin32_header(
            ZmodemFrameType::Zdata,
            0u32.to_le_bytes(),
        ));
        wire.extend_from_slice(&encode_subpacket32(b"good-first-part!", ZCRCG));
        let mut bad_sub = encode_subpacket32(b"bad-second-part!", ZCRCE);
        // Flip last CRC byte.
        let last = bad_sub.len() - 1;
        bad_sub[last] ^= 0xFF;
        wire.extend_from_slice(&bad_sub);
        // Even if peer tries to send ZEOF afterwards, nothing must be committed.
        wire.extend_from_slice(&encode_hex_header(
            ZmodemFrameType::Zeof,
            32u32.to_le_bytes(),
        ));

        let step = receiver.feed_input(&wire);
        assert!(
            step.events
                .iter()
                .any(|e| matches!(e, ZmodemEvent::Failed { .. }))
        );
        assert!(
            !step
                .events
                .iter()
                .any(|e| matches!(e, ZmodemEvent::Completed { .. }))
        );
        assert_eq!(std::fs::read(&existing).unwrap(), original);
        assert!(!dst_dir.path().join("foo (1).txt").exists());
        assert!(list_part_files(dst_dir.path()).is_empty());
    }

    #[test]
    fn duplicate_filename_auto_renames_without_overwriting_existing() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let existing = dst_dir.path().join("foo.txt");
        std::fs::write(&existing, b"original-v0").unwrap();

        let src_v1 = src_dir.path().join("foo.txt");
        std::fs::write(&src_v1, b"incoming-v1").unwrap();
        let events1 = run_loopback_transfer(src_v1.clone(), dst_dir.path());
        assert!(events1.iter().any(|e| matches!(
            e,
            ZmodemEvent::Completed {
                direction: ZmodemDirection::Receive,
                filename,
                ..
            } if filename == "foo (1).txt"
        )));
        assert_eq!(std::fs::read(&existing).unwrap(), b"original-v0");
        assert_eq!(
            std::fs::read(dst_dir.path().join("foo (1).txt")).unwrap(),
            b"incoming-v1"
        );

        std::fs::write(&src_v1, b"incoming-v2").unwrap();
        let events2 = run_loopback_transfer(src_v1, dst_dir.path());
        assert!(events2.iter().any(|e| matches!(
            e,
            ZmodemEvent::Completed {
                direction: ZmodemDirection::Receive,
                filename,
                ..
            } if filename == "foo (2).txt"
        )));
        assert_eq!(std::fs::read(&existing).unwrap(), b"original-v0");
        assert_eq!(
            std::fs::read(dst_dir.path().join("foo (1).txt")).unwrap(),
            b"incoming-v1"
        );
        assert_eq!(
            std::fs::read(dst_dir.path().join("foo (2).txt")).unwrap(),
            b"incoming-v2"
        );
        assert!(list_part_files(dst_dir.path()).is_empty());
    }

    #[test]
    fn rejects_symlink_or_reparse_download_dir_and_target_path() {
        let root = tempfile::tempdir().unwrap();
        let real_dir = root.path().join("real_dir");
        let outside_dir = root.path().join("outside_dir");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        let link_dir = root.path().join("link_dir");
        let target_link = real_dir.join("evil.txt");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_dir, &link_dir).unwrap();
            let victim = outside_dir.join("victim.txt");
            std::fs::write(&victim, b"DO-NOT-TOUCH").unwrap();
            std::os::unix::fs::symlink(&victim, &target_link).unwrap();
        }
        #[cfg(windows)]
        {
            let status1 = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&link_dir)
                .arg(&outside_dir)
                .status()
                .unwrap();
            assert!(status1.success(), "mklink /J for download_dir failed");
            let status2 = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&target_link)
                .arg(&outside_dir)
                .status()
                .unwrap();
            assert!(status2.success(), "mklink /J for target_link failed");
        }

        // 1. accept_receive rejects symlink/reparse download_dir
        let mut receiver = ZmodemEngine::new();
        assert!(receiver.accept_receive(link_dir.clone()).is_err());
        assert!(!receiver.is_active());

        // 2. auto_download_dir pointing to symlink/reparse dir does NOT reply ZRINIT
        receiver.set_download_dir(Some(link_dir));
        let zrqinit = encode_hex_header(ZmodemFrameType::Zrqinit, [0; 4]);
        let step = receiver.feed_input(&zrqinit);
        assert!(step.reply_bytes.is_empty());
        assert!(!receiver.is_active());

        // 3. Target path being a symlink/reparse point is rejected on ZFILE
        let mut receiver2 = ZmodemEngine::new();
        let _ = receiver2.accept_receive(real_dir.clone()).unwrap();
        let zfile = build_zfile_packet("evil.txt", 16, true);
        let step = receiver2.feed_input(&zfile);
        assert!(
            step.events
                .iter()
                .any(|e| matches!(e, ZmodemEvent::Failed { .. }))
        );
        assert!(
            !step
                .events
                .iter()
                .any(|e| matches!(e, ZmodemEvent::Started { .. }))
        );
        assert!(list_part_files(&real_dir).is_empty());
    }
}
