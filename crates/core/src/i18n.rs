//! 英文与简体中文国际化翻译表与查询接口。

use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Lang {
    En,
    #[default]
    Zh,
}

impl Lang {
    pub fn from_code(code: &str) -> Self {
        let normalized = code.trim().to_ascii_lowercase();
        if normalized == "en"
            || normalized.starts_with("en-")
            || normalized.starts_with("en_")
            || normalized == "english"
        {
            Self::En
        } else {
            Self::Zh
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Zh => "zh-CN",
        }
    }

    pub fn short_code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Zh => "zh",
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::En => Self::Zh,
            Self::Zh => Self::En,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::Zh => "简体中文",
        }
    }
}

/// 翻译条目：`(key, english, simplified_chinese)`。
const TRANSLATIONS: &[(&str, &str, &str)] = &[
    // App Shell
    (
        "app.window_title",
        "NebulaTerm — AI SSH",
        "NebulaTerm 星云终端 — AI 终端工作台",
    ),
    ("app.brand_short", "AI SSH", "星云终端"),
    (
        "app.brand_subtitle",
        "AI SSH WORKSPACE",
        "星云终端 · AI 工作台",
    ),
    (
        "app.startup_error",
        "NebulaTerm — Startup Error",
        "NebulaTerm — 启动错误",
    ),
    ("app.local_vault", "Local Vault", "本地加密库"),
    ("app.hosts_unit", "hosts", "台主机"),
    ("app.sessions_unit", "sessions", "个会话"),
    // Navigation
    ("nav.hosts", "Hosts", "主机"),
    ("nav.terminal", "Terminal", "终端"),
    ("nav.files", "Files", "文件"),
    ("nav.tunnels", "Tunnels", "隧道"),
    ("nav.snippets", "Quick Commands", "快捷命令"),
    ("nav.keys", "Keys", "密钥"),
    ("nav.audit", "Audit", "审计日志"),
    ("nav.settings", "Settings", "设置"),
    ("nav.assistant", "AI Assistant", "AI 助手"),
    ("nav.monitor", "Resource Monitor", "资源监控"),
    ("nav.collapse", "Collapse Sidebar", "收起侧边栏"),
    ("nav.expand", "Expand Sidebar", "展开侧边栏"),
    ("nav.workspace", "Workspace", "工作区"),
    ("nav.groups", "Groups", "分组"),
    ("nav.all_groups", "All Connections", "全部连接"),
    ("nav.new_window_short", "New Win", "新窗口"),
    // Common
    ("common.save", "Save", "保存"),
    ("common.cancel", "Cancel", "取消"),
    ("common.delete", "Delete", "删除"),
    ("common.confirm", "Confirm", "确认"),
    ("common.edit", "Edit", "编辑"),
    ("common.close", "Close", "关闭"),
    ("common.refresh", "Refresh", "刷新"),
    ("common.search", "Search", "搜索"),
    ("common.copy", "Copy", "复制"),
    ("common.paste", "Paste", "粘贴"),
    ("common.ok", "OK", "确定"),
    ("common.error", "Error", "错误"),
    ("common.browse", "Browse...", "浏览..."),
    ("common.open", "Open", "打开"),
    ("common.go", "Go", "前往"),
    ("common.reset", "Reset", "重置更改"),
    ("common.show", "Show", "显示"),
    ("common.hide", "Hide", "隐藏"),
    ("common.continue", "Continue", "继续"),
    ("common.none", "None", "未设置"),
    ("common.all", "All", "全部"),
    ("common.copied", "Copied", "已复制"),
    ("common.loading", "Loading...", "加载中..."),
    ("common.scanning", "Scanning...", "正在扫描..."),
    ("common.retry", "Retry", "重试"),
    ("common.remove", "Remove", "移除"),
    (
        "common.saved_vault",
        "Saved in your local vault.",
        "已保存到本地加密库。",
    ),
    // Groups
    ("group.personal", "Personal", "默认分组"),
    ("group.new", "New Group", "新建分组"),
    (
        "group.new_placeholder",
        "Enter group name...",
        "输入新分组名称...",
    ),
    ("group.create", "Create", "创建"),
    ("group.select_placeholder", "Select a group", "选择分组"),
    ("group.created_notice", "Group created", "已新建分组"),
    ("group.empty_err", "Enter a group name.", "请输入分组名称。"),
    (
        "group.ctrl_chars_err",
        "Group name cannot contain control characters.",
        "分组名称不能包含控制字符。",
    ),
    (
        "group.exists_err",
        "Group already exists.",
        "该分组已存在。",
    ),
    // Hosts
    ("host.title", "Hosts", "主机列表"),
    (
        "host.subtitle",
        "All your connections in one calm workspace.",
        "统一管理所有远程连接，安全高效的本地工作台。",
    ),
    ("host.add", "New Host", "新建主机"),
    ("host.edit", "Edit Host", "编辑主机"),
    ("host.delete", "Delete Host", "删除主机"),
    ("host.duplicate", "Duplicate Host", "复制主机"),
    ("host.connect", "Connect", "连接"),
    ("host.label", "Host Name", "主机名称"),
    ("host.address", "Address", "主机地址"),
    ("host.port", "Port", "端口"),
    ("host.username", "Username", "用户名"),
    ("host.group", "Group", "分组"),
    ("host.tags", "Tags", "标签"),
    ("host.identity_file", "Identity File", "私钥文件"),
    ("host.jump_host", "Jump Host", "跳板机"),
    ("host.favorite", "Favorite", "收藏"),
    (
        "host.search_placeholder",
        "Search hosts, tags, or ports...",
        "搜索主机、标签或端口...",
    ),
    ("host.empty", "No hosts configured yet", "暂未配置主机"),
    ("host.import", "Import", "导入"),
    ("host.export", "Export", "导出"),
    ("host.all_hosts", "All Hosts", "全部主机"),
    ("host.favorites_only", "Favorites", "仅看收藏"),
    ("host.grid_view", "Grid", "网格"),
    ("host.list_view", "List", "列表"),
    ("host.all_connections", "All Connections", "全部连接"),
    ("host.total_prefix", "Total", "共"),
    (
        "host.empty_title",
        "Your next connection starts here",
        "从这里开启你的下一次连接",
    ),
    (
        "host.empty_no_match",
        "No matching hosts",
        "未找到匹配的主机",
    ),
    ("host.clear_filters", "Show All Hosts", "显示全部主机"),
    (
        "host.empty_detail",
        "Save a host or import an OpenSSH config. Credentials stay on your computer; AI actions remain under your control.",
        "添加一台主机或导入 OpenSSH 配置文件。所有凭据仅保存在本机，AI 操作始终由你掌控。",
    ),
    (
        "host.open_local_terminal",
        "Open Local Terminal",
        "打开本地终端",
    ),
    ("host.save_and_connect", "Save & Connect", "保存并连接"),
    ("host.auth_section", "Authentication", "身份验证"),
    ("host.use_key", "Use key", "使用密钥"),
    (
        "host.choose_key",
        "Choose private key...",
        "选择私钥文件...",
    ),
    (
        "host.select_key_prompt",
        "Select private key",
        "选择私钥文件",
    ),
    (
        "host.fingerprint_hint",
        "Host fingerprints are verified by OpenSSH. The first connection asks you to verify and trust the host key.",
        "主机指纹由 OpenSSH 校验，首次连接时会提示你确认并信任主机公钥。",
    ),
    (
        "host.telnet_warning",
        "Telnet connects over unencrypted TCP. Use only on trusted management networks.",
        "Telnet 使用明文 TCP 传输，请仅在可信管理网络中使用。",
    ),
    (
        "host.password_hint",
        "Passwords are encrypted in your local vault and never written into Host JSON.",
        "密码使用本机凭据保险库加密保存，不会写入主机 JSON 文件。",
    ),
    (
        "host.password_saved_placeholder",
        "Saved password in vault (leave blank to keep)",
        "保险库已保存密码（留空则保持不变）",
    ),
    (
        "host.password_optional_placeholder",
        "Enter password (optional)",
        "输入登录密码（可选）",
    ),
    (
        "host.password_required_err",
        "Enter a password to save, or uncheck Remember password securely.",
        "请输入要保存的密码，或取消勾选“安全记住密码”。",
    ),
    (
        "host.password_save_failed",
        "Could not save password securely",
        "安全保存密码失败",
    ),
    (
        "host.password_clear_failed",
        "Could not clear saved password",
        "清除已保存密码失败",
    ),
    (
        "host.key_select_failed",
        "Key selection failed",
        "选择私钥失败",
    ),
    (
        "host.port_range_err",
        "Port must be between 1 and 65535",
        "端口必须为 1 到 65535 之间的数字",
    ),
    (
        "host.label_placeholder",
        "Production web server",
        "例如：生产 Web 服务器",
    ),
    (
        "host.address_placeholder",
        "Hostname or IP address",
        "输入主机名或 IP 地址",
    ),
    (
        "host.username_placeholder",
        "Default OS user (optional)",
        "系统默认用户名（可选）",
    ),
    ("host.group_placeholder", "Personal", "默认分组"),
    (
        "host.tags_placeholder",
        "production, linux",
        "例如：生产, linux",
    ),
    (
        "host.identity_placeholder",
        "Optional private key file",
        "私钥文件路径（可选）",
    ),
    (
        "host.jump_placeholder",
        "Optional user@bastion:22",
        "跳板机，如 user@bastion:22（可选）",
    ),
    (
        "host.rdp_domain_placeholder",
        "Optional Windows domain (e.g. CORP)",
        "Windows 域（可选，如 CORP）",
    ),
    (
        "host.serial_port_placeholder",
        "COM3 or /dev/ttyUSB0",
        "例如：COM3 或 /dev/ttyUSB0",
    ),
    (
        "host.serial_manual_label",
        "Port Name (Manual Input)",
        "手动输入串口设备",
    ),
    (
        "host.serial_none_detected",
        "No active COM/TTY ports detected. Enter a port name manually below.",
        "未检测到可用 COM/TTY 串口，请在下方手动输入设备名。",
    ),
    ("host.default_user", "default user", "默认用户"),
    ("host.auth_ssh_key", "SSH key", "SSH 密钥"),
    ("host.auth_saved_password", "Saved password", "已保存密码"),
    (
        "host.auth_agent_prompt",
        "Agent / prompt",
        "代理 / 交互认证",
    ),
    ("host.key_badge", "KEY", "密钥"),
    ("host.port_prefix", "Port", "端口"),
    ("host.baud_unit", "baud", "波特率"),
    (
        "host.saved_notice",
        "Host saved in your local vault.",
        "主机已保存到本地加密库。",
    ),
    (
        "host.import_prompt",
        "Import workspace or OpenSSH config",
        "选择要导入的工作区或 OpenSSH 配置文件",
    ),
    ("host.import_failed", "Import failed", "导入失败"),
    (
        "host.export_notice",
        "Workspace exported. Keep this file private: it includes host details, key paths, preferences and snippets. Private key files and login credentials were not collected.",
        "工作区已导出。请妥善保管该文件（包含主机信息、密钥路径、偏好设置与快捷命令）；私钥文件内容与登录凭据不会被导出。",
    ),
    ("host.export_failed", "Export failed", "导出失败"),
    ("host.delete_title", "Remove host?", "确认删除主机？"),
    (
        "host.delete_desc",
        "This removes the saved host, its forwarding definitions, and its saved password, and stops their owned tunnels. It does not delete anything on the server.",
        "此操作将移除已保存的主机配置、关联的端口转发定义及已保存密码，并停止相关隧道进程。不会删除远程服务器上的任何数据。",
    ),
    ("host.serial_badge", "SERIAL", "串口"),
    // Protocols
    ("protocol.label", "Protocol", "协议"),
    ("protocol.ssh", "SSH", "SSH"),
    ("protocol.telnet", "Telnet", "Telnet"),
    ("protocol.serial", "Serial", "串口"),
    ("protocol.rdp", "RDP", "RDP 远程桌面"),
    ("protocol.serial_port", "Serial Port", "串口设备"),
    ("protocol.baud_rate", "Baud Rate", "波特率"),
    ("protocol.data_bits", "Data Bits", "数据位"),
    ("protocol.stop_bits", "Stop Bits", "停止位"),
    ("protocol.parity", "Parity", "校验位"),
    ("protocol.parity_none", "None", "无校验"),
    ("protocol.parity_odd", "Odd", "奇校验"),
    ("protocol.parity_even", "Even", "偶校验"),
    ("protocol.flow_control", "Flow Control", "流控"),
    ("protocol.flow_none", "None", "无流控"),
    (
        "protocol.flow_hardware",
        "Hardware (RTS/CTS)",
        "硬件流控 (RTS/CTS)",
    ),
    (
        "protocol.flow_software",
        "Software (XON/XOFF)",
        "软件流控 (XON/XOFF)",
    ),
    ("protocol.rdp_domain", "RDP Domain", "RDP 域"),
    (
        "protocol.launch_rdp",
        "Launch Remote Desktop",
        "启动远程桌面",
    ),
    // Passwords & Vault
    ("password.label", "Password", "密码"),
    ("password.save_password", "Save Password", "保存密码"),
    ("password.saved_badge", "Password Saved", "已保存密码"),
    (
        "password.clear_password",
        "Clear Saved Password",
        "清除已保存密码",
    ),
    (
        "password.prompt_title",
        "Authentication Required",
        "需要身份验证",
    ),
    (
        "password.prompt_hint",
        "Enter password for this host",
        "请输入此主机的登录密码",
    ),
    (
        "password.remember",
        "Remember password securely",
        "安全记住密码",
    ),
    (
        "password.vault_unavailable",
        "Credential vault unavailable",
        "凭据保险库不可用",
    ),
    (
        "vault.legacy_format_invalidated",
        "Legacy insecure credential format is no longer supported; please re-enter and save the password.",
        "检测到旧版不安全格式凭据，已作废，请重新输入并保存密码。",
    ),
    (
        "vault.keyring_unavailable",
        "System keyring is unavailable. Refusing to save or decrypt credentials without a secure OS keyring.",
        "系统密钥环不可用，为保证安全已拒绝保存或解密凭据，请先启动并解锁系统密钥环服务。",
    ),
    (
        "vault.master_key_missing",
        "Vault master key is missing from the system keyring; please re-enter and save the password.",
        "系统密钥环中缺少凭据主密钥，无法解密已保存密码，请重新输入并保存密码。",
    ),
    ("password.chars_unit", "chars", "位"),
    ("password.entered_prefix", "Entered", "已输入"),
    (
        "password.saved_keep_hint",
        "Saved password is shown as asterisks. Leave blank to keep it, or type a new password to replace it.",
        "已保存密码按位数以 * 显示；留空保持不变，直接输入新密码将覆盖原密码。",
    ),
    (
        "password.pending_clear_badge",
        "Will Clear on Save",
        "保存后将清除",
    ),
    (
        "password.will_clear_hint",
        "Saved password will be cleared when you save. Future connections will use keys or interactive authentication.",
        "保存后将清除已保存密码，后续连接将改用密钥或交互验证。",
    ),
    // Terminal
    ("terminal.new_tab", "New Tab", "新建标签页"),
    ("terminal.close_tab", "Close Tab", "关闭标签页"),
    ("terminal.split_horizontal", "Split Right", "向右分屏"),
    ("terminal.split_vertical", "Split Down", "向下分屏"),
    ("terminal.clear", "Clear Buffer", "清屏"),
    ("terminal.search", "Find in Terminal", "终端内查找"),
    ("terminal.font_size", "Font Size", "字体大小"),
    ("terminal.scrollback", "Scrollback Lines", "回滚行数"),
    ("terminal.twemoji", "Color Emoji (Twemoji)", "彩色表情渲染"),
    (
        "terminal.syntax_highlight",
        "Command Syntax Highlight",
        "命令语法高亮",
    ),
    (
        "terminal.auto_record",
        "Auto Record Session Logs",
        "自动录制会话日志",
    ),
    ("terminal.log_dir", "Session Log Directory", "会话日志目录"),
    ("terminal.recording_active", "Recording", "录制中"),
    ("terminal.export_log", "Record Log", "录制日志"),
    ("terminal.disconnect", "Disconnect", "断开连接"),
    ("terminal.reconnect", "Reconnect", "重新连接"),
    ("terminal.local_terminal", "Local Terminal", "本地终端"),
    ("terminal.local_computer", "Local Computer", "本机终端"),
    ("terminal.emoji_short", "Emoji", "彩色表情"),
    ("terminal.highlight_short", "Highlight", "语法高亮"),
    ("terminal.split_view", "Split View", "分屏视图"),
    (
        "terminal.split_need_two",
        "Open a second session to split the workspace.",
        "请至少打开两个终端会话以启用分屏视图。",
    ),
    (
        "terminal.cmd_placeholder",
        "Enter command (Enter to send, Shift+Enter for newline, multiline paste supported)...",
        "输入命令（Enter 发送，Shift+Enter 换行，支持多行粘贴）...",
    ),
    ("terminal.back_to_terminal", "Back to Terminal", "返回终端"),
    (
        "terminal.status_running",
        "Process running · Check terminal output for connection & auth status",
        "会话进程运行中 · 连接与认证状态以终端输出为准",
    ),
    (
        "terminal.status_exited",
        "Process exited — review terminal output for the exit reason.",
        "会话进程已退出 — 请查看终端输出了解退出原因。",
    ),
    (
        "terminal.copied_selection",
        "Selection copied.",
        "已复制选中内容。",
    ),
    (
        "terminal.copied_screen",
        "Visible screen copied (not scrollback).",
        "已复制当前可见屏幕内容（不含回滚历史）。",
    ),
    (
        "terminal.clipboard_empty",
        "The clipboard contains no text.",
        "剪贴板中没有可粘贴的文本。",
    ),
    (
        "terminal.paste_blocked",
        "Paste/text blocked: multiline or control characters require review. Nothing was sent.",
        "已拦截粘贴/输入：多行或控制字符需人工审核后发送，本次未执行任何内容。",
    ),
    ("terminal.log_saved", "Session log saved", "会话日志已保存"),
    (
        "terminal.recording_error",
        "Recording error",
        "日志录制失败",
    ),
    (
        "terminal.log_write_failed",
        "Session log write failed",
        "写入会话日志失败",
    ),
    (
        "terminal.stop_recording_failed",
        "Stop recording failed",
        "停止录制失败",
    ),
    (
        "terminal.start_recording_failed",
        "Start recording failed",
        "开始录制失败",
    ),
    (
        "terminal.resize_failed",
        "Terminal resize failed",
        "调整终端尺寸失败",
    ),
    (
        "terminal.draw_failed",
        "Terminal drawing failed",
        "终端绘制失败",
    ),
    (
        "terminal.ime_draw_failed",
        "IME drawing failed",
        "输入法绘制失败",
    ),
    (
        "terminal.input_failed",
        "Terminal input failed",
        "终端输入失败",
    ),
    ("terminal.input_not_sent", "Input not sent", "输入未发送"),
    ("terminal.proto_ssh_pty", "SSH / PTY", "SSH / 终端"),
    ("terminal.proto_serial", "Serial", "串口"),
    ("terminal.proto_telnet", "Telnet", "Telnet"),
    (
        "terminal.enter_cmd_first",
        "Enter a command first.",
        "请先输入要发送的命令。",
    ),
    (
        "terminal.ctrl_chars_err",
        "Commands must not contain terminal control characters.",
        "命令中不能包含终端控制字符。",
    ),
    (
        "terminal.open_session_first",
        "Open a terminal session before sending a command.",
        "发送命令前请先打开一个终端会话。",
    ),
    (
        "terminal.cmd_sent",
        "Command sent. Check the terminal output before continuing.",
        "命令已发送，请查看终端输出确认结果。",
    ),
    ("terminal.cmd_not_sent", "Command not sent", "命令发送失败"),
    (
        "terminal.session_closed_err",
        "The selected session is closed. Nothing was executed.",
        "所选终端会话已关闭，未执行任何操作。",
    ),
    (
        "terminal.enter_password_first",
        "Enter a password first.",
        "请先输入密码。",
    ),
    (
        "terminal.password_multiline_err",
        "Passwords cannot contain multiple lines; nothing was sent.",
        "密码不能包含多行换行符，本次未发送任何内容。",
    ),
    (
        "terminal.password_ctrl_chars_err",
        "Passwords must not contain terminal control characters.",
        "密码中不能包含终端控制字符。",
    ),
    (
        "terminal.password_placeholder",
        "Enter password for active terminal prompt (Enter to submit)",
        "输入当前终端提示的密码（按 Enter 提交，已掩码隐藏）",
    ),
    ("terminal.password_mode_badge", "Password", "密码输入"),
    ("terminal.send_password", "Submit", "提交密码"),
    (
        "terminal.password_not_sent",
        "Password not sent",
        "密码发送失败",
    ),
    ("terminal.show_password", "Show", "显示"),
    ("terminal.hide_password", "Hide", "隐藏"),
    ("terminal.queue_badge", "Auth Queue", "认证队列"),
    (
        "terminal.queue_send_next_line",
        "Send Next Line",
        "发送下一行",
    ),
    ("terminal.queue_resume_all", "Resume", "继续发送"),
    (
        "terminal.queue_cancel_remaining",
        "Cancel Remaining",
        "取消剩余",
    ),
    (
        "terminal.queue_cancelled",
        "Remaining queued commands cancelled.",
        "已取消队列中的剩余命令。",
    ),
    // Quick Commands (Snippets)
    ("snippet.title", "Quick Commands", "快捷命令"),
    (
        "snippet.subtitle",
        "A personal command library, with deliberate execution.",
        "个人常用命令与脚本库，每次执行前均支持审核确认。",
    ),
    ("snippet.add", "New Command", "新建命令"),
    ("snippet.run", "Run in Active Terminal", "在当前终端运行"),
    (
        "snippet.broadcast",
        "Broadcast to Selected",
        "广播到选中终端",
    ),
    ("snippet.name", "Command Name", "命令名称"),
    ("snippet.command", "Command Script", "命令内容"),
    ("snippet.group", "Group", "分组"),
    ("snippet.empty", "No quick commands yet", "暂无快捷命令"),
    (
        "snippet.empty_title",
        "Keep useful commands close",
        "将常用命令保存在手边",
    ),
    (
        "snippet.empty_detail",
        "Create reusable commands or multiline scripts. Saving and copying never executes them.",
        "创建可复用的单行命令或多行运维脚本，保存和复制不会自动执行。",
    ),
    (
        "snippet.name_placeholder",
        "Inspect disk usage",
        "例如：检查磁盘空间",
    ),
    (
        "snippet.command_placeholder",
        "Enter shell commands",
        "输入 Shell 命令或脚本",
    ),
    (
        "snippet.editor_hint",
        "Saving never executes commands. Send always opens a target-bound confirmation; review the full script and terminal prompt first.",
        "保存命令不会自动执行。点击发送将弹出目标确认窗，请先核对完整脚本与终端状态。",
    ),
    ("snippet.send_target_prefix", "Send target", "当前目标"),
    (
        "snippet.send_target_hint",
        "Every send requires confirmation.",
        "每次发送前均需确认。",
    ),
    (
        "snippet.no_terminal_hint",
        "No terminal selected. Open a session before sending; copying is always available.",
        "当前未打开终端会话，请先连接主机后再发送；随时可点击复制命令。",
    ),
    (
        "snippet.preview_hint",
        "Preview: first five lines. Edit, copy, or review the complete script before sending.",
        "仅预览前 5 行，发送前可编辑、复制或查看完整脚本。",
    ),
    (
        "snippet.copied_notice",
        "Complete snippet copied. Nothing was executed.",
        "完整命令已复制到剪贴板，未执行任何操作。",
    ),
    ("snippet.review_send", "Review & Send", "审核并发送"),
    (
        "snippet.missing_err",
        "This snippet no longer exists.",
        "该快捷命令已不存在。",
    ),
    // Broadcast
    ("broadcast.title", "Command Broadcast", "命令广播"),
    ("broadcast.enable", "Broadcasting", "广播中"),
    (
        "broadcast.disable",
        "Disable Broadcast Mode",
        "关闭广播模式",
    ),
    (
        "broadcast.select_targets",
        "Select Target Panes",
        "选择目标终端",
    ),
    (
        "broadcast.send_all",
        "Send to All Active",
        "发送到全部活跃终端",
    ),
    ("broadcast.active_count", "Broadcast Targets", "广播目标数"),
    (
        "broadcast.all_targets_closed",
        "All broadcast target sessions were closed before confirmation; nothing was sent.",
        "确认前所有广播目标会话均已关闭，未发送任何命令。",
    ),
    // Resource Monitor
    ("monitor.title", "System Resources", "系统资源监控"),
    (
        "monitor.subtitle",
        "Real-time CPU, memory, network, disk, and process telemetry.",
        "实时监控 CPU、内存、网络、磁盘吞吐与远程进程状态。",
    ),
    ("monitor.cpu", "CPU", "处理器"),
    ("monitor.memory", "Memory", "内存"),
    ("monitor.disk", "Disk", "磁盘"),
    ("monitor.network", "Network", "网络"),
    ("monitor.load", "Load Average", "平均负载"),
    ("monitor.uptime", "Uptime", "运行时间"),
    ("monitor.refresh", "Refresh Metrics", "刷新指标"),
    ("monitor.interval", "Sample Interval", "采样间隔"),
    (
        "monitor.unavailable",
        "Resource metrics unavailable for this session",
        "当前会话暂不支持资源监控",
    ),
    ("monitor.local", "Local", "本机"),
    ("monitor.remote", "Remote", "远程"),
    ("monitor.no_ssh_host", "No SSH Host", "未连接 SSH 主机"),
    ("monitor.pause", "Pause", "暂停"),
    ("monitor.resume", "Resume", "继续"),
    ("monitor.samples_unit", "samples", "次采样"),
    ("monitor.interval_1_5s", "1.5s interval", "1.5s 间隔"),
    ("monitor.peak_scale", "Peak scale", "峰值量程"),
    ("monitor.disk_read_short", "R", "读"),
    ("monitor.disk_write_short", "W", "写"),
    ("monitor.root_fs", "Root", "根分区"),
    ("monitor.ram_label", "RAM", "物理内存 (RAM)"),
    ("monitor.swap_label", "Swap", "交换分区 (Swap)"),
    ("monitor.disk_label", "Disk", "磁盘存储"),
    // Process Killer
    ("process.title", "Process Manager", "进程管理"),
    ("process.pid", "PID", "进程号"),
    ("process.user", "User", "用户"),
    ("process.cpu", "CPU %", "CPU %"),
    ("process.mem", "MEM %", "内存 %"),
    ("process.command", "Command", "命令行"),
    ("process.kill", "Kill", "结束"),
    (
        "process.force_kill",
        "Force Kill (SIGKILL)",
        "强制结束 (SIGKILL)",
    ),
    (
        "process.kill_confirm",
        "Terminate selected process?",
        "确认结束选中的进程？",
    ),
    ("process.kill_success", "Process terminated", "进程已结束"),
    (
        "process.kill_failed",
        "Failed to terminate process",
        "结束进程失败",
    ),
    (
        "process.search",
        "Filter processes...",
        "筛选进程 (PID / 用户 / 命令)...",
    ),
    ("process.procs_unit", "procs", "个进程"),
    (
        "process.no_matching",
        "No matching remote processes",
        "未找到匹配的远程进程",
    ),
    ("process.col_action", "Action", "操作"),
    ("process.sigterm", "SIGTERM", "普通终止 (SIGTERM)"),
    ("process.pid_copied", "Copied PID", "已复制 PID"),
    (
        "process.target_changed_aborted",
        "Target host changed; process termination was aborted.",
        "目标主机已切换，已中止进程终止操作。",
    ),
    // Tunnels
    ("tunnel.title", "Port Forwarding", "端口转发"),
    (
        "tunnel.subtitle",
        "Secure routes to the services you need.",
        "通过安全 SSH 隧道将本地端口或远端服务映射到所需位置。",
    ),
    (
        "tunnel.hint",
        "Start is explicit. Process status is not a readiness probe; closing the app stops its owned tunnels.",
        "隧道需手动启动或随主机连接自动开启，关闭应用时会自动停止由本应用托管的转发进程。",
    ),
    ("tunnel.add", "New Tunnel", "新建隧道"),
    ("tunnel.start", "Start", "启动"),
    ("tunnel.stop", "Stop", "停止"),
    ("tunnel.kind", "Forward Type", "转发类型"),
    ("tunnel.local", "Local (-L)", "本地转发 (-L)"),
    ("tunnel.remote", "Remote (-R)", "远程转发 (-R)"),
    ("tunnel.dynamic", "Dynamic SOCKS (-D)", "动态代理 (-D)"),
    ("tunnel.bind_port", "Bind Port", "本地绑定端口"),
    ("tunnel.target_address", "Target Address", "目标地址"),
    ("tunnel.target_port", "Target Port", "目标端口"),
    (
        "tunnel.auto_start",
        "Auto-start on Connect",
        "连接主机时自动启动",
    ),
    ("tunnel.running", "Running", "运行中"),
    ("tunnel.stopped", "Stopped", "已停止"),
    (
        "tunnel.empty_title",
        "Private access, on demand",
        "按需建立安全端口转发",
    ),
    (
        "tunnel.empty_detail",
        "Save a local, remote, or dynamic SOCKS forwarding definition, then explicitly start it when needed.",
        "创建本地转发、远程转发或动态 SOCKS 代理规则，需要时一键启动或随主机自动启动。",
    ),
    ("tunnel.name", "Tunnel Name", "隧道名称"),
    (
        "tunnel.name_placeholder",
        "Database tunnel",
        "例如：数据库本地映射",
    ),
    ("tunnel.ssh_host", "SSH Host", "关联 SSH 主机"),
    (
        "tunnel.host_placeholder",
        "Choose a host below or enter its ID",
        "点击下方列表选择主机或输入主机 ID",
    ),
    (
        "tunnel.no_ssh_hosts",
        "No saved SSH hosts. Add an SSH host in Hosts first.",
        "暂无可用 SSH 主机，请先在主机页面添加 SSH 主机。",
    ),
    (
        "tunnel.dynamic_hint",
        "Creates a local SOCKS proxy on 127.0.0.1. No fixed destination is required.",
        "将在 127.0.0.1 创建本地 SOCKS5 代理，无需填写固定目标地址。",
    ),
    (
        "tunnel.local_hint",
        "Local listener → destination reached from the SSH server.",
        "本地端口监听 → 通过 SSH 服务端访问目标服务。",
    ),
    (
        "tunnel.remote_hint",
        "Remote listener → destination reached from this computer. Server GatewayPorts policy can override loopback binding.",
        "远程端口监听 → 由 SSH 服务端回连本机可访问的目标服务（受服务端 GatewayPorts 策略影响）。",
    ),
    (
        "tunnel.save_hint",
        "Save creates a definition only. When enabled, Auto-start launches this tunnel automatically when the bound SSH host connects.",
        "保存仅创建规则；勾选“自动启动”后，在连接关联 SSH 主机时将自动开启该隧道。",
    ),
    ("tunnel.state_unknown", "Unknown", "状态未知"),
    ("tunnel.socks_proxy", "SOCKS Proxy", "SOCKS 代理"),
    ("tunnel.def_removed", "Definition Removed", "定义已移除"),
    ("tunnel.stop_process", "Stop Process", "停止进程"),
    (
        "tunnel.orphan_hint",
        "Owned process is still running. Stop it to release its resources.",
        "托管转发进程仍在运行，请手动停止以释放端口资源。",
    ),
    ("tunnel.ssh_host_prefix", "SSH Host", "SSH 主机"),
    (
        "tunnel.missing_ssh_host",
        "Missing SSH Host",
        "关联 SSH 主机已缺失",
    ),
    (
        "tunnel.unverified_hint",
        "Authentication / listener readiness is not verified.",
        "进程运行中（未自动探测认证结果与监听就绪状态）。",
    ),
    (
        "tunnel.stop_retry_hint",
        "Status check or stop failed. Ownership retained; retry Stop before restarting.",
        "状态检测或停止失败，已保留进程归属，重启前请先重试停止。",
    ),
    (
        "tunnel.stop_before_edit",
        "Stop the owned forwarding process before editing its definition.",
        "编辑端口转发定义前，请先停止正在运行的转发进程。",
    ),
    (
        "tunnel.stop_before_save",
        "Stop this forwarding process before saving changes.",
        "保存修改前，请先停止该转发进程。",
    ),
    (
        "tunnel.choose_ssh_host_err",
        "Choose one of the saved SSH hosts.",
        "请选择一个已保存的 SSH 主机。",
    ),
    (
        "tunnel.require_ssh_err",
        "Port forwarding requires an SSH host.",
        "端口转发仅支持 SSH 协议主机。",
    ),
    (
        "tunnel.missing_err",
        "This forwarding definition no longer exists.",
        "该端口转发定义已不存在。",
    ),
    (
        "tunnel.started_notice",
        "Forwarding process started.",
        "端口转发进程已启动。",
    ),
    (
        "tunnel.stopped_notice",
        "Owned forwarding process stopped.",
        "已停止端口转发进程。",
    ),
    (
        "tunnel.already_running",
        "This definition already owns a forwarding process. Stop it before restarting.",
        "该规则已有运行中的转发进程，请先停止后再启动。",
    ),
    (
        "tunnel.host_removed_err",
        "The SSH host was removed. Edit this forwarding definition first.",
        "关联的 SSH 主机已被删除，请先修改隧道关联主机。",
    ),
    // Files & Online File Editor
    ("files.title", "SFTP Files", "SFTP 文件管理"),
    (
        "files.subtitle",
        "Move and edit files between your computer and your SSH servers.",
        "在本地计算机与远程 SSH 服务器之间安全传输和在线编辑文件。",
    ),
    ("files.remote_path", "Remote Path", "远程路径"),
    ("files.local_path", "Local Path", "本地路径"),
    ("files.upload", "Upload", "上传"),
    ("files.download", "Download", "下载"),
    ("files.new_folder", "New Folder", "新建文件夹"),
    ("files.rename", "Rename", "重命名"),
    ("files.delete", "Delete", "删除"),
    ("files.edit_file", "Edit", "在线编辑"),
    ("files.save_file", "Save Remote File", "保存远程文件"),
    ("files.unsaved_changes", "Unsaved changes", "有未保存的修改"),
    (
        "files.binary_unsupported",
        "Binary file cannot be edited as text",
        "二进制文件不支持文本编辑",
    ),
    ("files.no_ssh_hosts", "No SSH hosts", "暂无 SSH 主机"),
    (
        "files.no_ssh_hosts_detail",
        "Add an SSH host in Hosts first. SFTP and remote editing require SSH hosts.",
        "请先在主机管理中添加 SSH 主机。SFTP 文件传输与在线编辑仅支持 SSH 协议。",
    ),
    ("files.local_pane", "Local", "本地文件"),
    ("files.remote_pane", "Remote", "远程文件"),
    ("files.choose_folder", "Choose Folder", "选择目录"),
    (
        "files.choose_folder_prompt",
        "Choose a local folder",
        "选择本地目录",
    ),
    ("files.parent_dir", "Parent", "上级"),
    (
        "files.drop_hint",
        "Drop files here to upload",
        "支持拖拽本地文件至此上传",
    ),
    ("files.folder_type", "Folder", "文件夹"),
    ("files.col_name", "Name", "名称"),
    ("files.col_size", "Size", "大小"),
    ("files.col_action", "Action", "操作"),
    (
        "files.remote_dir_placeholder",
        "Remote directory",
        "输入远程目录路径",
    ),
    (
        "files.new_name_placeholder",
        "New name",
        "输入文件夹或新名称",
    ),
    ("files.transfers_title", "Transfers", "传输队列"),
    ("files.clear_finished", "Clear Finished", "清空已完成"),
    (
        "files.initial_status",
        "Select an SSH host and open a directory. SFTP uses verified host keys and key, agent, or saved password authentication.",
        "选择一台 SSH 主机并打开远程目录。SFTP 自动使用已验证主机指纹及密钥/代理/保存密码认证。",
    ),
    (
        "files.confirm_title",
        "Confirm SFTP Operation",
        "确认 SFTP 操作",
    ),
    ("files.job_queued", "Queued", "排队中"),
    ("files.job_running", "Working...", "传输中..."),
    ("files.job_done", "Completed", "已完成"),
    (
        "files.job_done_refresh_issue",
        "Completed (refresh issue)",
        "已完成（刷新异常）",
    ),
    ("files.job_failed", "Failed", "失败"),
    ("files.job_cancelled", "Cancelled", "已取消"),
    (
        "files.job_cancelled_host_switch",
        "Cancelled because the active SFTP host switched.",
        "因切换活动 SFTP 主机已自动取消。",
    ),
    (
        "files.pending_bind_prefix",
        "Waiting for the current task to finish before switching to",
        "正在等待当前任务结束后自动切换至",
    ),
    (
        "files.host_unavailable_before_switch",
        "Target SFTP host changed or was removed before switching. Select a host and reload.",
        "等待切换期间目标 SFTP 主机配置已变更或被移除，请重新选择主机后再加载。",
    ),
    (
        "files.host_not_sftp",
        "Selected host does not support SFTP.",
        "所选主机协议不支持 SFTP 文件管理。",
    ),
    (
        "files.drift_title",
        "Session host configuration changed",
        "当前终端对应的主机配置已变更",
    ),
    (
        "files.drift_session_endpoint",
        "Active session",
        "旧会话连接",
    ),
    ("files.drift_current_endpoint", "Saved host", "主机库最新"),
    (
        "files.drift_detail",
        "Automatic SFTP access to the updated host was blocked. Reconnect the terminal with the latest settings or select a host above manually.",
        "已阻止自动访问修改后的主机地址，请重新连接终端或在上方手动选择主机后再加载目录。",
    ),
    (
        "files.drift_reconnect_btn",
        "Reconnect with Latest Config",
        "用最新配置重连终端",
    ),
    (
        "files.protocol_changed_title",
        "Host protocol no longer supports SFTP",
        "该主机协议已不再支持 SFTP",
    ),
    (
        "files.protocol_changed_detail_prefix",
        "This host protocol was changed to",
        "该主机协议已修改为",
    ),
    (
        "files.protocol_changed_detail_suffix",
        "Automatic SFTP loading is disabled for this session. Reconnect or manually select another SSH host above.",
        "当前旧会话无法自动加载 SFTP，请重新连接或在上方手动选择其他 SSH 主机。",
    ),
    (
        "files.host_deleted_title",
        "Session host was deleted from workspace",
        "当前终端对应的主机记录已被删除",
    ),
    (
        "files.host_deleted_detail",
        "This terminal's host entry was removed from the workspace. Automatic SFTP loading is blocked; manually select another SSH host above.",
        "工作区中已找不到当前终端对应的主机记录，无法自动加载 SFTP，请在上方手动选择其他 SSH 主机。",
    ),
    (
        "files.select_host_first",
        "Select an SFTP host first.",
        "请先选择一台 SSH 主机。",
    ),
    (
        "files.enter_remote_dir",
        "Enter a remote directory.",
        "请输入远程目录路径。",
    ),
    (
        "files.wait_directory_load",
        "Open the selected remote directory and wait for it to load before modifying files.",
        "请先打开并等待远程目录加载完成后再执行操作。",
    ),
    (
        "files.host_changed_retry",
        "The SFTP host or directory changed while the dialog was open. Retry the operation.",
        "确认期间 SFTP 主机或目录发生变化，请重新发起操作。",
    ),
    (
        "files.select_local_first",
        "Select a local file first.",
        "请先在左侧选择一个本地文件或文件夹。",
    ),
    (
        "files.select_remote_first",
        "Select a remote file first.",
        "请先在右侧选择一个远程文件或文件夹。",
    ),
    (
        "files.select_remote_item",
        "Select a remote item first.",
        "请先选择需要操作的远程文件或文件夹。",
    ),
    (
        "files.enter_valid_name",
        "Enter a single valid file or directory name.",
        "请输入有效的单个文件或文件夹名称。",
    ),
    (
        "files.download_dest_prompt",
        "Choose download destination folder",
        "选择下载保存目录",
    ),
    (
        "files.no_valid_drop",
        "No valid local files or folders were dropped.",
        "未检测到有效的本地文件或文件夹。",
    ),
    ("files.editor_badge", "Edit", "在线编辑"),
    (
        "files.editor_loading",
        "Loading remote file...",
        "正在加载远程文件...",
    ),
    (
        "files.editor_discard_close",
        "You have unsaved changes. Discard changes and close the editor?",
        "当前文件有未保存修改，确定放弃修改并关闭编辑器？",
    ),
    (
        "files.editor_discard_reload",
        "You have unsaved changes. Discard local edits and reload from server?",
        "当前文件有未保存修改，确定放弃本地修改并从服务器重新加载？",
    ),
    ("files.editor_keep_editing", "Keep Editing", "继续编辑"),
    (
        "files.editor_confirm_close",
        "Discard & Close",
        "放弃并关闭",
    ),
    (
        "files.editor_confirm_reload",
        "Discard & Reload",
        "放弃并重载",
    ),
    ("files.editor_lines_unit", "lines", "行"),
    (
        "files.editor_load_cred_failed",
        "Failed to load saved credentials.",
        "读取已保存凭据失败。",
    ),
    ("files.editor_loaded", "Loaded", "已加载"),
    ("files.editor_load_failed", "Load failed", "加载失败"),
    (
        "files.editor_load_failed_title",
        "Unable to load remote file",
        "无法加载远程文件",
    ),
    (
        "files.editor_load_failed_hint",
        "Saving is disabled until the file loads successfully to prevent overwriting remote data.",
        "在文件成功加载前已禁用保存，避免用空内容覆盖远端文件。",
    ),
    ("files.editor_retry_load", "Retry Load", "重试加载"),
    ("files.editor_reloading", "Reloading", "正在重新加载"),
    ("files.editor_saving", "Saving", "正在保存"),
    ("files.editor_saved", "Saved", "已保存"),
    ("files.editor_save_failed", "Save failed", "保存失败"),
    // ZMODEM
    ("zmodem.title", "ZMODEM Transfer", "ZMODEM 文件传输"),
    ("zmodem.send", "Send File (sz)", "发送文件 (sz)"),
    ("zmodem.receive", "Receive File (rz)", "接收文件 (rz)"),
    ("zmodem.progress", "Transferring...", "正在传输..."),
    (
        "zmodem.completed",
        "ZMODEM transfer completed",
        "ZMODEM 传输完成",
    ),
    (
        "zmodem.cancelled",
        "ZMODEM transfer cancelled",
        "ZMODEM 传输已取消",
    ),
    ("zmodem.failed", "ZMODEM transfer failed", "ZMODEM 传输失败"),
    (
        "zmodem.save_downloads",
        "Save to Downloads",
        "保存到下载目录",
    ),
    ("zmodem.choose_folder", "Choose Folder...", "选择文件夹..."),
    ("zmodem.choose_files", "Choose Files...", "选择文件..."),
    ("zmodem.dir_upload", "UPLOAD", "上传"),
    ("zmodem.dir_download", "DOWNLOAD", "下载"),
    (
        "zmodem.receive_failed",
        "ZMODEM receive failed",
        "ZMODEM 接收失败",
    ),
    (
        "zmodem.send_failed",
        "ZMODEM send failed",
        "ZMODEM 发送失败",
    ),
    (
        "zmodem.select_folder_prompt",
        "Select ZMODEM download folder",
        "选择 ZMODEM 下载保存目录",
    ),
    (
        "zmodem.select_file_prompt",
        "Select file to send via ZMODEM",
        "选择通过 ZMODEM 发送的文件",
    ),
    // Keys & Audit & Library
    ("key.title", "SSH Keys", "SSH 密钥"),
    (
        "key.subtitle",
        "Your identities. Your files. Always under your control.",
        "集中管理本地私钥路径引用，私钥内容始终由你掌控。",
    ),
    (
        "key.hint",
        "References to external key files. Key material stays outside the vault; authentication is handled by OpenSSH.",
        "仅保存外部私钥文件的路径引用，不会读取、导入或复制私钥内容，身份认证由 OpenSSH 完成。",
    ),
    ("key.add", "Register Key", "添加密钥"),
    ("key.name", "Key Name", "密钥名称"),
    ("key.path", "Private Key Path", "私钥路径"),
    (
        "key.empty_title",
        "Your keychain is empty",
        "暂未添加 SSH 密钥",
    ),
    (
        "key.empty_detail",
        "Add an existing private key path. No keys are generated, uploaded, or copied into the database.",
        "添加本机已有的私钥文件路径。应用不会生成、上传或向数据库写入私钥正文。",
    ),
    ("key.path_only", "Path Only", "仅引用路径"),
    (
        "key.name_placeholder",
        "Workstation key",
        "例如：工作站默认密钥",
    ),
    (
        "key.path_placeholder",
        "Absolute private key path",
        "输入私钥文件的绝对路径",
    ),
    (
        "key.choose_file",
        "Choose private key file...",
        "选择私钥文件...",
    ),
    (
        "key.editor_hint",
        "Only the path is saved. The app never imports or displays private key contents. Changing this reference does not rewrite hosts.",
        "仅保存文件路径，不会读取或展示私钥内容；修改此引用不会自动改写已有主机配置。",
    ),
    (
        "key.missing_err",
        "This key reference no longer exists.",
        "该密钥引用已不存在。",
    ),
    (
        "key.choose_failed",
        "Could not choose a private key",
        "选择私钥文件失败",
    ),
    ("audit.title", "Audit Events", "审计记录"),
    (
        "audit.subtitle",
        "A local record of what actually happened.",
        "记录本地连接、命令发送、文件传输与配置的真实操作轨迹。",
    ),
    (
        "audit.hint",
        "Latest 200 persisted audit records · newest first · outcomes are recorded facts",
        "展示最近 200 条本地持久化审计记录 · 按时间倒序排列",
    ),
    ("audit.empty", "No audit events recorded", "暂无审计记录"),
    (
        "audit.empty_detail",
        "Actual session, command, and vault actions appear here as they are recorded.",
        "会话连接、命令执行、文件传输及配置变更的真实记录都会显示在这里。",
    ),
    ("audit.local_workspace", "Local Workspace", "本地工作区"),
    ("audit.removed_host", "Removed Host", "已移除主机"),
    ("audit.outcome_prefix", "Outcome", "结果"),
    (
        "audit.load_failed",
        "Could not load audit events",
        "加载审计记录失败",
    ),
    ("audit.show_details", "Show Details", "显示详情"),
    ("audit.back_to_settings", "Back to Settings", "返回设置"),
    ("audit.latest_label", "Latest Activity", "最新审计消息"),
    (
        "audit.details_subtitle",
        "Complete local audit trail of sessions, commands, file transfers, and workspace actions.",
        "查看本地持久化的全部会话、命令、文件传输与工作区操作审计明细。",
    ),
    ("audit.total_records_prefix", "Total", "共"),
    ("audit.records_unit", "records", "条记录"),
    ("audit.load_more", "Load More (+200)", "加载更多（+200）"),
    (
        "audit.all_loaded",
        "All history loaded",
        "已加载全部历史记录",
    ),
    ("library.editor_create", "Create Item", "新建条目"),
    ("library.editor_edit", "Edit Item", "编辑条目"),
    ("library.editor_delete", "Remove Item?", "确认移除条目？"),
    ("library.save_item", "Save Item", "保存条目"),
    (
        "library.delete_forward_hint",
        "The owned forwarding process will be stopped before removing this local definition.",
        "移除该本地定义前，将先停止由本应用托管的转发进程。",
    ),
    (
        "library.delete_item_hint",
        "This removes only the local record. External key files and host identity paths are not changed.",
        "此操作仅删除本地记录，不会修改外部私钥文件或已配置的主机路径。",
    ),
    (
        "library.removed_notice",
        "Local record removed. External files were not changed.",
        "已移除本地记录，外部文件未受影响。",
    ),
    (
        "library.edited_gone",
        "This item was removed while being edited. Cancel and create a new item instead.",
        "该条目在编辑期间已被移除，请取消后重新创建。",
    ),
    // AI CLI Selector & Assistant
    ("ai.title", "AI Assistant", "AI 助手"),
    (
        "ai.ask_placeholder",
        "Ask AI about terminal output or commands...",
        "向 AI 提问关于终端输出或命令的问题...",
    ),
    ("ai.send", "Send", "发送"),
    ("ai.stop", "Stop", "停止"),
    ("ai.clear", "Clear Chat", "清空回复"),
    ("ai.cli_selector", "AI CLI Provider", "AI CLI 工具"),
    ("ai.cli_auto", "Auto Detect", "自动检测 CLI"),
    ("ai.cli_custom", "Custom Executable", "自定义路径"),
    (
        "ai.cli_executable",
        "CLI Executable Path",
        "CLI 可执行文件路径",
    ),
    (
        "ai.cli_executable_placeholder",
        "Leave blank for auto-detection, or specify a custom executable path",
        "默认留空（按所选工具自动检测），或填写自定义可执行文件路径",
    ),
    ("ai.detected_clis", "Detected CLIs", "已检测到的 CLI"),
    (
        "ai.no_cli_found",
        "No supported AI CLI detected in PATH",
        "未在 PATH 中检测到受支持的 AI CLI",
    ),
    (
        "ai.attach_terminal",
        "Include Terminal Context",
        "附带终端上下文",
    ),
    (
        "ai.redact_notice",
        "Secrets are automatically redacted before sending",
        "敏感凭据在发送前会自动脱敏",
    ),
    ("ai.advisory_only", "Advisory Only", "仅提供建议"),
    ("ai.isolation_verified", "Verified Read-Only", "受控只读"),
    ("ai.isolation_unisolated", "Unisolated", "未隔离"),
    (
        "ai.allow_unisolated_label",
        "Allow unisolated AI CLIs (High Risk)",
        "允许运行未隔离的 AI CLI（高风险）",
    ),
    (
        "ai.allow_unisolated_desc",
        "Default blocks CLIs without verified read-only/tool-disabled flags (Gemini, Aider, OpenCode, Copilot, custom CLIs). Enabling this lets those CLIs access files or run tools with your user permissions.",
        "默认禁止运行无法校验只读/禁工具边界的 CLI（如 Gemini、Aider、OpenCode、Copilot 或自定义 CLI）。开启后这些 CLI 可能以当前用户权限访问文件或调用工具，请谨慎启用。",
    ),
    (
        "ai.unisolated_blocked_hint",
        "Current CLI is unisolated and blocked by default. Switch to a verified read-only CLI (Qoder / Claude / Codex) or explicitly enable high-risk opt-in in Settings.",
        "当前 CLI 处于未隔离等级，默认已阻断。请切换为受控只读 CLI（Qoder / Claude / Codex），或在「设置」中显式开启高风险放行。",
    ),
    ("ai.check_cli", "Check CLI", "检测 CLI"),
    ("ai.question_label", "What can we help with?", "提问内容"),
    (
        "ai.question_placeholder",
        "Describe the problem or maintenance task...",
        "描述遇到的问题或需要排查的运维任务...",
    ),
    (
        "ai.context_label",
        "Context to Share (Review Required)",
        "共享上下文（需人工审核）",
    ),
    (
        "ai.context_placeholder",
        "Paste logs or attach the active terminal output. Review and remove sensitive information before sending.",
        "粘贴日志或点击下方按钮附带当前终端输出，发送前请检查并移除敏感信息。",
    ),
    ("ai.quick_health", "Health Check", "服务器体检"),
    ("ai.quick_diagnose", "Diagnose Error", "日志故障诊断"),
    (
        "ai.health_prompt",
        "Help me check this server's health. Explain the evidence, propose read-only diagnostics, and list any uncertainty. Do not execute anything.",
        "请帮我检查这台服务器的运行健康状况：说明诊断依据，给出只读排查命令建议，并列出不确定项。请勿执行任何操作。",
    ),
    (
        "ai.diagnose_prompt",
        "Diagnose the error in the provided logs. Separate evidence from hypotheses, propose the smallest fix, verification steps and rollback. Do not execute anything.",
        "请根据提供的日志排查报错原因：区分事实依据与推测，给出最小改动修复方案、验证步骤及回滚方案。请勿执行任何操作。",
    ),
    ("ai.review_request", "Review Request", "审核请求"),
    (
        "ai.confirm_send_prefix",
        "Confirm the visible question and context may be sent to",
        "请确认上方问题与上下文可发送至",
    ),
    (
        "ai.confirm_send_suffix",
        "It does not authorize any terminal commands.",
        "此操作不会授权执行任何终端命令。",
    ),
    ("ai.approve_ask", "Approve & Ask", "确认并提问"),
    ("ai.response_badge", "AI Response", "AI 回复"),
    ("ai.reviewed_cmd_label", "Reviewed Command", "已审核命令"),
    (
        "ai.reviewed_cmd_placeholder",
        "Paste a reviewed command here",
        "请先人工核对，再粘贴待执行的命令",
    ),
    (
        "ai.reviewed_cmd_hint",
        "Copy a suggestion here only after reviewing it. Press Enter to review target & command, Shift+Enter for a newline. AI never runs commands itself.",
        "仅在人工确认后将建议命令粘贴到此处。按 Enter 打开目标核对确认窗，Shift+Enter 换行；AI 绝不会自动执行。",
    ),
    (
        "ai.review_target_cmd",
        "Review Target & Command",
        "审核目标与命令",
    ),
    (
        "ai.initial_status",
        "Advisory mode · No tools · Approval required",
        "建议模式 · 无自动执行权限 · 需人工确认",
    ),
    ("ai.active_cli_prefix", "Active", "当前生效"),
    ("ai.selected_cli_prefix", "Selected AI CLI", "已选择 AI CLI"),
    (
        "ai.no_active_terminal",
        "No active terminal to read.",
        "当前没有活跃终端可供读取。",
    ),
    (
        "ai.only_sent_prefix",
        "Only the question and context above are sent to",
        "仅将上述问题与上下文发送给",
    ),
    (
        "ai.describe_task_err",
        "Describe a task before requesting an analysis.",
        "请先描述需要排查的任务或问题。",
    ),
    (
        "ai.request_changed_err",
        "The request changed. Review the updated context again before sending.",
        "提问或上下文已修改，请重新审核后再发送。",
    ),
    (
        "ai.starting_session",
        "Starting an isolated advisory session...",
        "正在启动隔离的 AI 分析会话...",
    ),
    (
        "ai.checking_cli",
        "Checking configured AI CLI...",
        "正在检测当前配置的 AI CLI...",
    ),
    ("ai.cli_available", "CLI available", "CLI 可用"),
    ("ai.cli_unavailable", "CLI unavailable", "CLI 不可用"),
    (
        "ai.analyzing_suffix",
        "is analyzing the approved context...",
        "正在分析已批准的上下文...",
    ),
    (
        "ai.cancelled_startup",
        "Analysis cancelled during startup. No prompt was submitted.",
        "已在启动阶段取消分析，未提交任何提示词。",
    ),
    ("ai.cancel_failed", "Cancellation failed", "取消失败"),
    (
        "ai.start_failed",
        "Could not start AI CLI",
        "启动 AI CLI 失败",
    ),
    ("ai.error_prefix", "AI error", "AI 错误"),
    (
        "ai.done_ok",
        "Analysis complete · Verify every suggestion",
        "分析完成 · 请人工核对每条建议",
    ),
    (
        "ai.done_fail",
        "Analysis stopped or failed · See details above",
        "分析已停止或失败 · 请查看上方详情",
    ),
    (
        "ai.cancelled_ok",
        "Analysis cancelled. No terminal action was authorized.",
        "分析已取消，未授权任何终端操作。",
    ),
    (
        "ai.cancelling_startup",
        "Cancellation requested; stopping startup...",
        "已请求取消，正在停止启动...",
    ),
    (
        "ai.choose_failed",
        "Could not choose AI CLI executable",
        "选择 AI CLI 可执行文件失败",
    ),
    // Theme & Wallpaper
    ("theme.title", "Appearance & Theme", "外观与主题"),
    ("theme.mode", "Color Theme", "颜色主题"),
    ("theme.system", "Follow System", "跟随系统"),
    ("theme.dark", "Dark", "深色"),
    ("theme.light", "Light", "浅色"),
    ("theme.wallpaper", "Terminal Wallpaper", "终端背景图"),
    ("theme.choose_wallpaper", "Choose Image", "选择图片"),
    ("theme.clear_wallpaper", "Clear Wallpaper", "清除背景图"),
    ("theme.opacity", "Wallpaper Opacity", "背景透明度"),
    ("theme.language", "Interface Language", "界面语言"),
    // Settings Sections & Shortcuts
    (
        "settings.subtitle",
        "Customize appearance, terminal behavior, AI tools, and updates.",
        "自定义外观主题、终端行为、AI CLI 工具与软件更新配置。",
    ),
    (
        "settings.section_terminal",
        "Terminal & Session Recording",
        "终端与会话录制",
    ),
    (
        "settings.section_window",
        "Window, Tray & Shortcuts",
        "窗口、托盘与快捷键",
    ),
    (
        "settings.section_workspace",
        "Local Workspace",
        "本地工作区",
    ),
    ("settings.data_dir", "Data Directory", "数据存储目录"),
    (
        "settings.data_dir_hint",
        "Workspace records, audit history and known_hosts are stored locally. Private key contents are never stored here.",
        "主机配置、审计记录与 known_hosts 均保存在本地。私钥文件内容绝不会存入此目录，请妥善保护并定期备份。",
    ),
    (
        "settings.copy_dir_path",
        "Copy Directory Path",
        "复制目录路径",
    ),
    (
        "settings.data_dir_copied",
        "Data directory path copied.",
        "已复制数据目录路径。",
    ),
    (
        "settings.change_data_dir",
        "Choose & Migrate Directory...",
        "选择并迁移目录...",
    ),
    (
        "settings.reset_data_dir",
        "Reset to Default",
        "恢复默认目录",
    ),
    (
        "settings.choose_data_dir_prompt",
        "Choose workspace data directory",
        "选择新的数据存储目录",
    ),
    (
        "settings.data_dir_migrate_hint",
        "Choosing a new folder automatically migrates workspace data, credentials, known_hosts, and logs non-destructively.",
        "选择新目录后将自动无损迁移工作区数据库、凭据、known_hosts 与日志等文件，原目录内容将安全保留作为备份。",
    ),
    (
        "settings.data_dir_same",
        "Selected directory is already the current data directory.",
        "所选目录与当前数据存储目录相同，无需迁移。",
    ),
    (
        "settings.data_dir_nested_err",
        "Target directory cannot be inside the current data directory.",
        "目标目录不能位于当前数据目录内部。",
    ),
    (
        "settings.data_dir_parent_err",
        "Target directory cannot be an ancestor of the current data directory.",
        "目标目录不能是当前数据目录的上级目录。",
    ),
    (
        "settings.data_dir_env_notice",
        "Note: NEBULATERM_DATA_DIR / AI_SSH_DATA_DIR environment variable is set and will take precedence on next launch.",
        "提示：检测到已设置环境变量 NEBULATERM_DATA_DIR / AI_SSH_DATA_DIR，下次启动时将优先使用环境变量指定的目录。",
    ),
    (
        "settings.data_dir_env_locked",
        "Isolated workspace active via NEBULATERM_DATA_DIR / AI_SSH_DATA_DIR: directory migration and reset are disabled so the default startup configuration is not altered. Adjust or clear the environment variable to change directories.",
        "当前处于环境变量 NEBULATERM_DATA_DIR / AI_SSH_DATA_DIR 指定的隔离工作区，已禁用目录迁移与恢复默认以免改写普通启动配置；如需更改目录请调整或移除环境变量。",
    ),
    ("settings.saved_notice", "Settings saved.", "设置已保存。"),
    (
        "workspace.draft_workspace_changed",
        "Workspace directory changed since this form was opened; saving was rejected to protect the new workspace. Close and reopen the editor.",
        "该表单打开后所属工作区目录已切换，已拒绝保存以保护新工作区数据。请关闭后在当前工作区重新编辑。",
    ),
    (
        "settings.choose_log_dir",
        "Select session log directory",
        "选择会话日志保存目录",
    ),
    (
        "settings.choose_wallpaper_failed",
        "Could not choose wallpaper",
        "选择背景图片失败",
    ),
    ("settings.shortcut_new_win", "New Window", "新建窗口"),
    ("settings.shortcut_hosts", "Search Hosts", "搜索主机"),
    (
        "settings.shortcut_local_term",
        "Local Terminal",
        "新建本地终端",
    ),
    ("settings.shortcut_ai", "AI Assistant", "切换 AI 助手"),
    ("settings.shortcut_next_tab", "Next Terminal", "切换标签页"),
    ("settings.shortcut_close_tab", "Close Terminal", "关闭终端"),
    // Tray & Multi-Window
    ("window.new_window", "New Window", "新建窗口"),
    (
        "window.minimize_to_tray",
        "Minimize to Tray",
        "最小化到托盘",
    ),
    (
        "window.tray_keep_alive",
        "Keep Running in System Tray",
        "关闭窗口时保留系统托盘",
    ),
    ("window.show_window", "Show NebulaTerm", "显示主窗口"),
    ("window.quit_app", "Quit NebulaTerm", "退出 NebulaTerm"),
    (
        "window.confirm_exit",
        "Active sessions exist. Minimize to tray or quit?",
        "仍有活跃会话，选择最小化到托盘还是退出？",
    ),
    // Updater
    ("updater.title", "Software Updates", "软件更新"),
    ("updater.check", "Check for Updates", "检查更新"),
    ("updater.checking", "Checking...", "正在检查更新..."),
    (
        "updater.up_to_date",
        "You are up to date",
        "当前已是最新版本",
    ),
    ("updater.available", "Update Available", "发现新版本"),
    ("updater.download", "Download", "下载更新"),
    ("updater.install", "Install & Restart", "安装并重启"),
    ("updater.repo_url", "Update Repository URL", "更新仓库地址"),
    ("updater.error", "Update check failed", "检查更新失败"),
    ("updater.current_version", "Current Version", "当前版本"),
    ("updater.latest_version", "Latest Version", "最新版本"),
    ("updater.open_release", "Open Release", "打开版本页"),
    ("updater.downloaded_prefix", "Downloaded", "已下载至"),
    (
        "updater.verified_prefix",
        "Verified (Ed25519 + SHA-256)",
        "验签通过 (Ed25519 + SHA-256)",
    ),
    (
        "updater.unsigned_release_blocked",
        "This release is missing SHA256SUMS.txt or Ed25519 signature (SHA256SUMS.txt.sig); one-click download and installation are disabled.",
        "该版本缺少 SHA256SUMS.txt 或 Ed25519 签名（SHA256SUMS.txt.sig），已禁止一键下载与安装。",
    ),
    ("updater.downloading_prefix", "Downloading", "正在下载"),
    (
        "updater.download_failed",
        "Update download failed",
        "更新下载失败",
    ),
    // Confirmation & Conflict Banners
    (
        "confirm.import_title",
        "Import workspace records?",
        "确认导入工作区配置？",
    ),
    (
        "confirm.migrate_dir_title",
        "Migrate Workspace Data Directory?",
        "确认迁移数据存储目录？",
    ),
    (
        "confirm.switch_dir_title",
        "Switch to Existing Workspace Directory?",
        "确认切换至已有数据目录？",
    ),
    (
        "confirm.send_title",
        "Review before execution",
        "执行前人工审核",
    ),
    (
        "confirm.broadcast_title",
        "Review broadcast before execution",
        "广播执行前人工核对",
    ),
    ("confirm.send_target", "Target", "目标终端"),
    ("confirm.broadcast_targets", "Broadcast targets", "广播目标"),
    ("confirm.broadcast_sessions_unit", "sessions", "个会话"),
    (
        "confirm.broadcast_confirm",
        "Confirm Broadcast",
        "确认广播发送",
    ),
    (
        "confirm.send_warning",
        "This sends the exact command to the selected terminal. Confirm it is at a shell prompt. Commands may change or delete remote data; AI output is not trusted.",
        "该操作将把上述完整命令直接发送至选定终端并执行。请确认终端处于 Shell 提示符状态，命令可能会修改或删除远程数据，切勿盲信 AI 输出。",
    ),
    (
        "confirm.broadcast_warning",
        "This sends the exact script below to every listed terminal session. Confirm all targets are ready at a shell prompt before proceeding.",
        "该操作将把下方完整脚本同时发送至上述全部终端会话并执行。请逐一核对目标列表并确认各终端处于 Shell 提示符状态。",
    ),
    (
        "confirm.host_key_title",
        "Verify SSH Host Fingerprint",
        "确认 SSH 主机公钥指纹",
    ),
    ("confirm.host_key_host", "Target Host", "目标主机"),
    (
        "confirm.host_key_hint",
        "This host is not yet in your local known_hosts file. Verify the fingerprint below before trusting it.",
        "本地 known_hosts 中尚无该主机记录。请核对下方主机指纹后再决定是否信任并继续连接。",
    ),
    ("confirm.host_key_trust", "Trust & Connect", "信任并连接"),
    ("confirm.host_key_reject", "Reject", "拒绝连接"),
    (
        "confirm.host_key_trusted_notice",
        "Host key trusted; continuing SSH authentication...",
        "已信任主机公钥，正在继续 SSH 身份验证...",
    ),
    (
        "confirm.host_key_rejected_notice",
        "Host key rejected; connection aborted.",
        "已拒绝未知主机公钥，连接已中止。",
    ),
    ("conflict.reload", "Reload from Disk", "从磁盘重新加载"),
    ("conflict.merge", "Merge & Save", "合并并保存"),
];

pub fn try_tr(lang: Lang, key: &str) -> Option<&'static str> {
    TRANSLATIONS
        .iter()
        .find(|(entry_key, _, _)| *entry_key == key)
        .map(|(_, en, zh)| match lang {
            Lang::En => *en,
            Lang::Zh => *zh,
        })
}

pub fn tr(lang: Lang, key: &str) -> &str {
    try_tr(lang, key).unwrap_or(key)
}

pub fn tr_code<'a>(lang_code: &str, key: &'a str) -> &'a str {
    tr(Lang::from_code(lang_code), key)
}

pub fn all_keys() -> impl Iterator<Item = &'static str> {
    TRANSLATIONS.iter().map(|(key, _, _)| *key)
}

/// 将内置默认分组名（`Personal`）在中文模式下展示为“默认分组”，用户自定义分组原样返回。
pub fn display_group_name<'a>(lang: Lang, group: &'a str) -> Cow<'a, str> {
    if group == "Personal" {
        Cow::Borrowed(tr(lang, "group.personal"))
    } else {
        Cow::Borrowed(group)
    }
}

/// 将审计事件 `action` 标识符本地化为可读名称。
pub fn audit_action_label<'a>(lang: Lang, action: &'a str) -> Cow<'a, str> {
    if lang == Lang::En {
        return Cow::Borrowed(action);
    }
    let label = match action {
        "session.open" => "会话打开",
        "host_key.trust" => "信任主机指纹",
        "rdp.launch" => "启动 RDP",
        "command.send" => "发送命令",
        "command.broadcast" => "广播命令",
        "sftp" => "SFTP 操作",
        "sftp.drop_upload" => "拖拽上传",
        "sftp.edit_open" => "打开远程文件",
        "sftp.edit_save" => "保存远程文件",
        "key.save" => "保存密钥",
        "key.delete" => "删除密钥",
        "snippet.save" => "保存快捷命令",
        "snippet.delete" => "删除快捷命令",
        "forward.save" => "保存端口转发",
        "forward.delete" => "删除端口转发",
        "forward.start" => "启动隧道",
        "forward.stop" => "停止隧道",
        "forward.exit" => "隧道退出",
        "forward.auto_start" => "自动启动隧道",
        "forward.auto_stop" => "自动停止隧道",
        "host.delete" => "删除主机",
        "group.create" => "新建分组",
        "workspace.import" => "导入工作区",
        "workspace.merge" => "合并工作区",
        "workspace.migrate_dir" => "迁移数据目录",
        "settings.save" => "保存设置",
        "ai.cli_select" => "切换 AI CLI",
        "ai.request" => "发起 AI 请求",
        "ai.start" => "启动 AI 分析",
        "ai.finish" => "完成 AI 分析",
        _ => return Cow::Borrowed(action),
    };
    Cow::Borrowed(label)
}

/// 将常见审计结果文本映射为本地化描述。
pub fn audit_outcome_label<'a>(lang: Lang, outcome: &'a str) -> Cow<'a, str> {
    if lang == Lang::En {
        return Cow::Borrowed(outcome);
    }
    let label = match outcome {
        "started" => "已启动",
        "connected" => "已连接",
        "opened" => "已打开",
        "saved" => "已保存",
        "created" => "已创建",
        "updated" => "已更新",
        "removed" => "已移除",
        "stopped" => "已停止",
        "completed" => "已完成",
        "failed" => "失败",
        "cancelled" => "已取消",
        "starting" => "正在启动",
        "loaded" => "已加载",
        "migrated" => "已迁移",
        "switched" => "已切换",
        "trusted" => "已信任",
        "rejected" => "已拒绝",
        "failed or cancelled" => "失败或已取消",
        "process started; authentication pending" => "进程已启动；等待认证",
        "process started; readiness unverified" => "进程已启动；监听状态未验证",
        "process started on SSH connect" => "连接 SSH 时自动启动",
        "stopped on SSH disconnect" => "断开 SSH 时自动停止",
        "process exited" => "进程已退出",
        "failed; see process diagnostics" => "失败；请查看进程诊断信息",
        "sent to terminal" => "已发送至终端",
        "sent to terminal; verify output" => "已发送至终端；请确认输出",
        "sent to open sessions" => "已发送至全部活跃会话",
        "completed; refresh failed" => "已完成；目录刷新失败",
        "completed; refresh cancelled" => "已完成；目录刷新已取消",
        "saved; owned tunnels stopped; saved password cleared" => {
            "已保存；关联隧道已停止；已保存密码已清除"
        }
        _ => return Cow::Borrowed(outcome),
    };
    Cow::Borrowed(label)
}

/// 将来自 `core_model` 等底层模块的英文校验错误映射为简体中文提示。
pub fn localize_validation_error<'a>(lang: Lang, msg: &'a str) -> Cow<'a, str> {
    if lang == Lang::En {
        return Cow::Borrowed(msg);
    }
    let localized = match msg {
        "Host name is required" => "请输入主机名称",
        "Serial port configuration is required" => "请完善串口设备配置",
        "Enter a valid serial port name" => "请输入有效的串口设备名",
        "Baud rate must be greater than 0" => "波特率必须大于 0",
        "Data bits must be between 5 and 8" => "数据位必须在 5 到 8 之间",
        "Stop bits must be 1 or 2" => "停止位必须为 1 或 2",
        "Port must be between 1 and 65535" => "端口必须为 1 到 65535 之间的数字",
        "Enter a valid hostname or IP address" => "请输入有效的主机名或 IP 地址",
        "Invalid username" => "用户名格式无效",
        "Invalid RDP domain" => "RDP 域名格式无效",
        "Invalid jump host; use user@host:port" => "跳板机格式无效，请使用 user@host:port 格式",
        "Invalid jump host" => "跳板机地址无效",
        "Invalid identity file path" => "私钥文件路径无效",
        "Key name is required and cannot contain control characters." => {
            "请输入密钥名称，且不能包含控制字符。"
        }
        "Choose an external private key file using an absolute path." => {
            "请选择外部私钥文件的绝对路径。"
        }
        "Snippet name is required and cannot contain control characters." => {
            "请输入命令名称，且不能包含控制字符。"
        }
        "Enter a command to save." => "请输入要保存的命令内容。",
        "Commands cannot contain terminal control characters." => "命令中不能包含终端控制字符。",
        "Name and SSH host are required" => "请输入隧道名称并选择关联的 SSH 主机",
        "Bind port must be between 1 and 65535" => "本地绑定端口必须为 1 到 65535 之间的数字",
        "Target port must be between 1 and 65535" => "目标端口必须为 1 到 65535 之间的数字",
        _ => return Cow::Borrowed(msg),
    };
    Cow::Borrowed(localized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn language_code_parsing_and_toggle() {
        assert_eq!(Lang::from_code("zh"), Lang::Zh);
        assert_eq!(Lang::from_code("zh-CN"), Lang::Zh);
        assert_eq!(Lang::from_code("ZH_Hans"), Lang::Zh);
        assert_eq!(Lang::from_code("en"), Lang::En);
        assert_eq!(Lang::from_code("en-US"), Lang::En);
        assert_eq!(Lang::from_code(""), Lang::Zh);
        assert_eq!(Lang::default(), Lang::Zh);
        assert_eq!(Lang::En.toggle(), Lang::Zh);
        assert_eq!(Lang::Zh.toggle(), Lang::En);
    }

    #[test]
    fn all_translation_keys_are_unique_and_populated_for_en_and_zh() {
        let mut seen = HashSet::new();
        for key in all_keys() {
            assert!(seen.insert(key), "Duplicate i18n key: {key}");
            let en = try_tr(Lang::En, key).expect("English translation missing");
            let zh = try_tr(Lang::Zh, key).expect("Chinese translation missing");
            assert!(!en.trim().is_empty(), "Empty EN value for {key}");
            assert!(!zh.trim().is_empty(), "Empty ZH value for {key}");
        }
        assert!(seen.len() >= 180);
        for prefix in [
            "app.",
            "nav.",
            "common.",
            "group.",
            "host.",
            "protocol.",
            "password.",
            "terminal.",
            "snippet.",
            "broadcast.",
            "monitor.",
            "process.",
            "tunnel.",
            "files.",
            "zmodem.",
            "key.",
            "audit.",
            "library.",
            "ai.",
            "theme.",
            "settings.",
            "window.",
            "updater.",
            "confirm.",
            "conflict.",
        ] {
            assert!(
                seen.iter().any(|k| k.starts_with(prefix)),
                "Missing coverage for prefix {prefix}"
            );
        }
    }

    #[test]
    fn unknown_key_falls_back_to_key_and_helpers_translate_zh() {
        assert_eq!(tr(Lang::En, "missing.key"), "missing.key");
        assert_eq!(tr_code("zh-CN", "nav.hosts"), "主机");
        assert_eq!(display_group_name(Lang::Zh, "Personal"), "默认分组");
        assert_eq!(display_group_name(Lang::Zh, "Ops"), "Ops");
        assert_eq!(audit_action_label(Lang::Zh, "session.open"), "会话打开");
        assert_eq!(audit_outcome_label(Lang::Zh, "completed"), "已完成");
        assert_eq!(
            localize_validation_error(Lang::Zh, "Host name is required"),
            "请输入主机名称"
        );
    }
}
