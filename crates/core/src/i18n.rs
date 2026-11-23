//! 英文与简体中文国际化翻译表与查询接口。

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Lang {
    #[default]
    En,
    Zh,
}

impl Lang {
    pub fn from_code(code: &str) -> Self {
        let normalized = code.trim().to_ascii_lowercase();
        if normalized == "zh"
            || normalized.starts_with("zh-")
            || normalized.starts_with("zh_")
            || normalized == "chinese"
        {
            Self::Zh
        } else {
            Self::En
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
    // Hosts
    ("host.title", "Hosts", "主机列表"),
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
    ("host.search_placeholder", "Search hosts, tags, or ports...", "搜索主机、标签或端口..."),
    ("host.empty", "No hosts configured yet", "暂未配置主机"),
    ("host.import", "Import Hosts", "导入主机"),
    ("host.export", "Export Workspace", "导出工作区"),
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
    ("protocol.flow_hardware", "Hardware (RTS/CTS)", "硬件流控 (RTS/CTS)"),
    ("protocol.flow_software", "Software (XON/XOFF)", "软件流控 (XON/XOFF)"),
    ("protocol.rdp_domain", "RDP Domain", "RDP 域"),
    ("protocol.launch_rdp", "Launch Remote Desktop", "启动远程桌面"),
    // Passwords & Vault
    ("password.label", "Password", "密码"),
    ("password.save_password", "Save Password", "保存密码"),
    ("password.saved_badge", "Password Saved", "已保存密码"),
    ("password.clear_password", "Clear Saved Password", "清除已保存密码"),
    ("password.prompt_title", "Authentication Required", "需要身份验证"),
    ("password.prompt_hint", "Enter password for this host", "请输入此主机的登录密码"),
    ("password.remember", "Remember password securely", "安全记住密码"),
    ("password.vault_unavailable", "Credential vault unavailable", "凭据保险库不可用"),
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
    ("terminal.syntax_highlight", "Command Syntax Highlight", "命令语法高亮"),
    ("terminal.auto_record", "Auto Record Session Logs", "自动录制会话日志"),
    ("terminal.log_dir", "Session Log Directory", "会话日志目录"),
    ("terminal.recording_active", "Recording", "录制中"),
    ("terminal.export_log", "Export Session Log", "导出会话日志"),
    ("terminal.disconnect", "Disconnect", "断开连接"),
    ("terminal.reconnect", "Reconnect", "重新连接"),
    // Quick Commands (Snippets)
    ("snippet.title", "Quick Commands", "快捷命令"),
    ("snippet.add", "New Command", "新建命令"),
    ("snippet.run", "Run in Active Terminal", "在当前终端运行"),
    ("snippet.broadcast", "Broadcast to Selected", "广播到选中终端"),
    ("snippet.name", "Command Name", "命令名称"),
    ("snippet.command", "Command Script", "命令内容"),
    ("snippet.group", "Group", "分组"),
    ("snippet.empty", "No quick commands yet", "暂无快捷命令"),
    // Broadcast
    ("broadcast.title", "Command Broadcast", "命令广播"),
    ("broadcast.enable", "Enable Broadcast Mode", "开启广播模式"),
    ("broadcast.disable", "Disable Broadcast Mode", "关闭广播模式"),
    ("broadcast.select_targets", "Select Target Panes", "选择目标终端"),
    ("broadcast.send_all", "Send to All Active", "发送到全部活跃终端"),
    ("broadcast.active_count", "Broadcast Targets", "广播目标数"),
    // Resource Monitor
    ("monitor.title", "System Resources", "系统资源监控"),
    ("monitor.cpu", "CPU", "处理器"),
    ("monitor.memory", "Memory", "内存"),
    ("monitor.disk", "Disk", "磁盘"),
    ("monitor.network", "Network", "网络"),
    ("monitor.load", "Load Average", "平均负载"),
    ("monitor.uptime", "Uptime", "运行时间"),
    ("monitor.refresh", "Refresh Metrics", "刷新指标"),
    ("monitor.interval", "Sample Interval", "采样间隔"),
    ("monitor.unavailable", "Resource metrics unavailable for this session", "当前会话暂不支持资源监控"),
    // Process Killer
    ("process.title", "Process Manager", "进程管理"),
    ("process.pid", "PID", "进程号"),
    ("process.user", "User", "用户"),
    ("process.cpu", "CPU %", "CPU %"),
    ("process.mem", "MEM %", "内存 %"),
    ("process.command", "Command", "命令行"),
    ("process.kill", "Kill Process", "结束进程"),
    ("process.force_kill", "Force Kill (SIGKILL)", "强制结束 (SIGKILL)"),
    ("process.kill_confirm", "Terminate selected process?", "确认结束选中的进程？"),
    ("process.kill_success", "Process terminated", "进程已结束"),
    ("process.kill_failed", "Failed to terminate process", "结束进程失败"),
    ("process.search", "Filter processes...", "筛选进程..."),
    // Tunnels
    ("tunnel.title", "Port Forwarding", "端口转发"),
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
    ("tunnel.auto_start", "Auto-start on Connect", "连接主机时自动启动"),
    ("tunnel.running", "Running", "运行中"),
    ("tunnel.stopped", "Stopped", "已停止"),
    // Files & Online File Editor
    ("files.title", "SFTP Files", "SFTP 文件管理"),
    ("files.remote_path", "Remote Path", "远程路径"),
    ("files.local_path", "Local Path", "本地路径"),
    ("files.upload", "Upload", "上传"),
    ("files.download", "Download", "下载"),
    ("files.new_folder", "New Folder", "新建文件夹"),
    ("files.rename", "Rename", "重命名"),
    ("files.delete", "Delete", "删除"),
    ("files.edit_file", "Edit File", "在线编辑"),
    ("files.save_file", "Save Remote File", "保存远程文件"),
    ("files.unsaved_changes", "Unsaved changes", "有未保存的修改"),
    ("files.binary_unsupported", "Binary file cannot be edited as text", "二进制文件不支持文本编辑"),
    // ZMODEM
    ("zmodem.title", "ZMODEM Transfer", "ZMODEM 文件传输"),
    ("zmodem.send", "Send File (sz)", "发送文件 (sz)"),
    ("zmodem.receive", "Receive File (rz)", "接收文件 (rz)"),
    ("zmodem.progress", "Transferring...", "正在传输..."),
    ("zmodem.completed", "ZMODEM transfer completed", "ZMODEM 传输完成"),
    ("zmodem.cancelled", "ZMODEM transfer cancelled", "ZMODEM 传输已取消"),
    ("zmodem.failed", "ZMODEM transfer failed", "ZMODEM 传输失败"),
    // Keys & Audit
    ("key.title", "SSH Keys", "SSH 密钥"),
    ("key.add", "Register Key", "添加密钥"),
    ("key.name", "Key Name", "密钥名称"),
    ("key.path", "Private Key Path", "私钥路径"),
    ("audit.title", "Audit Events", "审计记录"),
    ("audit.empty", "No audit events recorded", "暂无审计记录"),
    // AI CLI Selector & Assistant
    ("ai.title", "AI Assistant", "AI 助手"),
    ("ai.ask_placeholder", "Ask AI about terminal output or commands...", "向 AI 提问关于终端输出或命令的问题..."),
    ("ai.send", "Send", "发送"),
    ("ai.stop", "Stop", "停止"),
    ("ai.clear", "Clear Chat", "清空对话"),
    ("ai.cli_selector", "AI CLI Provider", "AI CLI 工具"),
    ("ai.cli_auto", "Auto Detect Installed CLI", "自动检测已安装 CLI"),
    ("ai.cli_custom", "Custom Executable", "自定义可执行文件"),
    ("ai.cli_executable", "CLI Executable Path", "CLI 可执行文件路径"),
    ("ai.detected_clis", "Detected CLIs", "已检测到的 CLI"),
    ("ai.no_cli_found", "No supported AI CLI detected in PATH", "未在 PATH 中检测到受支持的 AI CLI"),
    ("ai.attach_terminal", "Include Terminal Context", "附带终端上下文"),
    ("ai.redact_notice", "Secrets are automatically redacted before sending", "敏感凭据在发送前会自动脱敏"),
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
    // Tray & Multi-Window
    ("window.new_window", "New Window", "新建窗口"),
    ("window.minimize_to_tray", "Minimize to Tray", "最小化到托盘"),
    ("window.tray_keep_alive", "Keep Running in System Tray", "关闭窗口时保留系统托盘"),
    ("window.show_window", "Show Qshell", "显示主窗口"),
    ("window.quit_app", "Quit Qshell", "退出 Qshell"),
    ("window.confirm_exit", "Active sessions exist. Minimize to tray or quit?", "仍有活跃会话，选择最小化到托盘还是退出？"),
    // Updater
    ("updater.title", "Software Updates", "软件更新"),
    ("updater.check", "Check for Updates", "检查更新"),
    ("updater.checking", "Checking for updates...", "正在检查更新..."),
    ("updater.up_to_date", "You are up to date", "当前已是最新版本"),
    ("updater.available", "Update Available", "发现新版本"),
    ("updater.download", "Download Update", "下载更新"),
    ("updater.install", "Install & Restart", "安装并重启"),
    ("updater.repo_url", "Update Repository URL", "更新仓库地址"),
    ("updater.error", "Update check failed", "检查更新失败"),
    ("updater.current_version", "Current Version", "当前版本"),
    ("updater.latest_version", "Latest Version", "最新版本"),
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
        assert_eq!(Lang::from_code(""), Lang::En);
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
        assert!(seen.len() >= 100);
        for prefix in [
            "nav.",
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
            "ai.",
            "theme.",
            "window.",
            "updater.",
        ] {
            assert!(
                seen.iter().any(|k| k.starts_with(prefix)),
                "Missing coverage for prefix {prefix}"
            );
        }
    }

    #[test]
    fn unknown_key_falls_back_to_key() {
        assert_eq!(tr(Lang::En, "missing.key"), "missing.key");
        assert_eq!(tr_code("zh-CN", "nav.hosts"), "主机");
    }
}
