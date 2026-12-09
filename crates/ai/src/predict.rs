//! 纯本地命令预测与离线描述转命令引擎（零网络请求）。
//!
//! 功能组成：
//! - 内置 150+ 条高频运维命令与子命令词典（中英文简述与分类）；
//! - 内置 60+ 条中英文运维意图本地离线词典（附带 [`crate::danger::assess_command`] 静态风险标注）；
//! - [`LocalCommandPredictor`]：融合当前 `scope_key` 命令历史、个人 `Snippet` 与内置词典，
//!   对敏感情景直接返回空候选，并按 `(match_score DESC, last_used_at DESC, use_count DESC, id DESC)`
//!   确定性排序输出 6–8 条候选与行尾内联预览后缀；
//! - [`detect_nl_intent`] 与 [`match_offline_nl_commands`]：在硬性前置排除多行脚本、Shebang、`#` 注释脚本、
//!   敏感凭据与明确 Shell 语法后，纯本地识别自然语言运维描述并匹配离线命令候选。

use crate::danger::{RiskAssessment, assess_command};
use crate::redact::contains_sensitive_cli_input;
use core_model::Snippet;
use std::collections::{HashMap, HashSet};

/// 内置运维命令词典条目。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandDictEntry {
    pub command: &'static str,
    pub zh_desc: &'static str,
    pub en_desc: &'static str,
    pub category: &'static str,
}

/// 供本地命令预测器消费的历史记录条目（由 `workspace_store::CommandHistoryEntry` 映射而来）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRecord {
    pub id: i64,
    pub scope_key: String,
    pub command: String,
    pub use_count: i64,
    pub last_used_at: i64,
}

/// 预测候选来源分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandSource {
    HistoryLocalScope,
    HistoryCrossHost,
    Snippet,
    BuiltinDictionary,
}

/// 单条命令预测候选结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandCandidate {
    pub command: String,
    pub label: String,
    pub zh_desc: String,
    pub en_desc: String,
    pub source: CommandSource,
    pub scope_key: Option<String>,
    /// 若 `command` 严格以当前输入前缀开头，则保留后续可一键采纳的内联补全后缀。
    pub inline_suffix: Option<String>,
    pub match_score: u32,
    pub last_used_at: i64,
    pub use_count: i64,
    pub id: i64,
}

/// 离线自然语言意图转换候选结果（附带静态风险标注）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NlCommandSuggestion {
    pub command: String,
    pub zh_desc: String,
    pub en_desc: String,
    pub score: u32,
    pub risk: RiskAssessment,
}

/// 内置运维命令与子命令词典（180 条）。
pub const BUILTIN_COMMAND_DICT: &[CommandDictEntry] = &[
    // --- 文件系统与目录导航 (16) ---
    CommandDictEntry {
        command: "pwd",
        zh_desc: "显示当前工作目录",
        en_desc: "Print current working directory",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "ls -la",
        zh_desc: "列出所有文件详情（含隐藏文件）",
        en_desc: "List all files with details",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "ls -lh",
        zh_desc: "以人类可读单位列出文件详情",
        en_desc: "List files with human-readable sizes",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "ls -lt",
        zh_desc: "按修改时间倒序列出文件",
        en_desc: "List files sorted by modification time",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "cd ..",
        zh_desc: "返回上一级目录",
        en_desc: "Move to parent directory",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "cd -",
        zh_desc: "切换回上一个工作目录",
        en_desc: "Switch to previous working directory",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "tree -L 2",
        zh_desc: "以树形结构展示两层目录",
        en_desc: "Display directory tree up to 2 levels",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "mkdir -p ",
        zh_desc: "递归创建多级目录",
        en_desc: "Create nested directories recursively",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "cp -a ",
        zh_desc: "保留属性递归复制文件或目录",
        en_desc: "Copy files preserving attributes",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "mv -i ",
        zh_desc: "交互式移动或重命名文件",
        en_desc: "Move or rename files interactively",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "ln -s ",
        zh_desc: "创建软链接（符号链接）",
        en_desc: "Create symbolic link",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "stat ",
        zh_desc: "查看文件元数据与权限时间",
        en_desc: "Display file status and metadata",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "readlink -f ",
        zh_desc: "解析符号链接的最终绝对路径",
        en_desc: "Resolve canonical absolute path",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "file ",
        zh_desc: "识别文件类型与编码",
        en_desc: "Determine file type",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "realpath ",
        zh_desc: "输出规范化绝对路径",
        en_desc: "Print resolved real path",
        category: "filesystem",
    },
    CommandDictEntry {
        command: "touch ",
        zh_desc: "创建空文件或刷新时间戳",
        en_desc: "Create empty file or update timestamp",
        category: "filesystem",
    },
    // --- 磁盘与存储分析 (12) ---
    CommandDictEntry {
        command: "df -h",
        zh_desc: "查看各挂载点磁盘空间占用",
        en_desc: "Report filesystem disk space usage",
        category: "disk",
    },
    CommandDictEntry {
        command: "df -i",
        zh_desc: "查看各挂载点 inode 使用情况",
        en_desc: "Report filesystem inode usage",
        category: "disk",
    },
    CommandDictEntry {
        command: "du -sh *",
        zh_desc: "统计当前目录下各项目总大小",
        en_desc: "Summarize size of items in current directory",
        category: "disk",
    },
    CommandDictEntry {
        command: "du -h --max-depth=1",
        zh_desc: "统计一层子目录磁盘占用",
        en_desc: "Show disk usage one level deep",
        category: "disk",
    },
    CommandDictEntry {
        command: "lsblk -f",
        zh_desc: "列出块设备与文件系统拓扑",
        en_desc: "List block devices and filesystems",
        category: "disk",
    },
    CommandDictEntry {
        command: "blkid",
        zh_desc: "查看块设备 UUID 与分区类型",
        en_desc: "Locate block device attributes",
        category: "disk",
    },
    CommandDictEntry {
        command: "mount | column -t",
        zh_desc: "对齐查看当前已挂载文件系统",
        en_desc: "List mounted filesystems in columns",
        category: "disk",
    },
    CommandDictEntry {
        command: "findmnt",
        zh_desc: "以树形结构查看挂载点",
        en_desc: "List mounted filesystems as a tree",
        category: "disk",
    },
    CommandDictEntry {
        command: "iostat -xz 1",
        zh_desc: "每秒监控磁盘扩展 I/O 性能",
        en_desc: "Monitor extended disk I/O stats",
        category: "disk",
    },
    CommandDictEntry {
        command: "ncdu",
        zh_desc: "交互式分析目录磁盘占用",
        en_desc: "Interactive disk usage analyzer",
        category: "disk",
    },
    CommandDictEntry {
        command: "fuser -v ",
        zh_desc: "查看占用指定文件或端口的进程",
        en_desc: "Identify processes using files or sockets",
        category: "disk",
    },
    CommandDictEntry {
        command: "lsof +L1",
        zh_desc: "查找已删除但仍被进程打开的文件",
        en_desc: "Find unlinked files still held open",
        category: "disk",
    },
    // --- 进程与系统资源 (15) ---
    CommandDictEntry {
        command: "ps aux",
        zh_desc: "查看系统全部运行中进程",
        en_desc: "List all running processes",
        category: "process",
    },
    CommandDictEntry {
        command: "ps -ef",
        zh_desc: "以完整格式列出进程与父进程号",
        en_desc: "List processes in full format",
        category: "process",
    },
    CommandDictEntry {
        command: "ps aux --sort=-%mem | head -n 20",
        zh_desc: "查看内存占用最高的 20 个进程",
        en_desc: "Top 20 processes by memory usage",
        category: "process",
    },
    CommandDictEntry {
        command: "ps aux --sort=-%cpu | head -n 20",
        zh_desc: "查看 CPU 占用最高的 20 个进程",
        en_desc: "Top 20 processes by CPU usage",
        category: "process",
    },
    CommandDictEntry {
        command: "top",
        zh_desc: "实时查看进程与系统资源监控",
        en_desc: "Interactive process and CPU monitor",
        category: "process",
    },
    CommandDictEntry {
        command: "htop",
        zh_desc: "增强型交互式系统监控面板",
        en_desc: "Interactive process viewer",
        category: "process",
    },
    CommandDictEntry {
        command: "free -h",
        zh_desc: "查看内存与 Swap 空间使用情况",
        en_desc: "Display memory and swap usage",
        category: "process",
    },
    CommandDictEntry {
        command: "uptime",
        zh_desc: "查看系统运行时长与平均负载",
        en_desc: "Show system uptime and load averages",
        category: "process",
    },
    CommandDictEntry {
        command: "vmstat 1",
        zh_desc: "每秒输出虚拟内存与 CPU 统计",
        en_desc: "Report virtual memory statistics every second",
        category: "process",
    },
    CommandDictEntry {
        command: "mpstat -P ALL 1",
        zh_desc: "按核监控 CPU 使用率",
        en_desc: "Report per-CPU utilization statistics",
        category: "process",
    },
    CommandDictEntry {
        command: "uname -a",
        zh_desc: "显示内核版本与主机架构信息",
        en_desc: "Print system and kernel information",
        category: "process",
    },
    CommandDictEntry {
        command: "hostnamectl",
        zh_desc: "查看主机名与操作系统详情",
        en_desc: "Inspect hostname and OS metadata",
        category: "process",
    },
    CommandDictEntry {
        command: "timedatectl",
        zh_desc: "查看系统时间、时区与 NTP 同步状态",
        en_desc: "Show system time and NTP status",
        category: "process",
    },
    CommandDictEntry {
        command: "w",
        zh_desc: "查看当前登录用户及其活动进程",
        en_desc: "Show logged-in users and their processes",
        category: "process",
    },
    CommandDictEntry {
        command: "who",
        zh_desc: "列出当前已登录终端用户",
        en_desc: "Show who is logged on",
        category: "process",
    },
    // --- 网络诊断与端口排查 (22) ---
    CommandDictEntry {
        command: "ss -tulpn",
        zh_desc: "查看所有 TCP/UDP 监听端口及进程",
        en_desc: "List listening TCP/UDP sockets and PIDs",
        category: "network",
    },
    CommandDictEntry {
        command: "ss -s",
        zh_desc: "汇总当前 Socket 连接状态统计",
        en_desc: "Display socket usage summary",
        category: "network",
    },
    CommandDictEntry {
        command: "ss -antp",
        zh_desc: "查看全部 TCP 连接与所属进程",
        en_desc: "List all TCP sockets with process info",
        category: "network",
    },
    CommandDictEntry {
        command: "netstat -tulpn",
        zh_desc: "查看监听端口与对应进程",
        en_desc: "Show listening ports and processes",
        category: "network",
    },
    CommandDictEntry {
        command: "ip addr show",
        zh_desc: "查看全部网卡 IP 地址配置",
        en_desc: "Show network interface addresses",
        category: "network",
    },
    CommandDictEntry {
        command: "ip -br addr",
        zh_desc: "简洁展示网卡状态与 IP 地址",
        en_desc: "Show brief interface status and IPs",
        category: "network",
    },
    CommandDictEntry {
        command: "ip route show",
        zh_desc: "查看系统路由表",
        en_desc: "Display kernel routing table",
        category: "network",
    },
    CommandDictEntry {
        command: "ip neigh",
        zh_desc: "查看 ARP / NDP 邻居缓存表",
        en_desc: "Show ARP/NDP neighbor entries",
        category: "network",
    },
    CommandDictEntry {
        command: "ping -c 4 ",
        zh_desc: "发送 4 个 ICMP 包测试网络连通性",
        en_desc: "Send 4 ICMP echo requests",
        category: "network",
    },
    CommandDictEntry {
        command: "traceroute ",
        zh_desc: "追踪数据包到目标主机的路由跳数",
        en_desc: "Trace network path to host",
        category: "network",
    },
    CommandDictEntry {
        command: "mtr -rw ",
        zh_desc: "持续诊断网络丢包与链路延迟",
        en_desc: "Network diagnostic report with traceroute",
        category: "network",
    },
    CommandDictEntry {
        command: "dig ",
        zh_desc: "查询域名 DNS 解析记录",
        en_desc: "Perform DNS lookup",
        category: "network",
    },
    CommandDictEntry {
        command: "nslookup ",
        zh_desc: "交互/快速查询 DNS 记录",
        en_desc: "Query DNS name servers",
        category: "network",
    },
    CommandDictEntry {
        command: "curl -I ",
        zh_desc: "仅获取 HTTP 响应头",
        en_desc: "Fetch HTTP response headers only",
        category: "network",
    },
    CommandDictEntry {
        command: "curl -sS ",
        zh_desc: "静默请求并在出错时输出错误",
        en_desc: "Silent HTTP request showing errors",
        category: "network",
    },
    CommandDictEntry {
        command: "curl -fsSL ",
        zh_desc: "跟随跳转并在 HTTP 失败时报错",
        en_desc: "Fail on HTTP error and follow redirects",
        category: "network",
    },
    CommandDictEntry {
        command: "wget -O ",
        zh_desc: "下载文件并指定保存路径",
        en_desc: "Download URL to specific output file",
        category: "network",
    },
    CommandDictEntry {
        command: "nc -zv ",
        zh_desc: "探测目标主机 TCP 端口连通性",
        en_desc: "Test TCP port reachability",
        category: "network",
    },
    CommandDictEntry {
        command: "telnet ",
        zh_desc: "测试 TCP 端口连接",
        en_desc: "Connect to remote host port",
        category: "network",
    },
    CommandDictEntry {
        command: "tcpdump -i any -nn ",
        zh_desc: "抓取并显示网络报文",
        en_desc: "Capture packets on all interfaces",
        category: "network",
    },
    CommandDictEntry {
        command: "ethtool ",
        zh_desc: "查询网卡速率、双工与链路状态",
        en_desc: "Query network interface link settings",
        category: "network",
    },
    CommandDictEntry {
        command: "nmcli device status",
        zh_desc: "查看 NetworkManager 网卡状态",
        en_desc: "Show NetworkManager device status",
        category: "network",
    },
    // --- 日志与文本查找处理 (20) ---
    CommandDictEntry {
        command: "cat ",
        zh_desc: "输出文件完整内容",
        en_desc: "Print file contents",
        category: "text",
    },
    CommandDictEntry {
        command: "less ",
        zh_desc: "分页上下翻阅大文件",
        en_desc: "View file interactively page by page",
        category: "text",
    },
    CommandDictEntry {
        command: "head -n 50 ",
        zh_desc: "查看文件前 50 行",
        en_desc: "Show first 50 lines of file",
        category: "text",
    },
    CommandDictEntry {
        command: "tail -n 100 ",
        zh_desc: "查看文件末尾 100 行",
        en_desc: "Show last 100 lines of file",
        category: "text",
    },
    CommandDictEntry {
        command: "tail -f ",
        zh_desc: "实时追踪日志文件新增内容",
        en_desc: "Follow appended log lines in real time",
        category: "text",
    },
    CommandDictEntry {
        command: "grep -rn ",
        zh_desc: "递归搜索文本并显示行号",
        en_desc: "Recursively search text with line numbers",
        category: "text",
    },
    CommandDictEntry {
        command: "grep -in ",
        zh_desc: "忽略大小写搜索文本并显示行号",
        en_desc: "Case-insensitive search with line numbers",
        category: "text",
    },
    CommandDictEntry {
        command: "rg ",
        zh_desc: "使用 ripgrep 高速检索代码或日志",
        en_desc: "Fast recursive text search with ripgrep",
        category: "text",
    },
    CommandDictEntry {
        command: "find . -name \"\"",
        zh_desc: "按文件名模式查找文件",
        en_desc: "Find files matching name pattern",
        category: "text",
    },
    CommandDictEntry {
        command: "find / -type f -size +100M",
        zh_desc: "查找大于 100MB 的大文件",
        en_desc: "Find files larger than 100MB",
        category: "text",
    },
    CommandDictEntry {
        command: "awk '{print $1}' ",
        zh_desc: "提取每行第一列字段",
        en_desc: "Extract first whitespace column",
        category: "text",
    },
    CommandDictEntry {
        command: "sed -n '1,50p' ",
        zh_desc: "打印文件第 1 至 50 行",
        en_desc: "Print lines 1 through 50",
        category: "text",
    },
    CommandDictEntry {
        command: "wc -l ",
        zh_desc: "统计文件行数",
        en_desc: "Count lines in file",
        category: "text",
    },
    CommandDictEntry {
        command: "sort -rn | head",
        zh_desc: "按数值倒序排列并取前几行",
        en_desc: "Sort numerically descending and show top lines",
        category: "text",
    },
    CommandDictEntry {
        command: "uniq -c | sort -rn",
        zh_desc: "统计重复行出现频次并排序",
        en_desc: "Count unique lines sorted by frequency",
        category: "text",
    },
    CommandDictEntry {
        command: "cut -d':' -f1 ",
        zh_desc: "按冒号分隔提取首列",
        en_desc: "Extract first colon-delimited field",
        category: "text",
    },
    CommandDictEntry {
        command: "diff -u ",
        zh_desc: "以统一格式比较两个文件差异",
        en_desc: "Compare files in unified diff format",
        category: "text",
    },
    CommandDictEntry {
        command: "jq .",
        zh_desc: "格式化并校验 JSON 输出",
        en_desc: "Pretty-print and query JSON",
        category: "text",
    },
    CommandDictEntry {
        command: "column -t",
        zh_desc: "按表格列对齐输出文本",
        en_desc: "Format text into aligned columns",
        category: "text",
    },
    CommandDictEntry {
        command: "xargs -I {} ",
        zh_desc: "将标准输入逐行作为参数传入后续命令",
        en_desc: "Build commands from standard input",
        category: "text",
    },
    // --- Systemd 与服务管理 (12) ---
    CommandDictEntry {
        command: "systemctl status ",
        zh_desc: "查看服务运行状态与最近日志",
        en_desc: "Show systemd service status",
        category: "systemd",
    },
    CommandDictEntry {
        command: "systemctl restart ",
        zh_desc: "重启指定 systemd 服务",
        en_desc: "Restart systemd service",
        category: "systemd",
    },
    CommandDictEntry {
        command: "systemctl reload ",
        zh_desc: "平滑重载服务配置",
        en_desc: "Reload systemd service configuration",
        category: "systemd",
    },
    CommandDictEntry {
        command: "systemctl start ",
        zh_desc: "启动指定 systemd 服务",
        en_desc: "Start systemd service",
        category: "systemd",
    },
    CommandDictEntry {
        command: "systemctl stop ",
        zh_desc: "停止指定 systemd 服务",
        en_desc: "Stop systemd service",
        category: "systemd",
    },
    CommandDictEntry {
        command: "systemctl enable --now ",
        zh_desc: "设置开机自启并立即启动服务",
        en_desc: "Enable and start systemd service",
        category: "systemd",
    },
    CommandDictEntry {
        command: "systemctl disable ",
        zh_desc: "取消服务开机自启",
        en_desc: "Disable systemd service autostart",
        category: "systemd",
    },
    CommandDictEntry {
        command: "systemctl list-units --type=service --state=running",
        zh_desc: "列出正在运行的全部服务",
        en_desc: "List running systemd services",
        category: "systemd",
    },
    CommandDictEntry {
        command: "systemctl list-unit-files --state=enabled",
        zh_desc: "列出已启用开机自启的单元",
        en_desc: "List enabled systemd unit files",
        category: "systemd",
    },
    CommandDictEntry {
        command: "systemctl daemon-reload",
        zh_desc: "重新加载 systemd 单元配置",
        en_desc: "Reload systemd manager configuration",
        category: "systemd",
    },
    CommandDictEntry {
        command: "journalctl -u  -n 100 --no-pager",
        zh_desc: "查看指定服务最近 100 条日志",
        en_desc: "Show last 100 journal entries for unit",
        category: "systemd",
    },
    CommandDictEntry {
        command: "journalctl -f",
        zh_desc: "实时滚动查看系统全部日志",
        en_desc: "Follow systemd journal logs",
        category: "systemd",
    },
    // --- 压缩打包与同步 (10) ---
    CommandDictEntry {
        command: "tar -czvf archive.tar.gz ",
        zh_desc: "打包并使用 gzip 压缩目录或文件",
        en_desc: "Create gzip-compressed tar archive",
        category: "archive",
    },
    CommandDictEntry {
        command: "tar -xzvf ",
        zh_desc: "解压 .tar.gz 归档文件",
        en_desc: "Extract gzip-compressed tar archive",
        category: "archive",
    },
    CommandDictEntry {
        command: "tar -tzvf ",
        zh_desc: "预览 .tar.gz 归档内文件列表",
        en_desc: "List contents of tar.gz archive",
        category: "archive",
    },
    CommandDictEntry {
        command: "tar -cjvf archive.tar.bz2 ",
        zh_desc: "使用 bzip2 压缩归档",
        en_desc: "Create bzip2-compressed tar archive",
        category: "archive",
    },
    CommandDictEntry {
        command: "zip -r archive.zip ",
        zh_desc: "递归打包目录为 zip 文件",
        en_desc: "Create zip archive recursively",
        category: "archive",
    },
    CommandDictEntry {
        command: "unzip ",
        zh_desc: "解压 zip 压缩包",
        en_desc: "Extract zip archive",
        category: "archive",
    },
    CommandDictEntry {
        command: "gzip -d ",
        zh_desc: "解压 .gz 压缩文件",
        en_desc: "Decompress gzip file",
        category: "archive",
    },
    CommandDictEntry {
        command: "zcat ",
        zh_desc: "不解压直接查看 .gz 文件内容",
        en_desc: "Print contents of gzip file",
        category: "archive",
    },
    CommandDictEntry {
        command: "zgrep ",
        zh_desc: "直接检索 .gz 压缩日志文件",
        en_desc: "Search pattern inside gzip files",
        category: "archive",
    },
    CommandDictEntry {
        command: "rsync -avz --progress ",
        zh_desc: "增量压缩同步文件并显示进度",
        en_desc: "Sync files incrementally with progress",
        category: "archive",
    },
    // --- SSH 与远程会话 (8) ---
    CommandDictEntry {
        command: "ssh ",
        zh_desc: "连接远程 SSH 主机",
        en_desc: "Open SSH remote session",
        category: "ssh",
    },
    CommandDictEntry {
        command: "ssh -i  ",
        zh_desc: "使用指定私钥连接 SSH 主机",
        en_desc: "Connect via SSH with identity file",
        category: "ssh",
    },
    CommandDictEntry {
        command: "ssh -p  ",
        zh_desc: "指定端口连接 SSH 主机",
        en_desc: "Connect via SSH on custom port",
        category: "ssh",
    },
    CommandDictEntry {
        command: "ssh-keygen -t ed25519",
        zh_desc: "生成 Ed25519 SSH 密钥对",
        en_desc: "Generate Ed25519 SSH key pair",
        category: "ssh",
    },
    CommandDictEntry {
        command: "ssh-copy-id ",
        zh_desc: "将本地公钥追加至远端授权列表",
        en_desc: "Install SSH public key on remote host",
        category: "ssh",
    },
    CommandDictEntry {
        command: "scp -r ",
        zh_desc: "通过 SSH 递归复制文件或目录",
        en_desc: "Copy directories securely over SSH",
        category: "ssh",
    },
    CommandDictEntry {
        command: "sftp ",
        zh_desc: "打开交互式 SFTP 文件传输会话",
        en_desc: "Start interactive SFTP session",
        category: "ssh",
    },
    CommandDictEntry {
        command: "tmux ls",
        zh_desc: "查看后台活跃的 tmux 会话列表",
        en_desc: "List active tmux sessions",
        category: "ssh",
    },
    // --- 用户、权限与防火墙 (12) ---
    CommandDictEntry {
        command: "whoami",
        zh_desc: "显示当前有效用户名",
        en_desc: "Print current username",
        category: "auth",
    },
    CommandDictEntry {
        command: "id",
        zh_desc: "查看当前用户 UID/GID 与所属组",
        en_desc: "Print user and group IDs",
        category: "auth",
    },
    CommandDictEntry {
        command: "groups",
        zh_desc: "显示当前用户所属用户组",
        en_desc: "Print group memberships",
        category: "auth",
    },
    CommandDictEntry {
        command: "last -n 20",
        zh_desc: "查看最近 20 条登录记录",
        en_desc: "Show last 20 user logins",
        category: "auth",
    },
    CommandDictEntry {
        command: "who -b",
        zh_desc: "查看系统最近一次启动时间",
        en_desc: "Show time of last system boot",
        category: "auth",
    },
    CommandDictEntry {
        command: "sudo -i",
        zh_desc: "切换至 root 交互登录环境",
        en_desc: "Start root login shell via sudo",
        category: "auth",
    },
    CommandDictEntry {
        command: "chmod 600 ",
        zh_desc: "设置文件仅所有者可读写（如私钥）",
        en_desc: "Restrict file permissions to owner read/write",
        category: "auth",
    },
    CommandDictEntry {
        command: "chmod +x ",
        zh_desc: "为脚本或程序添加可执行权限",
        en_desc: "Add executable permission to file",
        category: "auth",
    },
    CommandDictEntry {
        command: "chown -R ",
        zh_desc: "递归修改文件与目录所有者",
        en_desc: "Recursively change file owner and group",
        category: "auth",
    },
    CommandDictEntry {
        command: "umask",
        zh_desc: "查看当前默认新建文件权限掩码",
        en_desc: "Display file mode creation mask",
        category: "auth",
    },
    CommandDictEntry {
        command: "ufw status verbose",
        zh_desc: "查看 UFW 防火墙详细状态与规则",
        en_desc: "Show verbose UFW firewall status",
        category: "auth",
    },
    CommandDictEntry {
        command: "iptables -L -n -v",
        zh_desc: "以数字形式查看 iptables 防火墙规则",
        en_desc: "List iptables rules numerically",
        category: "auth",
    },
    // --- 容器与 Docker (15) ---
    CommandDictEntry {
        command: "docker ps",
        zh_desc: "查看正在运行的容器",
        en_desc: "List running Docker containers",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker ps -a",
        zh_desc: "查看全部容器（含已停止）",
        en_desc: "List all Docker containers",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker images",
        zh_desc: "列出本地 Docker 镜像",
        en_desc: "List local Docker images",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker logs -f --tail 100 ",
        zh_desc: "实时查看容器最近 100 行日志",
        en_desc: "Follow last 100 lines of container logs",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker exec -it  /bin/sh",
        zh_desc: "进入容器交互式 Shell",
        en_desc: "Open interactive shell in container",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker inspect ",
        zh_desc: "查看容器或镜像完整 JSON 元数据",
        en_desc: "Display detailed container metadata",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker stats --no-stream",
        zh_desc: "查看容器 CPU/内存/网络实时快照",
        en_desc: "Show snapshot of container resource usage",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker network ls",
        zh_desc: "列出 Docker 网络",
        en_desc: "List Docker networks",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker volume ls",
        zh_desc: "列出 Docker 数据卷",
        en_desc: "List Docker volumes",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker system df",
        zh_desc: "查看 Docker 镜像与容器磁盘占用",
        en_desc: "Show Docker disk usage",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker compose ps",
        zh_desc: "查看 Compose 服务状态",
        en_desc: "List Docker Compose services",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker compose up -d",
        zh_desc: "后台启动 Compose 服务栈",
        en_desc: "Start Compose stack in background",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker compose down",
        zh_desc: "停止并移除 Compose 容器与网络",
        en_desc: "Stop and remove Compose containers",
        category: "docker",
    },
    CommandDictEntry {
        command: "docker compose logs -f",
        zh_desc: "实时聚合查看 Compose 服务日志",
        en_desc: "Follow Docker Compose service logs",
        category: "docker",
    },
    CommandDictEntry {
        command: "podman ps",
        zh_desc: "查看运行中的 Podman 容器",
        en_desc: "List running Podman containers",
        category: "docker",
    },
    // --- Kubernetes 与 Helm (10) ---
    CommandDictEntry {
        command: "kubectl get pods -A",
        zh_desc: "查看全命名空间 Pod 状态",
        en_desc: "List pods across all namespaces",
        category: "k8s",
    },
    CommandDictEntry {
        command: "kubectl get svc -A",
        zh_desc: "查看全命名空间 Service 列表",
        en_desc: "List services across all namespaces",
        category: "k8s",
    },
    CommandDictEntry {
        command: "kubectl get nodes -o wide",
        zh_desc: "查看集群节点详细状态与 IP",
        en_desc: "List cluster nodes with wide details",
        category: "k8s",
    },
    CommandDictEntry {
        command: "kubectl describe pod ",
        zh_desc: "查看 Pod 详情与调度事件",
        en_desc: "Show detailed pod description and events",
        category: "k8s",
    },
    CommandDictEntry {
        command: "kubectl logs -f --tail=100 ",
        zh_desc: "实时查看 Pod 最近 100 行日志",
        en_desc: "Stream last 100 lines of pod logs",
        category: "k8s",
    },
    CommandDictEntry {
        command: "kubectl exec -it  -- /bin/sh",
        zh_desc: "进入 Pod 容器交互式终端",
        en_desc: "Open shell inside Kubernetes pod",
        category: "k8s",
    },
    CommandDictEntry {
        command: "kubectl get events --sort-by=.lastTimestamp",
        zh_desc: "按时间排序查看集群事件",
        en_desc: "List cluster events sorted by time",
        category: "k8s",
    },
    CommandDictEntry {
        command: "kubectl top pods",
        zh_desc: "查看 Pod CPU 与内存消耗",
        en_desc: "Show pod CPU and memory metrics",
        category: "k8s",
    },
    CommandDictEntry {
        command: "kubectl config get-contexts",
        zh_desc: "查看 kubeconfig 集群上下文列表",
        en_desc: "List kubeconfig contexts",
        category: "k8s",
    },
    CommandDictEntry {
        command: "helm list -A",
        zh_desc: "列出全部命名空间已部署的 Helm Release",
        en_desc: "List deployed Helm releases",
        category: "k8s",
    },
    // --- Git 版本控制 (12) ---
    CommandDictEntry {
        command: "git status",
        zh_desc: "查看工作区与暂存区变更状态",
        en_desc: "Show working tree status",
        category: "git",
    },
    CommandDictEntry {
        command: "git log --oneline -n 20",
        zh_desc: "简洁查看最近 20 条提交历史",
        en_desc: "Show last 20 commits in one-line format",
        category: "git",
    },
    CommandDictEntry {
        command: "git diff",
        zh_desc: "查看工作区未暂存代码差异",
        en_desc: "Show unstaged changes",
        category: "git",
    },
    CommandDictEntry {
        command: "git diff --staged",
        zh_desc: "查看已暂存区代码差异",
        en_desc: "Show staged changes",
        category: "git",
    },
    CommandDictEntry {
        command: "git branch -a",
        zh_desc: "列出全部本地与远程分支",
        en_desc: "List local and remote branches",
        category: "git",
    },
    CommandDictEntry {
        command: "git fetch --all --prune",
        zh_desc: "拉取全部远端更新并清理已删分支引用",
        en_desc: "Fetch all remotes and prune stale branches",
        category: "git",
    },
    CommandDictEntry {
        command: "git pull --rebase",
        zh_desc: "变基方式拉取远程更新",
        en_desc: "Pull remote changes with rebase",
        category: "git",
    },
    CommandDictEntry {
        command: "git checkout -b ",
        zh_desc: "创建并切换到新分支",
        en_desc: "Create and switch to new branch",
        category: "git",
    },
    CommandDictEntry {
        command: "git switch ",
        zh_desc: "切换到指定 Git 分支",
        en_desc: "Switch to existing branch",
        category: "git",
    },
    CommandDictEntry {
        command: "git stash list",
        zh_desc: "查看暂存堆栈列表",
        en_desc: "List stashed changes",
        category: "git",
    },
    CommandDictEntry {
        command: "git remote -v",
        zh_desc: "查看远程仓库地址映射",
        en_desc: "Show remote repository URLs",
        category: "git",
    },
    CommandDictEntry {
        command: "git show --stat",
        zh_desc: "查看最新提交改动文件统计",
        en_desc: "Show latest commit stats",
        category: "git",
    },
    // --- Web / 包管理 / 数据库 / 硬件工具 (16) ---
    CommandDictEntry {
        command: "nginx -t",
        zh_desc: "校验 Nginx 配置文件语法",
        en_desc: "Test Nginx configuration syntax",
        category: "ops",
    },
    CommandDictEntry {
        command: "nginx -s reload",
        zh_desc: "平滑重载 Nginx 配置",
        en_desc: "Reload Nginx gracefully",
        category: "ops",
    },
    CommandDictEntry {
        command: "certbot certificates",
        zh_desc: "查看 Let's Encrypt 证书有效期",
        en_desc: "List Certbot SSL certificates and expiry",
        category: "ops",
    },
    CommandDictEntry {
        command: "apt update && apt list --upgradable",
        zh_desc: "刷新 apt 索引并列出可升级包",
        en_desc: "Refresh apt index and list upgrades",
        category: "ops",
    },
    CommandDictEntry {
        command: "apt install -y ",
        zh_desc: "安装 Debian/Ubuntu 软件包",
        en_desc: "Install package via apt",
        category: "ops",
    },
    CommandDictEntry {
        command: "dnf check-update",
        zh_desc: "检查 RHEL/Fedora 可用软件包更新",
        en_desc: "Check for package updates via dnf",
        category: "ops",
    },
    CommandDictEntry {
        command: "yum list installed",
        zh_desc: "列出系统已安装的 RPM 软件包",
        en_desc: "List installed packages via yum",
        category: "ops",
    },
    CommandDictEntry {
        command: "crontab -l",
        zh_desc: "查看当前用户的定时任务列表",
        en_desc: "List user cron jobs",
        category: "ops",
    },
    CommandDictEntry {
        command: "env | sort",
        zh_desc: "按字母序输出当前环境变量",
        en_desc: "Print sorted environment variables",
        category: "ops",
    },
    CommandDictEntry {
        command: "which ",
        zh_desc: "查找命令对应的可执行文件路径",
        en_desc: "Locate command executable in PATH",
        category: "ops",
    },
    CommandDictEntry {
        command: "lscpu",
        zh_desc: "查看 CPU 核心数与架构详情",
        en_desc: "Display CPU architecture information",
        category: "ops",
    },
    CommandDictEntry {
        command: "dmesg -T | tail -n 50",
        zh_desc: "查看带时间戳的最近 50 条内核日志",
        en_desc: "Show last 50 kernel ring buffer messages",
        category: "ops",
    },
    CommandDictEntry {
        command: "mysql -u root -p",
        zh_desc: "交互式输入密码登录 MySQL",
        en_desc: "Connect to MySQL prompting for password",
        category: "ops",
    },
    CommandDictEntry {
        command: "psql -U postgres",
        zh_desc: "以 postgres 用户登录 PostgreSQL",
        en_desc: "Connect to PostgreSQL client",
        category: "ops",
    },
    CommandDictEntry {
        command: "redis-cli ping",
        zh_desc: "测试本地 Redis 服务连通性",
        en_desc: "Ping local Redis server",
        category: "ops",
    },
    CommandDictEntry {
        command: "openssl x509 -in  -noout -text",
        zh_desc: "解析并查看 X.509 SSL 证书详情",
        en_desc: "Inspect X.509 SSL certificate details",
        category: "ops",
    },
];

struct OfflineNlIntentEntry {
    command: &'static str,
    zh_desc: &'static str,
    en_desc: &'static str,
    zh_terms: &'static [&'static str],
    en_terms: &'static [&'static str],
}

/// 内置中英文运维意图本地离线词典（66 条）。
const OFFLINE_NL_DICT: &[OfflineNlIntentEntry] = &[
    OfflineNlIntentEntry {
        command: "df -h",
        zh_desc: "查看各分区磁盘空间占用",
        en_desc: "Check filesystem disk space usage",
        zh_terms: &[
            "查看磁盘空间",
            "磁盘空间",
            "磁盘使用",
            "磁盘占用",
            "硬盘空间",
            "剩余空间",
        ],
        en_terms: &[
            "check disk usage",
            "disk usage",
            "disk space",
            "free disk",
            "filesystem space",
        ],
    },
    OfflineNlIntentEntry {
        command: "df -i",
        zh_desc: "查看磁盘 inode 使用率",
        en_desc: "Check filesystem inode usage",
        zh_terms: &["查看inode", "inode使用", "inode占用", "节点空间"],
        en_terms: &["inode usage", "check inodes", "free inodes"],
    },
    OfflineNlIntentEntry {
        command: "du -sh *",
        zh_desc: "统计当前目录下各文件与子目录大小",
        en_desc: "Summarize sizes in current directory",
        zh_terms: &[
            "统计目录大小",
            "目录大小",
            "文件夹大小",
            "占用空间统计",
            "每个目录大小",
        ],
        en_terms: &[
            "directory size",
            "folder size",
            "summarize directory",
            "size of folders",
        ],
    },
    OfflineNlIntentEntry {
        command: "du -h --max-depth=1 | sort -hr",
        zh_desc: "按大小倒序统计一级子目录占用",
        en_desc: "Sort first-level directory sizes descending",
        zh_terms: &["目录占用排序", "最大目录", "哪个目录占空间"],
        en_terms: &[
            "largest directories",
            "sort directory size",
            "biggest folders",
        ],
    },
    OfflineNlIntentEntry {
        command: "find . -type f -size +100M -exec ls -lh {} +",
        zh_desc: "查找当前目录下大于 100MB 的大文件",
        en_desc: "Find large files over 100MB in current directory",
        zh_terms: &[
            "查找大文件",
            "找大文件",
            "搜索大文件",
            "大文件查找",
            "大于100m",
        ],
        en_terms: &[
            "find large files",
            "large files",
            "biggest files",
            "files larger than",
        ],
    },
    OfflineNlIntentEntry {
        command: "find . -name \"*\"",
        zh_desc: "按文件名递归查找文件",
        en_desc: "Find files by name recursively",
        zh_terms: &["查找文件", "按文件名找", "搜索文件"],
        en_terms: &["find files by name", "search file", "locate file"],
    },
    OfflineNlIntentEntry {
        command: "ss -tulpn",
        zh_desc: "查看本机全部 TCP/UDP 监听端口及对应进程",
        en_desc: "Check listening TCP/UDP ports and processes",
        zh_terms: &[
            "查看端口占用",
            "端口占用",
            "监听端口",
            "哪个进程占用了端口",
            "查看端口",
        ],
        en_terms: &[
            "check listening ports",
            "listening ports",
            "port in use",
            "open ports",
            "which process uses port",
        ],
    },
    OfflineNlIntentEntry {
        command: "lsof -i -P -n",
        zh_desc: "列出所有打开的网络端口与连接进程",
        en_desc: "List processes holding network sockets",
        zh_terms: &["端口进程", "网络连接进程", "lsof端口"],
        en_terms: &["process listening port", "network sockets", "lsof ports"],
    },
    OfflineNlIntentEntry {
        command: "ss -antp",
        zh_desc: "查看当前活跃 TCP 连接状态与进程",
        en_desc: "List active TCP connections and processes",
        zh_terms: &["查看tcp连接", "活跃连接", "连接数", "连接状态"],
        en_terms: &[
            "tcp connections",
            "active connections",
            "established sockets",
        ],
    },
    OfflineNlIntentEntry {
        command: "tail -f ",
        zh_desc: "实时追踪查看日志文件更新",
        en_desc: "Tail and follow log output in real time",
        zh_terms: &[
            "实时查看日志",
            "追踪日志",
            "实时日志",
            "滚动日志",
            "跟踪日志",
        ],
        en_terms: &[
            "tail logs",
            "follow logs",
            "stream log",
            "watch log file",
            "live logs",
        ],
    },
    OfflineNlIntentEntry {
        command: "tail -n 100 ",
        zh_desc: "查看文件末尾最近 100 行",
        en_desc: "Show last 100 lines of log file",
        zh_terms: &["最后100行", "日志末尾", "最近日志行"],
        en_terms: &["last 100 lines", "tail 100 lines", "end of log"],
    },
    OfflineNlIntentEntry {
        command: "systemctl restart nginx",
        zh_desc: "重启 Nginx 服务",
        en_desc: "Restart Nginx systemd service",
        zh_terms: &["重启 nginx", "重启nginx", "重新启动nginx"],
        en_terms: &["restart nginx", "reboot nginx"],
    },
    OfflineNlIntentEntry {
        command: "nginx -t && systemctl reload nginx",
        zh_desc: "先检查 Nginx 配置再平滑重载",
        en_desc: "Validate Nginx config and reload gracefully",
        zh_terms: &[
            "重载 nginx",
            "重载nginx",
            "测试并重载nginx",
            "刷新nginx配置",
        ],
        en_terms: &[
            "reload nginx",
            "test and reload nginx",
            "nginx config check",
        ],
    },
    OfflineNlIntentEntry {
        command: "nginx -t",
        zh_desc: "校验 Nginx 配置文件语法是否正确",
        en_desc: "Test Nginx configuration syntax",
        zh_terms: &["检查nginx配置", "测试nginx配置", "校验nginx"],
        en_terms: &["test nginx config", "validate nginx", "check nginx syntax"],
    },
    OfflineNlIntentEntry {
        command: "uptime",
        zh_desc: "查看系统运行时长与 1/5/15 分钟平均负载",
        en_desc: "Check system uptime and CPU load average",
        zh_terms: &[
            "查看系统负载",
            "系统负载",
            "cpu负载",
            "开机时间",
            "运行时间",
        ],
        en_terms: &[
            "check system load",
            "system load",
            "load average",
            "system uptime",
        ],
    },
    OfflineNlIntentEntry {
        command: "free -h",
        zh_desc: "查看系统物理内存与 Swap 使用情况",
        en_desc: "Check memory and swap usage",
        zh_terms: &["查看内存", "内存使用", "可用内存", "剩余内存", "内存占用"],
        en_terms: &["check memory", "memory usage", "free ram", "swap usage"],
    },
    OfflineNlIntentEntry {
        command: "nc -zv ",
        zh_desc: "测试远程主机指定 TCP 端口连通性",
        en_desc: "Test TCP port connectivity to target host",
        zh_terms: &[
            "测试端口连通性",
            "端口连通性",
            "端口通不通",
            "检测端口",
            "telnet端口",
        ],
        en_terms: &[
            "test port connectivity",
            "check port open",
            "test tcp port",
            "port reachability",
        ],
    },
    OfflineNlIntentEntry {
        command: "ping -c 4 ",
        zh_desc: "测试到目标主机的 ICMP 网络连通性与延迟",
        en_desc: "Ping remote host 4 times",
        zh_terms: &["测试网络连通", "ping主机", "检查延迟", "网络通不通"],
        en_terms: &["ping host", "test network connectivity", "check latency"],
    },
    OfflineNlIntentEntry {
        command: "tar -czvf archive.tar.gz ",
        zh_desc: "打包并 gzip 压缩目录或文件",
        en_desc: "Compress files or directory into tar.gz",
        zh_terms: &["打包压缩", "打包解压", "压缩目录", "压缩文件", "制作tar包"],
        en_terms: &[
            "compress folder",
            "create tar.gz",
            "pack archive",
            "tar compress",
        ],
    },
    OfflineNlIntentEntry {
        command: "tar -xzvf ",
        zh_desc: "解压 .tar.gz 压缩包",
        en_desc: "Extract tar.gz archive",
        zh_terms: &["解压tar", "解压缩", "解压归档", "打包解压"],
        en_terms: &["extract tar.gz", "unpack archive", "untar file"],
    },
    OfflineNlIntentEntry {
        command: "zip -r archive.zip ",
        zh_desc: "将目录打包为 zip 压缩包",
        en_desc: "Compress directory to zip archive",
        zh_terms: &["打包zip", "压缩成zip", "zip压缩"],
        en_terms: &["create zip", "zip folder", "compress to zip"],
    },
    OfflineNlIntentEntry {
        command: "unzip ",
        zh_desc: "解压 zip 压缩包",
        en_desc: "Extract zip archive",
        zh_terms: &["解压zip", "解开zip"],
        en_terms: &["extract zip", "unzip file"],
    },
    OfflineNlIntentEntry {
        command: "ps aux --sort=-%mem | head -n 20",
        zh_desc: "查看占用内存最多的前 20 个进程",
        en_desc: "Show top 20 memory-consuming processes",
        zh_terms: &["内存最高进程", "谁占内存", "内存排行", "进程内存占用"],
        en_terms: &[
            "top memory processes",
            "highest memory process",
            "memory hogs",
        ],
    },
    OfflineNlIntentEntry {
        command: "ps aux --sort=-%cpu | head -n 20",
        zh_desc: "查看占用 CPU 最多的前 20 个进程",
        en_desc: "Show top 20 CPU-consuming processes",
        zh_terms: &["cpu最高进程", "谁占cpu", "cpu排行", "进程cpu占用"],
        en_terms: &["top cpu processes", "highest cpu process", "cpu hogs"],
    },
    OfflineNlIntentEntry {
        command: "ps aux",
        zh_desc: "列出系统当前运行的所有进程",
        en_desc: "List all running processes",
        zh_terms: &["查看所有进程", "列出进程", "运行中进程", "进程列表"],
        en_terms: &["list processes", "show running processes", "all processes"],
    },
    OfflineNlIntentEntry {
        command: "top",
        zh_desc: "实时交互查看 CPU、内存与进程状态",
        en_desc: "Monitor live CPU, memory and processes",
        zh_terms: &["实时监控进程", "cpu使用率", "系统资源监控"],
        en_terms: &["monitor cpu", "live process monitor", "system monitor"],
    },
    OfflineNlIntentEntry {
        command: "systemctl status ",
        zh_desc: "查看指定 systemd 服务状态",
        en_desc: "Check systemd service status",
        zh_terms: &["查看服务状态", "服务是否运行", "systemd状态"],
        en_terms: &["check service status", "service running", "systemd status"],
    },
    OfflineNlIntentEntry {
        command: "systemctl list-units --type=service --state=running",
        zh_desc: "列出当前正在运行的全部 systemd 服务",
        en_desc: "List all running systemd services",
        zh_terms: &["运行中的服务", "查看所有服务", "列出服务"],
        en_terms: &["running services", "list services", "active services"],
    },
    OfflineNlIntentEntry {
        command: "systemctl --failed",
        zh_desc: "查看启动失败的 systemd 服务单元",
        en_desc: "Show failed systemd units",
        zh_terms: &["失败的服务", "异常服务", "报错服务"],
        en_terms: &["failed services", "broken systemd units"],
    },
    OfflineNlIntentEntry {
        command: "journalctl -u  -n 100 --no-pager",
        zh_desc: "查看指定服务最近 100 条 systemd 日志",
        en_desc: "View last 100 journal logs for a service",
        zh_terms: &["查看服务日志", "systemd日志", "journal日志"],
        en_terms: &["service logs", "journalctl service", "view unit logs"],
    },
    OfflineNlIntentEntry {
        command: "journalctl -f",
        zh_desc: "实时查看全系统 journald 日志",
        en_desc: "Follow system-wide journal logs",
        zh_terms: &["实时系统日志", "系统日志流"],
        en_terms: &["follow system logs", "live journalctl"],
    },
    OfflineNlIntentEntry {
        command: "dmesg -T | tail -n 50",
        zh_desc: "查看带可读时间的最近 50 条内核日志",
        en_desc: "Show last 50 kernel dmesg logs with timestamps",
        zh_terms: &["内核日志", "dmesg日志", "oom日志", "硬件报错"],
        en_terms: &["kernel logs", "dmesg output", "check oom"],
    },
    OfflineNlIntentEntry {
        command: "ip -br addr",
        zh_desc: "查看本机网卡与 IP 地址",
        en_desc: "Show local IP addresses and interfaces",
        zh_terms: &["查看ip", "本机ip", "网卡地址", "查看网卡"],
        en_terms: &["show ip address", "check ip", "network interfaces"],
    },
    OfflineNlIntentEntry {
        command: "ip route show",
        zh_desc: "查看系统路由表与默认网关",
        en_desc: "Show routing table and default gateway",
        zh_terms: &["查看路由", "默认网关", "路由表"],
        en_terms: &["show routes", "routing table", "default gateway"],
    },
    OfflineNlIntentEntry {
        command: "dig ",
        zh_desc: "查询域名 DNS 解析记录",
        en_desc: "Query DNS records for domain",
        zh_terms: &["dns解析", "查询域名", "域名解析"],
        en_terms: &["dns lookup", "resolve domain", "check dns"],
    },
    OfflineNlIntentEntry {
        command: "curl -I ",
        zh_desc: "探测 HTTP/HTTPS 响应状态与头部",
        en_desc: "Inspect HTTP response status and headers",
        zh_terms: &["查看http头", "响应头", "测试http状态"],
        en_terms: &["http headers", "check http status", "curl headers"],
    },
    OfflineNlIntentEntry {
        command: "traceroute ",
        zh_desc: "追踪数据包网络路由路径",
        en_desc: "Trace network hops to destination",
        zh_terms: &["路由追踪", "网络跳数", "追踪路径"],
        en_terms: &["trace route", "network hops"],
    },
    OfflineNlIntentEntry {
        command: "grep -rn \"\" .",
        zh_desc: "在当前目录递归搜索包含关键词的文件行",
        en_desc: "Search text recursively across files",
        zh_terms: &["搜索文本", "全文搜索", "查找内容", "grep搜索", "包含字符串"],
        en_terms: &[
            "search text in files",
            "grep recursively",
            "find string in folder",
        ],
    },
    OfflineNlIntentEntry {
        command: "wc -l ",
        zh_desc: "统计文件总行数",
        en_desc: "Count number of lines in a file",
        zh_terms: &["统计行数", "多少行", "文件行数"],
        en_terms: &["count lines", "line count", "number of lines"],
    },
    OfflineNlIntentEntry {
        command: "lsof +L1",
        zh_desc: "排查已删除但空间未释放的被占用文件",
        en_desc: "Find deleted files still held open by processes",
        zh_terms: &["已删除未释放", "磁盘满找不到文件", "幽灵文件"],
        en_terms: &["deleted open files", "unlinked files space"],
    },
    OfflineNlIntentEntry {
        command: "lsblk -f",
        zh_desc: "列出磁盘分区、块设备与文件系统类型",
        en_desc: "List block devices, partitions and filesystems",
        zh_terms: &["查看磁盘分区", "块设备", "列出硬盘"],
        en_terms: &["list disks", "block devices", "show partitions"],
    },
    OfflineNlIntentEntry {
        command: "findmnt",
        zh_desc: "树形查看当前系统挂载点",
        en_desc: "Display mounted filesystems tree",
        zh_terms: &["查看挂载", "挂载点", "已挂载分区"],
        en_terms: &["show mounts", "mounted filesystems"],
    },
    OfflineNlIntentEntry {
        command: "docker ps",
        zh_desc: "查看当前运行中的 Docker 容器",
        en_desc: "List running Docker containers",
        zh_terms: &["查看容器", "运行中的容器", "docker列表"],
        en_terms: &[
            "list containers",
            "running docker containers",
            "show containers",
        ],
    },
    OfflineNlIntentEntry {
        command: "docker ps -a",
        zh_desc: "查看全部 Docker 容器（含已退出）",
        en_desc: "List all Docker containers including exited",
        zh_terms: &["所有容器", "已停止容器", "全部docker容器"],
        en_terms: &["all docker containers", "stopped containers"],
    },
    OfflineNlIntentEntry {
        command: "docker logs -f --tail 100 ",
        zh_desc: "实时查看 Docker 容器日志",
        en_desc: "Stream Docker container logs",
        zh_terms: &["查看容器日志", "docker日志", "容器实时日志"],
        en_terms: &["docker logs", "container logs"],
    },
    OfflineNlIntentEntry {
        command: "docker exec -it  /bin/sh",
        zh_desc: "进入 Docker 容器交互式命令行",
        en_desc: "Enter interactive shell inside container",
        zh_terms: &["进入容器", "连接容器shell", "进入docker"],
        en_terms: &[
            "exec into container",
            "shell into docker",
            "enter container",
        ],
    },
    OfflineNlIntentEntry {
        command: "docker stats --no-stream",
        zh_desc: "查看容器资源占用快照",
        en_desc: "Check container CPU and memory usage",
        zh_terms: &["容器资源", "docker内存", "容器cpu"],
        en_terms: &["container stats", "docker resource usage"],
    },
    OfflineNlIntentEntry {
        command: "docker system df",
        zh_desc: "查看 Docker 镜像/容器/卷磁盘占用",
        en_desc: "Check Docker disk space usage",
        zh_terms: &["docker磁盘占用", "镜像占用空间"],
        en_terms: &["docker disk usage", "docker space"],
    },
    OfflineNlIntentEntry {
        command: "docker compose up -d",
        zh_desc: "后台启动 Docker Compose 服务",
        en_desc: "Start Docker Compose services in background",
        zh_terms: &["启动compose", "后台启动docker compose"],
        en_terms: &["start docker compose", "compose up detached"],
    },
    OfflineNlIntentEntry {
        command: "kubectl get pods -A",
        zh_desc: "查看所有命名空间中的 Kubernetes Pod",
        en_desc: "List Kubernetes pods across all namespaces",
        zh_terms: &["查看pod", "k8s pod列表", "所有pod"],
        en_terms: &["list pods", "get k8s pods", "all pods"],
    },
    OfflineNlIntentEntry {
        command: "kubectl logs -f --tail=100 ",
        zh_desc: "实时查看 Kubernetes Pod 日志",
        en_desc: "Stream Kubernetes pod logs",
        zh_terms: &["查看pod日志", "k8s日志"],
        en_terms: &["pod logs", "kubectl logs"],
    },
    OfflineNlIntentEntry {
        command: "kubectl get nodes -o wide",
        zh_desc: "查看 Kubernetes 节点列表与状态",
        en_desc: "List Kubernetes cluster nodes",
        zh_terms: &["查看k8s节点", "集群节点"],
        en_terms: &["list nodes", "cluster nodes", "k8s nodes"],
    },
    OfflineNlIntentEntry {
        command: "git status",
        zh_desc: "查看当前 Git 仓库改动状态",
        en_desc: "Check Git working tree status",
        zh_terms: &["查看git状态", "代码改动", "工作区状态"],
        en_terms: &["check git status", "git changes"],
    },
    OfflineNlIntentEntry {
        command: "git log --oneline -n 20",
        zh_desc: "查看最近 20 条 Git 提交记录",
        en_desc: "Show last 20 Git commits",
        zh_terms: &["git提交记录", "最近提交", "查看提交历史"],
        en_terms: &["git commit history", "recent commits", "show git log"],
    },
    OfflineNlIntentEntry {
        command: "git diff",
        zh_desc: "查看未暂存代码差异",
        en_desc: "Show unstaged Git diff",
        zh_terms: &["查看代码差异", "git改动内容"],
        en_terms: &["show git diff", "unstaged diff"],
    },
    OfflineNlIntentEntry {
        command: "cat /etc/os-release",
        zh_desc: "查看当前 Linux 发行版与版本号",
        en_desc: "Check Linux distribution name and version",
        zh_terms: &["系统版本", "发行版", "什么系统", "linux版本"],
        en_terms: &["os version", "linux distribution", "check distro"],
    },
    OfflineNlIntentEntry {
        command: "uname -a",
        zh_desc: "查看内核版本与 CPU 架构",
        en_desc: "Check kernel version and architecture",
        zh_terms: &["内核版本", "系统架构"],
        en_terms: &["kernel version", "system architecture"],
    },
    OfflineNlIntentEntry {
        command: "lscpu",
        zh_desc: "查看 CPU 型号、核心数与线程信息",
        en_desc: "Check CPU cores and model details",
        zh_terms: &["cpu核数", "查看cpu信息", "几核cpu"],
        en_terms: &["cpu info", "cpu cores", "processor details"],
    },
    OfflineNlIntentEntry {
        command: "last -n 20",
        zh_desc: "查看最近 20 次系统登录历史",
        en_desc: "Show last 20 login records",
        zh_terms: &["登录记录", "谁登录过", "登录历史"],
        en_terms: &["login history", "recent logins", "who logged in"],
    },
    OfflineNlIntentEntry {
        command: "who -b",
        zh_desc: "查看主机上次开机启动时间",
        en_desc: "Show last system boot time",
        zh_terms: &["上次重启时间", "开机时间", "启动时间"],
        en_terms: &["last boot time", "when did system boot"],
    },
    OfflineNlIntentEntry {
        command: "crontab -l",
        zh_desc: "查看当前用户定时任务配置",
        en_desc: "List scheduled user cron jobs",
        zh_terms: &["定时任务", "查看cron", "计划任务"],
        en_terms: &["list cron jobs", "scheduled tasks", "show crontab"],
    },
    OfflineNlIntentEntry {
        command: "openssl x509 -in  -noout -text",
        zh_desc: "查看本地 SSL 证书内容与过期时间",
        en_desc: "Inspect SSL certificate details and expiry",
        zh_terms: &["查看证书", "ssl证书过期", "解析证书"],
        en_terms: &["inspect ssl certificate", "check certificate expiry"],
    },
    OfflineNlIntentEntry {
        command: "certbot certificates",
        zh_desc: "查看 Certbot 托管证书及到期天数",
        en_desc: "List Certbot SSL certificates and expiration",
        zh_terms: &["certbot证书", "https证书到期"],
        en_terms: &["certbot certs", "lets encrypt expiry"],
    },
    OfflineNlIntentEntry {
        command: "rsync -avz --progress ",
        zh_desc: "增量同步传输目录或大文件",
        en_desc: "Sync directories incrementally with rsync",
        zh_terms: &["增量同步", "同步文件", "断点续传目录"],
        en_terms: &["sync directory", "incremental copy", "rsync files"],
    },
    OfflineNlIntentEntry {
        command: "ssh-keygen -t ed25519",
        zh_desc: "生成安全的 Ed25519 SSH 密钥对",
        en_desc: "Generate Ed25519 SSH key pair",
        zh_terms: &["生成ssh密钥", "创建公钥私钥", "生成ed25519"],
        en_terms: &["generate ssh key", "create ssh keypair"],
    },
    OfflineNlIntentEntry {
        command: "ufw status verbose",
        zh_desc: "查看 UFW 防火墙放行端口与状态",
        en_desc: "Check UFW firewall status and rules",
        zh_terms: &["防火墙状态", "防火墙规则", "开放了哪些端口"],
        en_terms: &[
            "firewall status",
            "check ufw rules",
            "allowed firewall ports",
        ],
    },
];

/// 本地命令预测索引内部条目。
#[derive(Debug, Clone)]
struct IndexedItem {
    command: String,
    command_lower: String,
    snippet_name: Option<String>,
    snippet_name_lower: Option<String>,
    zh_desc: String,
    en_desc: String,
    source: CommandSource,
    scope_key: Option<String>,
    last_used_at: i64,
    use_count: i64,
    id: i64,
}

/// 纯本地命令融合预测器（仅使用内存索引，零网络、零磁盘异步阻塞）。
#[derive(Debug, Clone)]
pub struct LocalCommandPredictor {
    active_scope_key: String,
    items: Vec<IndexedItem>,
}

impl LocalCommandPredictor {
    /// 冷加载构建本地融合索引：合并当前作用域历史、可选跨主机历史、个人 Snippets 与内置词典。
    pub fn new(
        active_scope_key: impl Into<String>,
        scoped_history: Vec<HistoryRecord>,
        cross_host_history: Vec<HistoryRecord>,
        snippets: Vec<Snippet>,
    ) -> Self {
        let active_scope_key = active_scope_key.into();
        let mut items = Vec::with_capacity(
            scoped_history.len()
                + cross_host_history.len()
                + snippets.len()
                + BUILTIN_COMMAND_DICT.len(),
        );

        for rec in scoped_history {
            let trimmed = rec.command.trim();
            if trimmed.is_empty()
                || trimmed.contains('\n')
                || trimmed.contains('\r')
                || contains_sensitive_cli_input(trimmed)
            {
                continue;
            }
            let cmd = trimmed.to_string();
            items.push(IndexedItem {
                command_lower: cmd.to_ascii_lowercase(),
                command: cmd,
                snippet_name: None,
                snippet_name_lower: None,
                zh_desc: format!("本域历史（{} 次）", rec.use_count),
                en_desc: format!("Scoped history ({}x)", rec.use_count),
                source: CommandSource::HistoryLocalScope,
                scope_key: Some(rec.scope_key),
                last_used_at: rec.last_used_at,
                use_count: rec.use_count,
                id: rec.id,
            });
        }

        for rec in cross_host_history {
            if rec.scope_key == active_scope_key {
                continue;
            }
            let trimmed = rec.command.trim();
            if trimmed.is_empty()
                || trimmed.contains('\n')
                || trimmed.contains('\r')
                || contains_sensitive_cli_input(trimmed)
            {
                continue;
            }
            let cmd = trimmed.to_string();
            items.push(IndexedItem {
                command_lower: cmd.to_ascii_lowercase(),
                command: cmd,
                snippet_name: None,
                snippet_name_lower: None,
                zh_desc: format!("跨主机历史 [{}]（{} 次）", rec.scope_key, rec.use_count),
                en_desc: format!(
                    "Cross-host history [{}] ({}x)",
                    rec.scope_key, rec.use_count
                ),
                source: CommandSource::HistoryCrossHost,
                scope_key: Some(rec.scope_key),
                last_used_at: rec.last_used_at,
                use_count: rec.use_count,
                id: rec.id,
            });
        }

        for (idx, snip) in snippets.into_iter().enumerate() {
            let trimmed = snip.command.trim();
            if trimmed.is_empty()
                || trimmed.contains('\n')
                || trimmed.contains('\r')
                || contains_sensitive_cli_input(trimmed)
            {
                continue;
            }
            let cmd = trimmed.to_string();
            let name_lower = snip.name.to_ascii_lowercase();
            items.push(IndexedItem {
                command_lower: cmd.to_ascii_lowercase(),
                command: cmd,
                snippet_name_lower: Some(name_lower),
                snippet_name: Some(snip.name.clone()),
                zh_desc: format!("快捷命令 · {}", snip.name),
                en_desc: format!("Snippet · {}", snip.name),
                source: CommandSource::Snippet,
                scope_key: None,
                last_used_at: 0,
                use_count: 0,
                id: i64::try_from(idx).unwrap_or(0),
            });
        }

        for (idx, entry) in BUILTIN_COMMAND_DICT.iter().enumerate() {
            items.push(IndexedItem {
                command_lower: entry.command.to_ascii_lowercase(),
                command: entry.command.to_string(),
                snippet_name: None,
                snippet_name_lower: None,
                zh_desc: entry.zh_desc.to_string(),
                en_desc: entry.en_desc.to_string(),
                source: CommandSource::BuiltinDictionary,
                scope_key: None,
                last_used_at: 0,
                use_count: 0,
                id: i64::try_from(BUILTIN_COMMAND_DICT.len() - idx).unwrap_or(0),
            });
        }

        Self {
            active_scope_key,
            items,
        }
    }

    pub fn active_scope_key(&self) -> &str {
        &self.active_scope_key
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// 热查询本地融合候选（对空行、多行脚本、敏感输入返回空列表），按
    /// `(match_score DESC, last_used_at DESC, use_count DESC, id DESC)` 稳定排序。
    pub fn predict(&self, prefix: &str, max_candidates: usize) -> Vec<CommandCandidate> {
        if max_candidates == 0
            || prefix.trim().is_empty()
            || prefix.contains('\n')
            || prefix.contains('\r')
            || prefix.contains('\0')
            || contains_sensitive_cli_input(prefix)
        {
            return Vec::new();
        }

        let trimmed_start = prefix.trim_start();
        let query_lower = trimmed_start.to_ascii_lowercase();

        let mut best_by_cmd: HashMap<&str, CommandCandidate> = HashMap::new();

        for item in &self.items {
            let Some(match_bonus) = score_item(item, &query_lower) else {
                continue;
            };
            let source_weight = match item.source {
                CommandSource::HistoryLocalScope => 400,
                CommandSource::Snippet => 300,
                CommandSource::BuiltinDictionary => 200,
                CommandSource::HistoryCrossHost => 150,
            };
            let match_score = source_weight + match_bonus;
            let inline_suffix = item
                .command
                .strip_prefix(prefix)
                .filter(|rest| !rest.is_empty())
                .map(str::to_string);
            let label = item
                .snippet_name
                .clone()
                .unwrap_or_else(|| item.command.clone());

            let candidate = CommandCandidate {
                command: item.command.clone(),
                label,
                zh_desc: item.zh_desc.clone(),
                en_desc: item.en_desc.clone(),
                source: item.source,
                scope_key: item.scope_key.clone(),
                inline_suffix,
                match_score,
                last_used_at: item.last_used_at,
                use_count: item.use_count,
                id: item.id,
            };

            match best_by_cmd.get(item.command.as_str()) {
                Some(existing) if !candidate_beats(&candidate, existing) => {}
                _ => {
                    best_by_cmd.insert(item.command.as_str(), candidate);
                }
            }
        }

        let mut ranked: Vec<CommandCandidate> = best_by_cmd.into_values().collect();
        ranked.sort_by(|a, b| {
            b.match_score
                .cmp(&a.match_score)
                .then_with(|| b.last_used_at.cmp(&a.last_used_at))
                .then_with(|| b.use_count.cmp(&a.use_count))
                .then_with(|| b.id.cmp(&a.id))
                .then_with(|| a.command.cmp(&b.command))
        });
        ranked.truncate(max_candidates);
        ranked
    }
}

fn score_item(item: &IndexedItem, query_lower: &str) -> Option<u32> {
    if item.command_lower.starts_with(query_lower) {
        return Some(500);
    }
    if let Some(name_lower) = item.snippet_name_lower.as_deref() {
        if name_lower.starts_with(query_lower) {
            return Some(350);
        }
        if name_lower.contains(query_lower) {
            return Some(220);
        }
    }
    if item.command_lower.contains(query_lower) {
        return Some(200);
    }
    None
}

fn candidate_beats(a: &CommandCandidate, b: &CommandCandidate) -> bool {
    (a.match_score, a.last_used_at, a.use_count, a.id)
        > (b.match_score, b.last_used_at, b.use_count, b.id)
}

const KNOWN_CLI_PREFIXES: &[&str] = &[
    "pwd",
    "ls",
    "ll",
    "la",
    "cd",
    "tree",
    "mkdir",
    "rmdir",
    "rm",
    "cp",
    "mv",
    "ln",
    "stat",
    "readlink",
    "file",
    "realpath",
    "touch",
    "df",
    "du",
    "lsblk",
    "blkid",
    "mount",
    "umount",
    "findmnt",
    "iostat",
    "ncdu",
    "fuser",
    "lsof",
    "ps",
    "top",
    "htop",
    "btop",
    "free",
    "uptime",
    "vmstat",
    "mpstat",
    "uname",
    "hostnamectl",
    "timedatectl",
    "hostname",
    "date",
    "w",
    "who",
    "last",
    "id",
    "whoami",
    "groups",
    "ss",
    "netstat",
    "ip",
    "ping",
    "traceroute",
    "mtr",
    "dig",
    "nslookup",
    "curl",
    "wget",
    "nc",
    "telnet",
    "tcpdump",
    "ethtool",
    "nmcli",
    "cat",
    "less",
    "more",
    "head",
    "tail",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "find",
    "awk",
    "sed",
    "wc",
    "sort",
    "uniq",
    "cut",
    "diff",
    "jq",
    "column",
    "xargs",
    "echo",
    "printf",
    "systemctl",
    "journalctl",
    "service",
    "tar",
    "zip",
    "unzip",
    "gzip",
    "gunzip",
    "zcat",
    "zgrep",
    "rsync",
    "ssh",
    "scp",
    "sftp",
    "ssh-keygen",
    "ssh-copy-id",
    "tmux",
    "screen",
    "sudo",
    "su",
    "chmod",
    "chown",
    "chgrp",
    "umask",
    "ufw",
    "iptables",
    "nft",
    "docker",
    "podman",
    "kubectl",
    "oc",
    "helm",
    "git",
    "nginx",
    "certbot",
    "apt",
    "apt-get",
    "dnf",
    "yum",
    "pacman",
    "apk",
    "brew",
    "pip",
    "pip3",
    "npm",
    "npx",
    "yarn",
    "pnpm",
    "cargo",
    "rustc",
    "go",
    "python",
    "python3",
    "node",
    "perl",
    "ruby",
    "bash",
    "sh",
    "zsh",
    "pwsh",
    "powershell",
    "crontab",
    "env",
    "export",
    "unset",
    "which",
    "whereis",
    "lscpu",
    "dmesg",
    "mysql",
    "mariadb",
    "psql",
    "redis-cli",
    "sqlite3",
    "openssl",
    "vim",
    "vi",
    "nano",
    "kill",
    "pkill",
    "killall",
    "nohup",
    "shutdown",
    "reboot",
    "poweroff",
    "halt",
];

const NL_ENGLISH_LEAD_VERBS: &[&str] = &[
    "check",
    "show",
    "find",
    "list",
    "get",
    "view",
    "display",
    "inspect",
    "monitor",
    "restart",
    "reload",
    "start",
    "stop",
    "kill",
    "compress",
    "extract",
    "untar",
    "unzip",
    "tail",
    "follow",
    "stream",
    "count",
    "search",
    "test",
    "ping",
    "trace",
    "sync",
    "generate",
    "create",
    "delete",
    "remove",
    "how",
    "what",
    "which",
    "why",
    "where",
    "clean",
    "clear",
    "analyze",
    "summarize",
    "help",
];

/// 判断当前单行输入是否属于自然语言命令描述。
///
/// 硬性前置排除（一律返回 `false`）：
/// - 空串、多行文本（`\n`/`\r`）或含控制字符；
/// - Shebang（`#!`）或 `#` 后为空；
/// - 命中 [`contains_sensitive_cli_input`] 的敏感凭据；
/// - 非 `#` 开头的明显 Shell 命令行语法（管道/重定向/子壳/路径/参数标志/已知 CLI 命令前缀）。
pub fn detect_nl_intent(input: &str) -> bool {
    if input.contains('\n')
        || input.contains('\r')
        || input.contains('\0')
        || input.chars().any(|c| c.is_control() && c != '\t')
    {
        return false;
    }

    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.starts_with("#!") {
        return false;
    }

    if contains_sensitive_cli_input(trimmed) {
        return false;
    }

    if let Some(after_hash) = trimmed.strip_prefix('#') {
        let desc = after_hash.trim();
        return !desc.is_empty() && !desc.starts_with('!');
    }

    // 非 `#` 引导的自然语言，前置排除明显 Shell 语法
    if trimmed.contains('|')
        || trimmed.contains('>')
        || trimmed.contains('<')
        || trimmed.contains("&&")
        || trimmed.contains(';')
        || trimmed.contains("$(")
        || trimmed.contains('`')
        || trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("~/")
        || trimmed.starts_with('-')
    {
        return false;
    }

    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }

    // 若首词是内联环境变量赋值，或后续包含 `-flag` / 路径 / 文件扩展名等明显 CLI 参数，则判为命令行
    let first_lower = tokens[0].to_ascii_lowercase();
    if first_lower.contains('=')
        || tokens
            .iter()
            .skip(1)
            .any(|t| t.starts_with('-') || looks_like_cli_path_or_file(t))
    {
        return false;
    }

    // 若首词为已知 CLI 命令（例如 `find` / `tail` / `echo` / `grep`）：
    // 仅当其同时属于英文意图动词且整句高置信度命中离线意图词典（如 `find large files`、`tail logs`）时才视为自然语言。
    if KNOWN_CLI_PREFIXES.contains(&first_lower.as_str()) {
        return tokens.len() >= 2
            && NL_ENGLISH_LEAD_VERBS.contains(&first_lower.as_str())
            && tokens.iter().all(|t| t.is_ascii())
            && match_offline_nl_commands(trimmed, 1)
                .first()
                .is_some_and(|m| m.score >= 650);
    }

    // 包含非 ASCII 中文/自然语言字符时判为自然语言意图
    if !trimmed.is_ascii() {
        return true;
    }

    // 英文多词自然语言短语：以常见意图动词/疑问词开头，或离线词典高分命中
    if tokens.len() >= 2 && NL_ENGLISH_LEAD_VERBS.contains(&first_lower.as_str()) {
        return true;
    }

    tokens.len() >= 2 && !match_offline_nl_commands(trimmed, 1).is_empty()
}

fn looks_like_cli_path_or_file(token: &str) -> bool {
    token == "."
        || token == ".."
        || token.contains('/')
        || token.contains('\\')
        || token.starts_with("~/")
        || token.contains("://")
        || token.rsplit_once('.').is_some_and(|(stem, ext)| {
            !stem.is_empty()
                && !ext.is_empty()
                && ext.len() <= 5
                && ext.bytes().all(|b| b.is_ascii_alphanumeric())
                && !matches!(
                    ext,
                    "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
                )
        })
}

/// 使用内置 60+ 条中英文运维意图词典进行纯本地离线匹配，并为每条候选附带静态风险标注。
pub fn match_offline_nl_commands(input: &str, limit: usize) -> Vec<NlCommandSuggestion> {
    if limit == 0
        || input.contains('\n')
        || input.contains('\r')
        || input.contains('\0')
        || input.chars().any(|c| c.is_control() && c != '\t')
    {
        return Vec::new();
    }

    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.starts_with("#!") || contains_sensitive_cli_input(trimmed) {
        return Vec::new();
    }

    let query = trimmed.strip_prefix('#').unwrap_or(trimmed).trim();
    if query.is_empty() || query.starts_with('!') {
        return Vec::new();
    }

    let query_lower = query.to_ascii_lowercase();
    let query_compact: String = query_lower
        .chars()
        .filter(|c| !c.is_whitespace() && !is_nl_punctuation(*c))
        .collect();
    let query_words: HashSet<&str> = query_lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-' && c != '_')
        .filter(|w| !w.is_empty())
        .collect();

    let mut matches: Vec<NlCommandSuggestion> = Vec::new();

    for entry in OFFLINE_NL_DICT {
        let mut score = 0u32;

        for &term in entry.zh_terms {
            let term_compact: String = term
                .to_ascii_lowercase()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if query_compact == term_compact {
                score = score.max(1000);
            } else if query_compact.contains(&term_compact) {
                score =
                    score.max(700 + u32::try_from(term_compact.chars().count() * 20).unwrap_or(0));
            } else if term_compact.contains(&query_compact) && query_compact.chars().count() >= 3 {
                score = score.max(500);
            } else {
                // 二元汉字词片重叠评分，兼容"帮我看看磁盘剩余多少"等自由表述
                let overlap = cjk_bigram_overlap(&query_compact, &term_compact);
                if overlap >= 2 {
                    score = score.max(300 + overlap * 50);
                }
            }
        }

        for &term in entry.en_terms {
            let term_lower = term.to_ascii_lowercase();
            if query_lower == term_lower {
                score = score.max(1000);
            } else if query_lower.contains(&term_lower) {
                score = score.max(750);
            } else {
                let term_words: Vec<&str> = term_lower
                    .split_whitespace()
                    .filter(|w| w.len() >= 2)
                    .collect();
                if !term_words.is_empty() {
                    let hit_count = term_words
                        .iter()
                        .filter(|w| query_words.contains(**w))
                        .count();
                    if hit_count == term_words.len() {
                        score = score.max(680);
                    } else if hit_count >= 2
                        || (term_words.len() == 2
                            && hit_count == 1
                            && query_words.len() <= 3
                            && term_words
                                .iter()
                                .any(|w| query_words.contains(*w) && w.len() >= 5))
                    {
                        score = score.max(320 + u32::try_from(hit_count * 80).unwrap_or(0));
                    }
                }
            }
        }

        if score > 0 {
            let command = entry.command.to_string();
            let risk = assess_command(&command);
            matches.push(NlCommandSuggestion {
                command,
                zh_desc: entry.zh_desc.to_string(),
                en_desc: entry.en_desc.to_string(),
                score,
                risk,
            });
        }
    }

    matches.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.command.cmp(&b.command))
    });
    matches.truncate(limit);
    matches
}

fn is_nl_punctuation(c: char) -> bool {
    matches!(
        c,
        ',' | '.' | '!' | '?' | ':' | ';' | '，' | '。' | '！' | '？' | '：' | '；' | '、'
    )
}

fn cjk_bigram_overlap(a: &str, b: &str) -> u32 {
    let a_chars: Vec<char> = a.chars().filter(|c| !c.is_ascii()).collect();
    let b_chars: Vec<char> = b.chars().filter(|c| !c.is_ascii()).collect();
    if a_chars.len() < 2 || b_chars.len() < 2 {
        return 0;
    }
    let b_grams: HashSet<(char, char)> = b_chars.windows(2).map(|w| (w[0], w[1])).collect();
    let mut seen = HashSet::new();
    let mut hits = 0u32;
    for w in a_chars.windows(2) {
        let pair = (w[0], w[1]);
        if b_grams.contains(&pair) && seen.insert(pair) {
            hits += 1;
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::danger::RiskLevel;
    use std::time::Instant;

    #[test]
    fn builtin_dictionaries_meet_minimum_counts_and_have_no_duplicates() {
        assert!(
            BUILTIN_COMMAND_DICT.len() >= 150,
            "expected >= 150 builtin commands, got {}",
            BUILTIN_COMMAND_DICT.len()
        );
        let mut seen_cmds = HashSet::new();
        for entry in BUILTIN_COMMAND_DICT {
            assert!(!entry.command.trim().is_empty());
            assert!(!entry.zh_desc.trim().is_empty());
            assert!(!entry.en_desc.trim().is_empty());
            assert!(
                seen_cmds.insert(entry.command),
                "duplicate builtin command: {}",
                entry.command
            );
            assert!(
                !contains_sensitive_cli_input(entry.command),
                "builtin command triggered sensitive filter: {}",
                entry.command
            );
        }

        assert!(
            OFFLINE_NL_DICT.len() >= 60,
            "expected >= 60 offline NL intents, got {}",
            OFFLINE_NL_DICT.len()
        );
        let mut seen_nl_cmds = HashSet::new();
        for entry in OFFLINE_NL_DICT {
            assert!(!entry.command.trim().is_empty());
            assert!(!entry.zh_terms.is_empty());
            assert!(!entry.en_terms.is_empty());
            assert!(
                seen_nl_cmds.insert(entry.command),
                "duplicate offline NL target command: {}",
                entry.command
            );
        }
    }

    #[test]
    fn predictor_enforces_deterministic_tie_breaking_and_cross_host_isolation() {
        let scoped = vec![
            HistoryRecord {
                id: 10,
                scope_key: "host:a".to_string(),
                command: "git status".to_string(),
                use_count: 5,
                last_used_at: 200,
            },
            HistoryRecord {
                id: 11,
                scope_key: "host:a".to_string(),
                command: "git stash list".to_string(),
                use_count: 5,
                last_used_at: 200,
            },
            HistoryRecord {
                id: 12,
                scope_key: "host:a".to_string(),
                command: "git stash pop".to_string(),
                use_count: 9,
                last_used_at: 200,
            },
            HistoryRecord {
                id: 13,
                scope_key: "host:a".to_string(),
                command: "git stage".to_string(),
                use_count: 1,
                last_used_at: 300,
            },
        ];

        let cross = vec![HistoryRecord {
            id: 99,
            scope_key: "host:b".to_string(),
            command: "git secret-host-b-only".to_string(),
            use_count: 50,
            last_used_at: 9999,
        }];

        // 默认跨主机隔离：不传 cross_host_history
        let isolated = LocalCommandPredictor::new("host:a", scoped.clone(), Vec::new(), Vec::new());
        let res = isolated.predict("git st", 8);
        assert!(!res.is_empty());
        assert!(
            !res.iter().any(|c| c.command == "git secret-host-b-only"),
            "cross-host command leaked when isolated"
        );
        // 严格按 (match_score DESC, last_used_at DESC, use_count DESC, id DESC) 排序
        assert_eq!(res[0].command, "git stage"); // last_used_at = 300
        assert_eq!(res[0].inline_suffix.as_deref(), Some("age"));
        assert_eq!(res[1].command, "git stash pop"); // last_used_at = 200, use_count = 9
        assert_eq!(res[2].command, "git stash list"); // last_used_at = 200, use_count = 5, id = 11
        assert_eq!(res[3].command, "git status"); // last_used_at = 200, use_count = 5, id = 10

        // 显式启用跨主机时，跨主机候选仍排在当前作用域历史与内置词典之后
        let with_cross = LocalCommandPredictor::new("host:a", scoped, cross, Vec::new());
        let res_cross = with_cross.predict("git s", 8);
        let pos_local = res_cross
            .iter()
            .position(|c| c.command == "git status")
            .unwrap();
        let pos_cross = res_cross
            .iter()
            .position(|c| c.command == "git secret-host-b-only")
            .unwrap();
        assert!(pos_local < pos_cross);
    }

    #[test]
    fn predictor_filters_sensitive_multiline_and_keeps_snippets_accessible() {
        let snippets = vec![Snippet {
            id: "s1".to_string(),
            name: "检查nginx".to_string(),
            command: "nginx -t && systemctl status nginx".to_string(),
            group: "web".to_string(),
        }];
        let predictor = LocalCommandPredictor::new("local", Vec::new(), Vec::new(), snippets);

        let by_name = predictor.predict("检查", 6);
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name[0].source, CommandSource::Snippet);
        assert_eq!(by_name[0].command, "nginx -t && systemctl status nginx");
        assert!(by_name[0].inline_suffix.is_none());

        assert!(predictor.predict("mysql -u root -pSecret", 8).is_empty());
        assert!(predictor.predict("curl --token abc123", 8).is_empty());
        assert!(predictor.predict("https://user:pass@host", 8).is_empty());
        assert!(predictor.predict("ls\npwd", 8).is_empty());
        assert!(predictor.predict("   ", 8).is_empty());
    }

    #[test]
    fn nl_detection_and_offline_matching_respect_exclusions_and_risk_labels() {
        for expected_nl in [
            "# 查看磁盘空间",
            "# check disk usage",
            "查看磁盘空间",
            "查找大文件",
            "查看端口占用",
            "实时查看日志",
            "重启 nginx",
            "查看系统负载",
            "测试端口连通性",
            "打包解压",
            "统计目录大小",
            "check disk usage",
            "find large files",
            "check listening ports",
            "tail logs",
        ] {
            assert!(
                detect_nl_intent(expected_nl),
                "expected NL intent for: {expected_nl}"
            );
            let suggestions = match_offline_nl_commands(expected_nl, 3);
            assert!(
                !suggestions.is_empty(),
                "expected offline match for: {expected_nl}"
            );
        }

        // 重启 nginx 应附带 StandardOrUnknown（非 ReadOnlyHint）风险标注
        let nginx_restart = match_offline_nl_commands("# 重启 nginx", 3);
        assert_eq!(nginx_restart[0].command, "systemctl restart nginx");
        assert_eq!(nginx_restart[0].risk.level, RiskLevel::StandardOrUnknown);

        // 查看磁盘空间应标为 ReadOnlyHint（仅作提示）
        let disk = match_offline_nl_commands("查看磁盘空间", 3);
        assert_eq!(disk[0].command, "df -h");
        assert_eq!(disk[0].risk.level, RiskLevel::ReadOnlyHint);

        // 硬性前置排除测试
        for rejected in [
            "",
            "   ",
            "#!/bin/bash",
            "# comment\nls -la",
            "查看磁盘空间\n第二行",
            "#",
            "ls -la",
            "pwd",
            "mkdir -p /var/log/app",
            "ps aux | grep nginx",
            "echo 你好",
            "grep 错误 /var/log/app.log",
            "find . -name '*.rs'",
            "tail /var/log/app.log",
            "curl --token secret123",
            "# 查看 https://alice:s3cr3t@example.com",
        ] {
            assert!(
                !detect_nl_intent(rejected),
                "expected non-NL exclusion for: {rejected}"
            );
        }
        assert!(match_offline_nl_commands("#!/bin/bash", 5).is_empty());
        assert!(match_offline_nl_commands("查看磁盘空间\n第二行", 5).is_empty());
        assert!(match_offline_nl_commands("# 查看 --password secret", 5).is_empty());
    }

    #[test]
    fn benchmark_2000_history_entries_cold_load_and_hot_query() {
        let mut history = Vec::with_capacity(2000);
        for i in 0i32..2000 {
            let cmd = match i % 5 {
                0 => format!("docker logs -f --tail 100 svc-{i}"),
                1 => format!("systemctl status app-{i}"),
                2 => format!("kubectl -n prod get pods -l app=svc-{i}"),
                3 => format!("git log --oneline -n {}", (i % 50) + 1),
                _ => format!("tail -n 200 /var/log/service-{i}.log"),
            };
            history.push(HistoryRecord {
                id: i64::from(i + 1),
                scope_key: "host:bench".to_string(),
                command: cmd,
                use_count: i64::from((i % 25) + 1),
                last_used_at: 1_700_000_000 + i64::from(i),
            });
        }

        let cold_start = Instant::now();
        let predictor = LocalCommandPredictor::new("host:bench", history, Vec::new(), Vec::new());
        let cold_elapsed = cold_start.elapsed();
        assert!(predictor.len() >= 2000);

        let queries = ["sys", "docker", "kube", "git ", "tail"];
        let mut samples_us = Vec::with_capacity(50);
        for round in 0..10 {
            for q in queries {
                let t0 = Instant::now();
                let res = predictor.predict(q, 8);
                let dt = t0.elapsed();
                assert!(!res.is_empty(), "round {round} query {q}");
                samples_us.push(dt.as_micros());
            }
        }
        samples_us.sort_unstable();
        let p95_us = samples_us[(samples_us.len() * 95) / 100];

        eprintln!(
            "[M6a bench 2000 entries] cold_load_ms={:.3}, hot_p95_us={p95_us}",
            cold_elapsed.as_secs_f64() * 1000.0
        );

        let max_budget_ms = if cfg!(debug_assertions) { 25 } else { 5 };
        assert!(
            p95_us < max_budget_ms * 1000,
            "hot query P95 {p95_us}us exceeded {max_budget_ms}ms budget"
        );
    }
}
