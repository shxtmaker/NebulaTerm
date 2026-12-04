<div align="center">

<img src="crates/app/assets/branding/nebulaterm-256.png" alt="NebulaTerm Logo" width="112" height="112" />

# NebulaTerm（星云终端）

**基于 Rust 与 GPUI 构建的 GPU 加速多协议远程终端与 AI 运维工作台**

[![Version](https://img.shields.io/badge/version-v0.5.0-9474f4?style=flat-square)](https://github.com/shxtmaker/NebulaTerm/tags)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-dea584?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![UI](https://img.shields.io/badge/UI-GPUI%200.2-5bc0de?style=flat-square)](https://www.gpui.rs/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-6bd4a2?style=flat-square)](#平台支持矩阵)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

</div>

---

## 项目简介

**NebulaTerm（星云终端）** 是一款原生跨平台、GPU 硬件加速的现代远程运维工作台，采用 Rust（Edition 2024）与 [GPUI](https://www.gpui.rs/) 开发。它将多协议终端连接、失败安全双栏 SFTP 文件管理与在线编辑、SSH 端口转发隧道、实时系统资源监控以及分级权限隔离的多 CLI AI 助手整合在同一轻快界面中，所有配置与凭据均保存在本机。

---

## 平台支持矩阵

| 能力域 | Windows (`x86_64`) | Linux (`x86_64`) | macOS | 说明与边界 |
| :--- | :--- | :--- | :--- | :--- |
| **SSH / SFTP / 隧道 / ZMODEM** | 完整支持 | 完整支持 | 完整支持 | 基于系统原生 OpenSSH；跳板机保存密码场景自动走自举隔离 `ProxyCommand`（跳板仅密钥/Agent，物理隔离目的主机密码）；SFTP 单文件/递归批量上传均采用 `.part` 暂存与全路径两阶段 `.bak` 逆序回滚；ZMODEM 接收走 `.part` 落盘与 CRC 校验（发送侧当前为内存缓冲发送，适用于中小文件，大文件流式分块发送计划后续补齐） |
| **Telnet** | 完整支持 | 完整支持 | 完整支持 | 原生内置 Telnet 客户端（TCP + IAC 选项/窗口尺寸协商） |
| **串口（Serial）** | Win32 Overlapped COM | POSIX `termios` + `poll` | POSIX `termios` + `poll` | Windows 使用 `COMx` / `\\.\COMx`；Linux 使用 `/dev/ttyUSB*`、`/dev/ttyACM*`、`/dev/ttyS*`；macOS 使用 `/dev/cu.*`、`/dev/tty.*`（零外部 `libudev` 依赖） |
| **系统资源监控** | 本机 (Win32/PDH) + 远程 SSH | 本机 (`/proc`) + 远程 SSH | 远程 SSH（本机计划后续补齐） | 远程采样与进程终止强绑定主机身份与递增代际号；macOS 当前版本显式返回本机监控暂不支持提示，远程 Linux SSH 监控正常可用 |
| **RDP 远程桌面** | 原生支持 | 不支持 | 不支持 | Windows 下调用 `mstsc.exe` 与 Win32 原生 `CredReadW`/`CredWriteW`/`CredDeleteW`（`CRED_PERSIST_SESSION` + 归属标识 + 凭据指纹匹配引用计数，拒绝覆盖外部条目或同地址异账号活跃会话并回退交互登录），已弃用 `cmdkey.exe` |
| **本地凭据加密存储** | Win32 DPAPI | Secret Service + AEAD | Keychain + AEAD | 主机与密码在单个 SQLite `IMMEDIATE` 事务内原子提交；非 Windows 使用系统密钥环保存随机 32B 主密钥 + `ChaCha20-Poly1305`（AAD 绑定 `host_id`），无密钥环时 **fail-closed** 拒绝保存 |
| **子进程树清理（`proc-tree`）** | Job Object 进程树 | `setsid` 进程组 (`-pgid`) | `setsid` 进程组 (`-pgid`) | Windows 通过 `CREATE_SUSPENDED` + Kill-on-Close Job Object 回收全部后代；Unix 通过 `pre_exec` 调用 `setsid()` 建立专属进程组并向 `-pgid` 依次发送 `SIGTERM → SIGKILL` 回收。<br>**POSIX 边界**：Unix 下若子孙进程主动调用 `setsid()` 或 `setpgid()` 脱离该进程组，将超出 `-pgid` 清理范围 |
| **系统托盘与统一退出保护** | 原生托盘 + 统一退出保护 | 窗口关闭/更新前统一退出保护 | 窗口关闭/更新前统一退出保护 | 保留 Windows“关闭最后窗口最小化至托盘”不作为退出；全局退出确认与保存期间冻结全部其余窗口只读遮罩，放行前全窗口脏态终检重扫，保存失败或新增改动立即中止退出并保留现场 |
| **数据目录迁移** | 空闲态后台异步迁移 | 空闲态后台异步迁移 | 空闲态后台异步迁移 | 迁移前跨全部窗口检测活跃录制、SFTP、AI 任务、未保存远程编辑与已打开配置表单/保存冲突；晋升前以 SHA-256 拒绝同名异内容覆盖、通过 `owned_files` 清单精确重试并全量 SHA-256 验收；隔离工作区（`NEBULATERM_DATA_DIR`）自动禁用目录迁移与改写默认引导配置 |
| **官方打包与更新验签** | WPF `.exe` 向导 + 便携 `.zip` | `.deb` + 便携 `.tar.gz` | 源码构建 | 更新全链路强制 HTTPS（禁降级重定向）+ 离线 Ed25519 验签（`SHA256SUMS.txt.sig`）+ 流式 SHA-256 校验；Windows 安装器写入产物清单，卸载仅删清单产物 |

---

## 核心特性

### 桌面体验与视觉设计
- **原生 GPU 硬件加速**：基于 GPUI 构建，低延迟文本渲染与流畅交互。
- **自绘一体标题栏**：融合品牌标识、工作区切换、会话标签、快捷工具与窗口控制按钮，支持按住标题栏空白或品牌区域平滑拖动窗口、双击最大化/还原及 Windows DWM 深浅色沉浸边框同步。
- **主题、壁纸与国际化**：支持深色、浅色及跟随系统主题切换，支持自定义终端背景图与透明度调节，内置**简体中文 / English** 一键切换。
- **多窗口、托盘与统一退出保护**：支持多工作区窗口并行运行；关闭任意含未保存远程编辑器的窗口、从托盘退出或在安装更新前退出时，统一将目标窗口置前/从托盘恢复并弹出保存确认框，保存失败即中止退出。

### 资产管理、导入与事务一致性
- **原子保存与并发冲突合并**：主机配置与凭据写入/清除在单个 SQLite `IMMEDIATE` 事务内原子提交，失败或并发冲突时旧配置与旧密码严格零变化；支持多窗口并发修改冲突检测与三路合并。
- **安全的 OpenSSH Config / JSON 导入**：导入解析具备主机数量上限（`10,000`）、单字段长度限制与展开字节内存预算，提前拦截别名乘法放大炸弹；合并与导入阶段严格约束每条 `PortForward` 仅允许绑定 `SSH` 协议主机。

### 终端引擎、SFTP、隧道与资源监控
- **多标签与分屏**：支持远程会话与本地 PTY 终端标签页、分屏视图、语法高亮、Twemoji 彩色 Emoji 及会话日志自动/手动录制。
- **命令广播与快捷命令库**：支持将命令广播至多个活跃终端；内置个人常用命令与多行脚本库，发送前强制弹出目标核对确认窗。
- **交互密码提示保护与多行认证命令排队**：自动识别终端中的 `sudo` / `sudo-rs` / `su` / `doas` / `ssh` / `passwd` 等中英文密码与口令提示，底栏自动切换为独立单行掩码密码输入模式（支持显示/隐藏切换、自动剔除首尾换行、拦截多行误粘贴、提交后 `zeroize` 清零且绝不写入审计日志）；发送含交互认证命令的多行脚本时按顶层语句边界自动分段排队，认证通过回 Shell 后自动放行，失败耗尽自动暂停并提供「发送下一行 / 继续发送 / 取消剩余」控制；终端画布在密码提示态粘贴自动禁用 Bracketed Paste 包裹。
- **ZMODEM 安全传输**：默认关闭自动接收，需在终端横幅确认接收目录；接收侧采用独立 `.part` 临时文件写入、拒绝符号链接/重解析点、校验 CRC 与 `ZEOF` 后落盘，同名文件自动顺延重命名（如 `foo (1).txt`）。*已知边界*：当前发送侧（`sz`）采用内存缓冲发送，适用于中小文件，大文件流式分块发送计划在后续迭代补齐。
- **失败安全 SFTP 与在线编辑器**：单文件上传/下载、远程文本编辑保存及递归目录传输均走 `.part` 临时文件与安全替换（递归批量上传采用两阶段提交与全路径逆序 `.bak` 回滚，拒绝跟随符号链接）；在线编辑器引入严格首次载入态门禁，读取失败前禁用保存避免空内容覆盖远端文件。
- **SSH 端口转发隧道与资源监控**：支持 `-L` / `-R` / `-D` 转发及主机连接自启；Windows/Linux 本机与远程 SSH 节点约 1.5s 周期采样 CPU、内存/Swap、网络与磁盘 I/O（macOS 支持远程 SSH 监控，本机监控显式提示暂不支持），采样与远程进程终止均强绑定主机身份与代际号。

---

## 受控 AI CLI 权限与版本矩阵

NebulaTerm 仅将 AI 助手定位于**建议式诊断工作台**（绝不自动向终端执行模型输出内容；附带上下文发送前强制启发式脱敏与人工核对）。所有 AI CLI 子进程均采用**环境变量白名单**（剥离 `SSH_AUTH_SOCK`、`SSH_ASKPASS*`、`AWS_*`、`LD_PRELOAD`、`NODE_OPTIONS` 等无关敏感/注入变量）并运行于独立隔离目录；窗口关闭或状态销毁（`Drop`）时立即取消 CLI 发现、探测、子进程启动与 stdin 写入。

| AI CLI | 协议适配器 | 隔离等级 | 默认门禁策略 | 启动前 `--help` 强制核验标志 / 隔离措施 |
| :--- | :--- | :--- | :--- | :--- |
| **Qoder CLI (`qodercli`)** | `QoderStreamJson` | `VerifiedReadOnly`（受控只读） | 默认放行 | 核验 `--config-dir`、`--cwd`、`--tools`、`--disallowed-tools`、`--strict-mcp-config`、`--permission-mode`、`--max-output-tokens`、`--no-session-persistence`、`--settings`、`-p`、`--output-format`；运行时禁用全部工具与 MCP 并传入独立配置/工作目录 |
| **Claude Code (`claude`)** | `ClaudeStreamJson` | `VerifiedReadOnly`（受控只读） | 默认放行 | 核验 `-p`、`--output-format`、`--verbose`、`--tools`、`--disallowedTools`、`--strict-mcp-config`、`--no-session-persistence`、`--setting-sources`；运行时施加 `--tools ""`、`--disallowedTools *`、`--strict-mcp-config`、`--no-session-persistence`、`--setting-sources ""` |
| **OpenAI Codex CLI (`codex`)** | `CodexJson` | `VerifiedReadOnly`（受控只读） | 默认放行 | 核验 `exec --help` 包含 `--sandbox`、`--cd`、`-c/--config`、`--json`、`--skip-git-repo-check`；运行时强制 `--sandbox read-only`、`--cd <isolated_work>`、`-c mcp_servers={}` |
| **Gemini CLI (`gemini`)** | `GeminiStreamJson` | `Unisolated`（未隔离） | **默认阻断**（需设置中显式 Opt-in） | 当前官方 CLI 缺乏统一的命令行全工具/扩展禁用开关，故诚实降级为未隔离；流协议严格确保 `error` 事件支配终态 |
| **OpenCode / Aider / Copilot / `gh` / 自定义 CLI** | `PlainText` | `Unisolated`（未隔离） | **默认阻断**（需设置中显式 Opt-in） | 已移除 `aider` 的 `--yes` 自动确认参数；若 `VerifiedReadOnly` 适配器所装版本缺少必需安全标志，同样自动降级拒跑并需显式 Opt-in |

---

## 本地操作追踪（审计日志）边界说明

| 维度 | 当前实现与定位 | 明确边界（非目标） |
| :--- | :--- | :--- |
| **存储位置** | 本机工作区 SQLite 数据库 `audit_events` 表（随工作区数据目录安全迁移一并迁移） | 面向个人桌面端操作回溯，**不是**防篡改合规审计系统或远程集中式 SIEM |
| **记录事件** | 会话打开、快捷命令/广播发送摘要、SFTP 传输与远程编辑保存、隧道启停、RDP 启动、AI 审批请求/完成、工作区导入/合并/数据目录迁移 | 仅记录操作元数据与脱敏摘要；**不记录**主机登录密码、终端交互密码、私钥正文或完整敏感命令参数 |
| **脱敏与展示** | 写入前经过启发式脱敏；设置页展示数据库真实总数与最新摘要，详情页按 `sequence` 游标分页（默认首屏 200 条，支持「加载更多（+200）」） | 启发式脱敏无法保证识别全部专有密钥格式，请勿在标签或备注中存放明文凭据 |

---

## 快捷键

| 快捷键 | 功能 |
| :--- | :--- |
| `Ctrl + Shift + F` | 跳转主机列表并聚焦搜索框 |
| `Ctrl + Shift + T` | 新建本地终端标签页 |
| `Ctrl + Shift + N` | 打开新的 NebulaTerm 窗口 |
| `Ctrl + Shift + A` | 显示 / 隐藏 AI 助手侧边栏 |
| `Ctrl + Shift + W` | 关闭当前活跃终端标签页 |
| `Ctrl + Tab` | 切换到下一个终端标签页 |

---

## 工作区架构

```text
NebulaTerm/
├── Cargo.toml                      # Workspace 清单（v0.5.0，Rust Edition 2024）
├── rust-toolchain.toml             # 固定 Rust stable 工具链及 rustfmt / clippy 组件
├── LICENSE                         # MIT 开源许可证
├── THIRD-PARTY-NOTICES.md          # 第三方依赖许可汇总（源自 Cargo.lock 元数据）
├── .gitea/workflows/ci.yml         # 内网 Gitea Actions Windows / Linux 双平台 CI 工作流
├── crates/
│   ├── app/                        # nebulaterm 主程序（GPUI 界面、migration.rs 迁移状态机、exit_guard.rs 退出协调器、HTTPS+Ed25519 更新器）与 nebulaterm-sign 离线签名工具
│   ├── core/                       # core-model：核心数据结构、协议校验规则、中英文国际化词典
│   ├── store/                      # workspace-store：SQLite 存储、单事务主机+凭据保存、Schema 迁移、三路合并、SSH Config 预算导入与 DPAPI / Keyring+AEAD 凭据库
│   ├── transport/                  # ssh-transport：OpenSSH/SFTP/Askpass/JumpProxy/Tunnel/Telnet/Serial/Win32 Native RDP/ZMODEM 与资源采样
│   ├── ai/                         # qoder-ai：多 AI CLI 可取消发现与探测、分级安全门禁、环境白名单、上下文脱敏与诊断会话
│   └── proc-tree/                  # proc-tree：跨平台子进程树托管（Windows Job Object / Unix setsid `-pgid` 进程组清理）
└── scripts/
    ├── cargo.ps1                   # 可移植 Windows MSVC + DirectX fxc 构建封装脚本（优先使用 PATH / CARGO_HOME）
    ├── cargo.sh                    # Unix / Git Bash 构建封装脚本
    ├── windows-installer/          # Windows WPF 图形化安装向导与清单化安全卸载程序源码
    ├── package-windows.ps1         # Windows x86_64 图形化安装向导（.exe）与便携包（.zip）打包脚本
    ├── test-windows-installer.ps1  # Windows 安装/卸载双重防护与清单清理自动化测试脚本
    ├── package-linux.sh            # Linux x86_64 发行包（.deb / .tar.gz）打包脚本
    └── publish-release.ps1         # 校验清单（SHA256SUMS.txt）、离线 Ed25519 签名（.sig）与 Release 上传脚本
```

---

## 从源码构建与运行

### 环境要求

- **通用依赖**：
  - [Rust](https://www.rust-lang.org/tools/install) 工具链（根目录 `rust-toolchain.toml` 已声明 `stable` + `rustfmt` + `clippy`）
  - 系统原生 `ssh` / `sftp` 客户端（OpenSSH）
- **Windows**：
  - Visual Studio 2022（勾选「使用 C++ 的桌面开发」工作负载）与 Windows SDK（含 DirectX 着色器编译器 `fxc.exe`）
- **Linux（Debian / Ubuntu）**：
  - 安装图形与编译依赖（凭据保护采用纯 Rust `zbus` 后端，无需额外安装 `libdbus-1-dev` 或 `libsecret-1-dev`）：
    ```bash
    sudo apt-get update
    sudo apt-get install -y build-essential pkg-config \
      libxcb1-dev libxkbcommon-dev libxkbcommon-x11-dev \
      libfontconfig1-dev libvulkan-dev libwayland-dev
    ```
  - 运行期如需保存主机密码，需具备已解锁的桌面 Secret Service 密钥环服务（如 `gnome-keyring` 或 `KWallet`）。
- **macOS**：
  - Xcode Command Line Tools

### 开发运行与质量门禁

```bash
# 格式检查（硬性门禁）
cargo fmt --all -- --check

# 严格 Clippy 静态检查
cargo clippy --workspace --all-targets --locked -- -D warnings

# 运行全部单元测试与集成测试
cargo test --workspace --locked

# 启动桌面应用（Debug 模式）
cargo run -p nebulaterm

# 编译 Release 版本
cargo build --release -p nebulaterm --locked
```

> **Windows 开发者提示**：若终端尚未加载 MSVC 开发者环境，可直接使用可移植封装脚本（自动检测 `PATH` / `CARGO_HOME` 中的 `cargo.exe` 并加载 Visual Studio C++ 环境，支持通过 `NEBULATERM_CARGO_EXE` / `CARGO_HOME` / `RUSTUP_HOME` 覆盖）：
> ```powershell
> .\scripts\cargo.ps1 fmt --all -- --check
> .\scripts\cargo.ps1 clippy --workspace --all-targets --locked -- -D warnings
> .\scripts\cargo.ps1 test --workspace --locked
> .\scripts\cargo.ps1 run -p nebulaterm
> ```

### 打包与签名发布

```powershell
# Windows x86_64（生成图形化向导 setup.exe 与 portable.zip）
.\scripts\package-windows.ps1 -Version 0.5.0 -OutDir dist\v0.5.0

# 使用仓库外离线 Ed25519 私钥签发 SHA256SUMS.txt.sig 并发布 Release
.\scripts\publish-release.ps1 -Tag v0.5.0 -DistDir dist\v0.5.0 -SigningKeyPath "$env:USERPROFILE\.nebulaterm-release-keys\release-signing.key"
```

```bash
# Linux x86_64（生成 .deb 与 .tar.gz，内含支持 --prefix / --interactive 的 install.sh）
bash scripts/package-linux.sh --version 0.5.0 --out-dir dist/v0.5.0
```

---

## 安装、数据存储与更新

- **Windows 图形化安装向导（`setup.exe`）**：
  - 支持自由浏览与自定义安装位置，选目录自动补全 `\NebulaTerm`；首次安装拒绝无本应用标识的非空目录，避免误选用户数据目录。
  - 安装完成后写入 `.nebulaterm-install-manifest.json` 产物清单；内置图形化卸载程序 `uninstall.exe` 严格仅清理清单列出的应用产物（兼容旧版无清单目录时仅清理已知内置白名单），目录完全为空时才移除目录，绝不递归删除无关用户文件。
- **本地数据目录与安全迁移**：
  - Windows：`%LOCALAPPDATA%\NebulaTerm`
  - Linux / macOS：`$HOME/NebulaTerm`
  - 可在「设置 → 本地工作区」中切换数据目录：迁移前跨窗口检测活跃录制、SFTP 传输、AI 任务与未保存远程编辑，空闲态加跨窗口写锁并在后台线程通过 `.nebulaterm-migration-staging` 暂存校验后切换，支持失败重试且自动通知所有已打开窗口热切换；也可通过环境变量 `NEBULATERM_DATA_DIR` 自定义独立数据目录。
- **内置更新检查与验签**：
  - 默认更新仓库为官方 GitHub 仓库（`https://github.com/shxtmaker/NebulaTerm`），同时兼容 HTTPS 自建 Gitea 仓库；**全链路强制 HTTPS** 并禁止重定向降级至 HTTP。
  - 客户端内置官方离线 **Ed25519 公钥**：下载更新至 `.part` 临时文件后，必须依次通过 `SHA256SUMS.txt.sig` 签名校验与安装包流式 SHA-256 核对才会落盘并允许一键拉起安装；点击安装前还会经过统一退出保护检查未保存远程编辑，并在拉起前再次复核文件哈希。

---

## 开源协议与第三方声明

- 本项目基于 [MIT License](LICENSE) 开源。
- 全部第三方依赖许可清单见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
