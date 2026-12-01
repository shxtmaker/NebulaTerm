<div align="center">

<img src="crates/app/assets/branding/nebulaterm-256.png" alt="NebulaTerm Logo" width="112" height="112" />

# NebulaTerm（星云终端）

**基于 Rust 与 GPUI 构建的 GPU 加速多协议远程终端与 AI 运维工作台**

[![Version](https://img.shields.io/badge/version-v0.4.4-9474f4?style=flat-square)](https://github.com/shxtmaker/NebulaTerm/tags)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-dea584?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![UI](https://img.shields.io/badge/UI-GPUI%200.2-5bc0de?style=flat-square)](https://www.gpui.rs/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-6bd4a2?style=flat-square)](#从源码构建与运行)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](#开源协议)

</div>

---

## 项目简介

**NebulaTerm（星云终端）** 是一款原生跨平台、GPU 硬件加速的现代远程运维工作台，采用 Rust（Edition 2024）与 [GPUI](https://www.gpui.rs/) 开发。它将多协议终端连接、双栏 SFTP 文件管理与在线编辑、SSH 端口转发隧道、实时系统资源监控以及分级权限隔离的多 CLI AI 助手整合在同一轻快界面中，所有配置与凭据均保存在本机。

---

## 核心特性

### 桌面体验与视觉设计
- **原生 GPU 硬件加速**：基于 GPUI 构建，低延迟文本渲染与流畅交互。
- **自绘一体标题栏**：融合品牌标识、工作区切换、会话标签、快捷工具与窗口控制按钮，支持按住标题栏空白或品牌区域平滑拖动窗口、双击最大化/还原及 Windows DWM 深浅色沉浸边框同步。
- **主题、壁纸与国际化**：支持深色、浅色及跟随系统主题切换，支持自定义终端背景图与透明度调节，内置**简体中文 / English** 一键切换。
- **多窗口与系统托盘**：支持多工作区窗口并行运行，Windows 下支持关闭窗口最小化至系统托盘保活后台会话。

### 多协议连接与平台支持边界
- **SSH（Windows / Linux / macOS）**：基于系统原生 OpenSSH；支持跳板机（`ProxyJump`），当目的主机启用已保存密码时，跳板子进程通过自举隔离 `ProxyCommand` 强制仅使用密钥/Agent 认证并剥离 `SSH_ASKPASS*`，物理隔离目的主机密码。
- **Telnet（Windows / Linux / macOS）**：内置原生 Telnet 终端客户端。
- **串口 Serial / COM / TTY（Windows / Linux / macOS）**：支持自定义波特率、数据位、校验位、停止位与流控。
- **RDP 远程桌面（仅 Windows）**：依赖 Windows 系统原生 `mstsc.exe` 启动远程桌面会话（Linux / macOS 平台不支持直接拉起 RDP）。
- **高效资产组织**：支持主机分组、收藏过滤、关键词/标签/端口即时搜索，以及网格与列表双视图切换。
- **OpenSSH 导入与工作区备份**：一键解析导入本地 OpenSSH `config` 文件或工作区 JSON，并支持多窗口并发修改时的冲突检测与三路合并。

### 终端引擎与高效运维
- **多标签与分屏**：支持远程会话与本地 PTY 终端标签页、分屏视图及会话日志自动/手动录制。
- **命令广播与快捷命令库**：支持将命令广播至多个活跃终端；内置个人常用命令与多行脚本库，每次发送前强制弹出目标核对确认窗。
- **增强终端渲染**：支持终端命令语法高亮与彩色 Emoji（Twemoji）渲染。
- **ZMODEM 安全传输**：内置 ZMODEM 协议支持 `sz` / `rz` 收发；**默认关闭自动接收**，远端触发 `sz` 时在终端横幅中由用户确认接收目录，底层采用独立 `.part` 临时文件写入、拒绝符号链接/重解析点、校验 CRC 与 `ZEOF` 后落盘，同名文件自动顺延重命名（如 `foo (1).txt`），绝不静默覆盖或提前截断既有文件。

### SFTP 双栏文件管理与在线编辑
- **失败安全文件传输**：左侧本机目录、右侧远程 SSH 目录，支持拖拽上传、递归目录传输与可取消队列。单文件下载/上传、远程文本编辑保存以及递归目录上传/下载均采用 `.part` 临时文件与安全替换（兼容 SFTP v3 不支持覆盖 `rename` 时的 `.bak` 交换与回滚，拒绝跟随符号链接），中途取消或失败不破坏既有文件。
- **内置远程文件编辑器**：直接在线编辑远程文本文件，提供编码/换行符检测、未保存更改保护与远程重载确认。

### SSH 端口转发隧道
- 支持 **本地转发（`-L`）**、**远程转发（`-R`）** 与 **动态 SOCKS5 代理（`-D`）**。
- 支持手动启停或绑定主机连接时自动启动，由独立子进程托管并在关闭/停止时回收转发进程。

### 实时系统资源监控与进程管理
- 支持**本机**与**远程 SSH 节点**约 1.5s 周期实时采样。
- 原生矢量折线图展示 **CPU、物理内存 / Swap、网络 Rx/Tx 与磁盘 I/O** 趋势。
- 内置远程进程管理器，支持按 PID / 用户 / 命令过滤、复制 PID 及带二次确认的 `SIGTERM` / `SIGKILL` 进程终止。

### 分级权限隔离的多 CLI AI 助手
- **双等级安全门禁**：自动扫描本机已安装的 AI CLI，按可验证的隔离能力严格分为两类，并在 AI 侧边栏展示安全等级徽章：
  - **受控只读模式（`Verified Read-Only`，默认放行）**：`Qoder CLI`、`Claude Code`、`OpenAI Codex CLI`。启动前强制执行 `--help` 安全标志校验，施加工具禁用/只读沙箱、禁 MCP、隔离工作目录与子进程环境变量白名单；若已安装版本缺少必需安全标志则拒绝按受控只读模式启动。
  - **未隔离模式（`Unisolated`，默认阻断）**：`Gemini CLI`（当前官方 CLI 缺乏统一的命令行全工具/扩展禁用开关）、`OpenCode`、`Aider`（已移除 `--yes` 自动确认参数）、`GitHub Copilot CLI`、`GitHub CLI (gh)` 以及自定义可执行文件。默认禁止运行，仅当用户在「设置」中显式开启「允许运行未隔离的 AI CLI（高风险）」后才放行，且仍施加环境变量白名单与隔离工作目录。
- **人工审核与建议式定位**：附带终端上下文发送前执行启发式敏感信息脱敏并要求人工核对确认；NebulaTerm 自身**仅展示诊断与命令建议，绝不自动向终端执行 AI 输出内容**。

### 本地加密库、操作追踪与进程管理
- **本地凭据保护**：所有工作区数据持久化在本机 SQLite 中，密码绝不写入主机 JSON 导出文件：
  - **Windows**：使用系统原生 **DPAPI（`CryptProtectData`）** 绑定主机 ID 加密。
  - **Linux / macOS**：使用**系统密钥环**（Linux 通过纯 Rust `zbus` 连接 Secret Service，macOS 使用原生 Keychain）保存随机 32 字节主密钥，配合 **`ChaCha20-Poly1305` AEAD**（AAD 绑定 `host_id`）加密存储；无可用系统密钥环时采用 **fail-closed** 策略直接拒绝保存，旧版不安全回退格式（`QSHELLV1`）已作废并提示重新设置。
- **私钥零托管**：SSH 密钥管理仅保存外部私钥文件的路径引用，不读取、不导入、不上传私钥正文，身份认证与主机指纹校验交由原生 OpenSSH 完成。
- **本地操作追踪**：在本地 SQLite 中持久化记录会话连接、命令发送摘要、SFTP 传输、隧道启停与配置变更等操作轨迹，定位于个人桌面端操作记录（非合规防篡改审计系统）。
- **子进程管理**：通过 `proc-tree` 托管子进程；Windows 下基于 Job Object 回收整个子进程树；Unix（Linux / macOS）下进程组级子孙清理将在 **v0.4.5** 补齐。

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

项目采用 Cargo Workspace 多 Crate 分层设计：

```text
NebulaTerm/
├── Cargo.toml                  # Workspace 清单（v0.4.4，Rust Edition 2024）
├── crates/
│   ├── app/                    # nebulaterm 主程序（GPUI 界面、终端、SFTP、监控、托盘、HTTPS+Ed25519 更新器）与 nebulaterm-sign 离线签名工具
│   ├── core/                   # core-model：核心数据结构、协议校验规则、中英文国际化词典
│   ├── store/                  # workspace-store：SQLite 存储、Schema 迁移、冲突合并、SSH Config 导入与 DPAPI / Keyring+AEAD 凭据库
│   ├── transport/              # ssh-transport：OpenSSH/SFTP/Askpass/JumpProxy/Tunnel/Telnet/Serial/RDP/ZMODEM 与资源采样
│   ├── ai/                     # qoder-ai：多 AI CLI 自动发现、分级安全门禁、环境白名单、上下文脱敏与诊断会话
│   └── proc-tree/              # proc-tree：跨平台子进程托管（Windows Job Object 等）
└── scripts/
    ├── cargo.ps1               # Windows MSVC + DirectX fxc 构建环境封装脚本
    ├── windows-installer/      # Windows WPF 图形化安装向导与清单化安全卸载程序源码
    ├── package-windows.ps1     # Windows x86_64 图形化安装向导（.exe）与便携包（.zip）打包脚本
    ├── test-windows-installer.ps1 # Windows 安装/卸载双重防护与清单清理自动化测试脚本
    ├── package-linux.sh        # Linux x86_64 发行包（.deb / .tar.gz）打包脚本
    └── publish-release.ps1     # 校验清单（SHA256SUMS.txt）、离线 Ed25519 签名（.sig）与 Release 上传脚本
```

---

## 从源码构建与运行

### 环境要求

- **通用依赖**：
  - [Rust](https://www.rust-lang.org/tools/install) 工具链（支持 Rust Edition 2024，建议使用最新 Stable 版本）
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

### 开发运行与测试

```bash
# 运行全部单元测试
cargo test --workspace --locked

# 启动桌面应用（Debug 模式）
cargo run -p nebulaterm

# 编译 Release 版本
cargo build --release -p nebulaterm --locked
```

> **Windows 开发者提示**：若终端尚未加载 MSVC 开发者环境，可直接使用封装脚本：
> ```powershell
> .\scripts\cargo.ps1 test --workspace --locked
> .\scripts\cargo.ps1 run -p nebulaterm
> ```

### 打包与签名发布

```powershell
# Windows x86_64（生成图形化向导 setup.exe 与 portable.zip）
.\scripts\package-windows.ps1 -Version 0.4.4 -OutDir dist\v0.4.4

# 使用仓库外离线 Ed25519 私钥签发 SHA256SUMS.txt.sig 并发布 Release
.\scripts\publish-release.ps1 -Tag v0.4.4 -DistDir dist\v0.4.4 -SigningKeyPath "$env:USERPROFILE\.nebulaterm-release-keys\release-signing.key"
```

```bash
# Linux x86_64（生成 .deb 与 .tar.gz，内含支持 --prefix / --interactive 的 install.sh）
bash scripts/package-linux.sh --version 0.4.4 --out-dir dist/v0.4.4
```

---

## 安装、数据存储与更新

- **Windows 图形化安装向导（`setup.exe`）**：
  - 支持自由浏览与自定义安装位置，选目录自动补全 `\NebulaTerm`；首次安装拒绝无本应用标识的非空目录，避免误选用户数据目录。
  - 安装完成后写入 `.nebulaterm-install-manifest.json` 产物清单；内置图形化卸载程序 `uninstall.exe` 严格仅清理清单列出的应用产物（兼容旧版无清单目录时仅清理已知内置白名单），目录完全为空时才移除目录，绝不递归删除无关用户文件。
- **本地数据目录**：
  - Windows：`%LOCALAPPDATA%\NebulaTerm`
  - Linux / macOS：`$HOME/NebulaTerm`
  - 可在「设置 → 本地工作区」中切换数据目录并复制迁移工作区数据（建议在无活跃录制、传输或未保存远程编辑的空闲态下操作；跨窗口写锁与暂存事务级迁移加固将在 **v0.4.5** 补齐），也可通过环境变量 `NEBULATERM_DATA_DIR` 自定义独立数据目录。
- **内置更新检查与验签**：
  - 默认更新仓库为官方 GitHub 仓库（`https://github.com/shxtmaker/NebulaTerm`），同时兼容 HTTPS 自建 Gitea 仓库；**全链路强制 HTTPS** 并禁止重定向降级至 HTTP。
  - 客户端内置官方离线 **Ed25519 公钥**：下载更新至 `.part` 临时文件后，必须依次通过 `SHA256SUMS.txt.sig` 签名校验与安装包流式 SHA-256 核对才会落盘并允许一键拉起安装；拉起安装前还会再次复核文件哈希。

---

## 开源协议

本项目基于 [MIT License](Cargo.toml) 开源。
