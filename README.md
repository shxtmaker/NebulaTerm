<div align="center">

<img src="crates/app/assets/branding/nebulaterm-256.png" alt="NebulaTerm Logo" width="112" height="112" />

# NebulaTerm（星云终端）

**基于 Rust 与 GPUI 构建的 GPU 加速多协议远程终端与 AI 运维工作台**

[![Version](https://img.shields.io/badge/version-v0.4.3-9474f4?style=flat-square)](https://github.com/shxtmaker/NebulaTerm/tags)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-dea584?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![UI](https://img.shields.io/badge/UI-GPUI%200.2-5bc0de?style=flat-square)](https://www.gpui.rs/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-6bd4a2?style=flat-square)](#从源码构建与运行)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](#开源协议)

</div>

---

## 项目简介

**NebulaTerm（星云终端）** 是一款原生跨平台、GPU 硬件加速的现代远程运维工作台，采用 Rust（Edition 2024）与 [GPUI](https://www.gpui.rs/) 开发。它将多协议终端连接、双栏 SFTP 文件管理与在线编辑、SSH 端口转发隧道、实时系统资源监控以及“只提建议、绝不越权”的多 CLI AI 助手整合在同一轻快界面中，所有配置与凭据均保存在本机。

---

## 核心特性

### 桌面体验与视觉设计
- **原生 GPU 硬件加速**：基于 GPUI 构建，低延迟文本渲染与流畅交互。
- **自绘一体标题栏**：融合品牌标识、工作区切换、会话标签、快捷工具与窗口控制按钮，支持按住标题栏空白或品牌区域平滑拖动窗口、双击最大化/还原及 Windows DWM 深浅色沉浸边框同步。
- **主题、壁纸与国际化**：支持深色、浅色及跟随系统主题切换，支持自定义终端背景图与透明度调节，内置**简体中文 / English** 一键切换。
- **多窗口与系统托盘**：支持多工作区窗口并行运行，Windows 下支持关闭窗口最小化至系统托盘保活后台会话。

### 多协议连接与主机资产管理
- **全协议支持**：内置 **SSH**（支持跳板机 `ProxyJump`）、**Telnet**、**串口（Serial / COM / TTY）** 与 **RDP 远程桌面** 启动管理。
- **高效资产组织**：支持主机分组、收藏过滤、关键词/标签/端口即时搜索，以及网格与列表双视图切换。
- **OpenSSH 导入与工作区备份**：一键解析导入本地 OpenSSH `config` 文件或工作区 JSON，并支持多窗口并发修改时的冲突检测与三路合并。

### 终端引擎与高效运维
- **多标签与分屏**：支持远程会话与本地 PTY 终端标签页、分屏视图及会话日志自动/手动录制。
- **命令广播与快捷命令库**：支持将命令广播至多个活跃终端；内置个人常用命令与多行脚本库，每次发送前强制弹出目标核对确认窗。
- **增强终端渲染**：支持终端命令语法高亮与彩色 Emoji（Twemoji）渲染。
- **ZMODEM 传输**：内置 ZMODEM 协议支持，可直接响应终端内的 `sz` / `rz` 文件收发请求。

### SFTP 双栏文件管理与在线编辑
- **双栏直观传输**：左侧本机目录、右侧远程 SSH 目录，支持拖拽本地文件上传、递归目录传输与可取消的传输队列。
- **内置远程文件编辑器**：直接在线编辑远程文本文件，提供编码/换行符检测、未保存更改保护与远程重载确认。

### SSH 端口转发隧道
- 支持 **本地转发（`-L`）**、**远程转发（`-R`）** 与 **动态 SOCKS5 代理（`-D`）**。
- 支持手动启停或绑定主机连接时自动启动，由独立进程树托管，应用退出时自动清理托管转发进程，避免端口与进程残留。

### 实时系统资源监控与进程管理
- 支持**本机**与**远程 SSH 节点**约 1.5s 周期实时采样。
- 原生矢量折线图展示 **CPU、物理内存 / Swap、网络 Rx/Tx 与磁盘 I/O** 趋势。
- 内置远程进程管理器，支持按 PID / 用户 / 命令过滤、复制 PID 及带二次确认的 `SIGTERM` / `SIGKILL` 进程终止。

### 建议式多 CLI AI 助手（安全可控）
- **自动发现本机 AI CLI**：自动扫描并切换以下已安装的命令行 AI 工具，也支持指定自定义可执行文件：
  - `Qoder CLI`、`Claude Code`、`OpenAI Codex CLI`、`Gemini CLI`、`OpenCode`、`Aider`、`GitHub Copilot CLI`、`GitHub CLI (gh)`
- **人工审核与只读边界**：支持一键附带当前终端输出上下文，发送前自动进行启发式敏感凭据脱敏并要求人工核对确认；AI **仅输出诊断与命令建议，绝不自动执行任何终端操作**。

### 本地加密库与安全审计
- **本地凭据保护**：所有工作区数据持久化在本机 SQLite 中；Windows 下使用系统 **DPAPI（`CryptProtectData`）** 加密主机密码（非 Windows 平台提供带完整性校验的加密回退机制），密码绝不写入主机 JSON 导出文件。
- **私钥零托管**：SSH 密钥管理仅保存外部私钥文件的路径引用，不读取、不导入、不上传私钥正文，身份认证与主机指纹校验交由原生 OpenSSH 完成。
- **完整操作审计**：持久化记录会话连接、命令发送、SFTP 传输、隧道启停与配置变更的真实操作轨迹。
- **进程树隔离**：通过 `proc-tree`（Windows 下基于 Job Object）管理全部子进程，确保异常退出或关闭标签时零孤儿进程泄漏。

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
├── Cargo.toml                  # Workspace 清单（v0.4.3，Rust Edition 2024）
├── crates/
│   ├── app/                    # nebulaterm 主程序：GPUI 界面、主题、终端视图、SFTP/编辑器、监控、托盘与更新器
│   ├── core/                   # core-model：核心数据结构、协议校验规则、中英文国际化词典
│   ├── store/                  # workspace-store：SQLite 存储、Schema 迁移、冲突合并、SSH Config 导入与本地凭据加密库
│   ├── transport/              # ssh-transport：OpenSSH/SFTP/Askpass/Tunnel/Telnet/Serial/RDP/ZMODEM 与资源采样
│   ├── ai/                     # qoder-ai：多 AI CLI 自动发现、隔离工作目录、上下文脱敏与只读诊断会话
│   └── proc-tree/              # proc-tree：跨平台子进程树托管（Windows Job Object 等）
└── scripts/
    ├── cargo.ps1 / cargo.sh    # Windows MSVC + DirectX fxc 构建环境封装脚本
    ├── windows-installer/      # Windows WPF 图形化安装向导与独立卸载程序源码
    ├── package-windows.ps1     # Windows x86_64 图形化安装向导（.exe）与便携包（.zip）打包脚本
    ├── package-linux.sh        # Linux x86_64 发行包（.deb / .tar.gz）打包脚本
    └── publish-release.ps1     # 校验清单（SHA256SUMS.txt）生成与 GitHub / Gitea Release 上传脚本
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
  - 安装图形与编译依赖：
    ```bash
    sudo apt-get update
    sudo apt-get install -y build-essential pkg-config \
      libxcb1-dev libxkbcommon-dev libxkbcommon-x11-dev \
      libfontconfig1-dev libvulkan-dev libwayland-dev
    ```
- **macOS**：
  - Xcode Command Line Tools

### 开发运行与测试

```bash
# 运行全部单元测试
cargo test --workspace

# 启动桌面应用（Debug 模式）
cargo run -p nebulaterm

# 编译 Release 版本
cargo build --release -p nebulaterm
```

> **Windows 开发者提示**：若终端尚未加载 MSVC 开发者环境，可直接使用封装脚本：
> ```powershell
> .\scripts\cargo.ps1 test --workspace
> .\scripts\cargo.ps1 run -p nebulaterm
> ```

### 打包发行安装包

```powershell
# Windows x86_64（生成支持自定义安装位置的图形化向导 setup.exe 与 portable.zip）
.\scripts\package-windows.ps1 -Version 0.4.3 -OutDir dist\v0.4.3
```

```bash
# Linux x86_64（生成 .deb 与 .tar.gz，内含支持 --prefix / --interactive 的 install.sh）
bash scripts/package-linux.sh --version 0.4.3 --out-dir dist/v0.4.3
```

---

## 安装、数据存储与更新

- **Windows 图形化安装向导（`setup.exe`）**：
  - 支持自由浏览与**自定义安装位置**、切换「仅当前用户 / 所有用户（自动 UAC 提权）」、按需勾选桌面/开始菜单快捷方式与 `PATH` 环境变量，并实时校验目标磁盘剩余空间。
  - 安装目录内自带图形化卸载程序 `uninstall.exe`（默认保留本地配置与会话数据，可按需勾选一并清理）；同时也支持 `/S` / `--quiet`、`--install-dir`、`--add-to-path` 等静默部署参数。
- **本地数据目录**：
  - Windows：`%LOCALAPPDATA%\NebulaTerm`
  - Linux / macOS：`$HOME/NebulaTerm`
  - 可在「设置 → 本地工作区」中直接选择新目录并执行无损自动迁移，也可通过环境变量 `NEBULATERM_DATA_DIR` 自定义独立数据目录（便于多环境隔离或便携使用）。
- **内置更新检查**：默认更新仓库为官方 GitHub 仓库（`https://github.com/shxtmaker/NebulaTerm`），同时兼容自建 Gitea 仓库；自动检测最新 Release 版本、下载对应平台安装包，并支持在 Windows 下直接拉起安装向导。

---

## 开源协议

本项目基于 [MIT License](Cargo.toml) 开源。
