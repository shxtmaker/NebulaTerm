<div align="center">

<img src="crates/app/assets/branding/nebulaterm-256.png" alt="NebulaTerm Logo" width="112" height="112" />

# NebulaTerm（星云终端）

**基于 Rust 与 GPUI 构建的 GPU 加速多协议远程终端与 AI 运维工作台**

[![Version](https://img.shields.io/badge/version-v0.6.0-9474f4?style=flat-square)](https://github.com/shxtmaker/NebulaTerm/tags)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-dea584?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![UI](https://img.shields.io/badge/UI-GPUI%200.2-5bc0de?style=flat-square)](https://www.gpui.rs/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-6bd4a2?style=flat-square)](#平台支持矩阵)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

</div>

---

## 项目简介

**NebulaTerm（星云终端）** 是一款原生跨平台、GPU 硬件加速的现代远程运维工作台，采用 Rust（Edition 2024）与 [GPUI](https://www.gpui.rs/) 开发。它将多协议终端连接、失败安全双栏 SFTP 文件管理与在线编辑、SSH 端口转发隧道、实时系统资源监控，以及双向 MCP（`2025-11-25`）+ OpenAI 兼容 LLM 多轮 AI 运维助手与智能命令预测/描述转命令整合在同一轻快界面中，所有配置与凭据均保存在本机。

---

## 平台支持矩阵

| 能力域 | Windows (`x86_64`) | Linux (`x86_64`) | macOS | 说明与边界 |
| :--- | :--- | :--- | :--- | :--- |
| **SSH / SFTP / 隧道 / ZMODEM** | 完整支持 | 完整支持 | 完整支持 | 基于系统原生 OpenSSH；跳板机保存密码场景自动走自举隔离 `ProxyCommand`（跳板仅密钥/Agent，物理隔离目的主机密码）；SFTP 单文件/递归批量上传均采用 `.part` 暂存与全路径两阶段 `.bak` 逆序回滚；ZMODEM 接收走 `.part` 落盘与 CRC 校验（发送侧当前为内存缓冲发送，适用于中小文件，大文件流式分块发送计划后续补齐） |
| **Telnet** | 完整支持 | 完整支持 | 完整支持 | 原生内置 Telnet 客户端（TCP + IAC 选项/窗口尺寸协商） |
| **串口（Serial）** | Win32 Overlapped COM | POSIX `termios` + `poll` | POSIX `termios` + `poll` | Windows 使用 `COMx` / `\\.\COMx`；Linux 使用 `/dev/ttyUSB*`、`/dev/ttyACM*`、`/dev/ttyS*`；macOS 使用 `/dev/cu.*`、`/dev/tty.*`（零外部 `libudev` 依赖） |
| **系统资源监控** | 本机 (Win32/PDH) + 远程 SSH | 本机 (`/proc`) + 远程 SSH | 远程 SSH（本机计划后续补齐） | 远程采样与进程终止强绑定主机身份与递增代际号；macOS 当前版本显式返回本机监控暂不支持提示，远程 Linux SSH 监控正常可用 |
| **RDP 远程桌面** | 原生支持 | 不支持 | 不支持 | Windows 下调用 `mstsc.exe` 与 Win32 原生 `CredReadW`/`CredWriteW`/`CredDeleteW`（`CRED_PERSIST_SESSION` + 归属标识 + 凭据指纹匹配引用计数，拒绝覆盖外部条目或同地址异账号活跃会话并回退交互登录），已弃用 `cmdkey.exe` |
| **本地凭据加密存储** | Win32 DPAPI | Secret Service + AEAD | Keychain + AEAD | 主机与密码在单个 SQLite `IMMEDIATE` 事务内原子提交；非 Windows 使用系统密钥环保存随机 32B 主密钥 + `ChaCha20-Poly1305`（AAD 分别绑定 `host_id` 与 `nebulaterm-secret-v1:<secret_key>`），无密钥环时 **fail-closed** 拒绝保存；LLM / 外部 MCP 凭据额外在 `secret_entries` 中绑定 `CredentialEndpointScope` 接收端范围 |
| **子进程树清理（`proc-tree`）** | Job Object 进程树 | `setsid` 进程组 (`-pgid`) | `setsid` 进程组 (`-pgid`) | Windows 通过 `CREATE_SUSPENDED` + Kill-on-Close Job Object 回收全部后代；Unix 通过 `pre_exec` 调用 `setsid()` 建立专属进程组并向 `-pgid` 依次发送 `SIGTERM → SIGKILL` 回收。<br>**POSIX 边界**：Unix 下若子孙进程主动调用 `setsid()` 或 `setpgid()` 脱离该进程组，将超出 `-pgid` 清理范围 |
| **系统托盘与统一退出保护** | 原生托盘 + 统一退出保护 | 窗口关闭/更新前统一退出保护 | 窗口关闭/更新前统一退出保护 | 保留 Windows“关闭最后窗口最小化至托盘”不作为退出；全局退出确认与保存期间冻结全部其余窗口只读遮罩，放行前全窗口脏态终检重扫，保存失败或新增改动立即中止退出并保留现场 |
| **数据目录迁移** | 空闲态后台异步迁移 | 空闲态后台异步迁移 | 空闲态后台异步迁移 | 迁移前先触发本地 MCP Server **Draining 排空**（拒接新请求并核验在途请求清零），并跨全部窗口检测活跃录制、SFTP、AI/MCP 任务、未保存远程编辑与已打开配置表单/保存冲突；晋升前以 SHA-256 拒绝同名异内容覆盖、通过 `owned_files` 清单精确重试并全量 SHA-256 验收；隔离工作区（`NEBULATERM_DATA_DIR`）自动禁用目录迁移与改写默认引导配置 |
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

## 双向 MCP 与智能命令辅助安全架构

NebulaTerm 已彻底移除旧版外部 AI CLI 集成，改为原生 **OpenAI 兼容 LLM 引擎 + 双向 MCP（`2025-11-25`）+ 智能命令预测与描述转命令** 架构，全链路坚持「默认关闭、最小权限、可撤销授权、失败关闭（fail-closed）」安全边界：

| 架构域 | 核心实现与能力 | 安全边界与防护机制 |
| :--- | :--- | :--- |
| **OpenAI 兼容 LLM 引擎与凭据接收端绑定** | 支持任意 OpenAI 兼容 HTTP 端点（OpenAI、DeepSeek、Ollama、vLLM 等），提供 SSE 流式回复、Tool Calling 分片重组、连接探测、可选快速模型（`fast_model`）与单轮资源配额（`max_tool_rounds` / `max_tools_per_round` / `max_total_tool_calls` / `max_tool_result_bytes` / `max_turn_duration_secs`） | API Key 加密存于 `secret_entries` 并严格绑定 **`CredentialEndpointScope`**（`scheme + host + port + path_prefix`）；修改 `base_url` 自动解绑旧 Key 拒绝复用；HTTP 客户端**禁止跨源 `3xx` 重定向携带凭据**；非环回 `http://` 明文发 Key 显示高危警示；多轮对话引入跨线程版本化 **`EgressGrant`**（绑定接收端、模型、允许会话/主机来源、有效期与字节预算），支持随时即时撤销（中止在途任务并阻止旧状态回写）与新建对话清权，首次外发、切换端点（展示完整待发历史范围与截断标注）、作用域扩展或超预算前暂停确认；工具发现、审批等待、模型请求与工具调用共用统一绝对截止时间；终端/文件/工具输出封装为 `UNTRUSTED_DATA` 且代码层禁止其扩大授权 |
| **三权解耦与隔离策略** | 彻底解耦「读取对象授权（Read Scope）」「工具执行权限（Execution Policy）」与「数据外发授权（Egress Grant）」；内置 AI 助手与外部 MCP 客户端共用底层执行与票据机制，但持有完全独立的两套策略 | `BuiltinAssistantPolicy` 与 `ExternalMcpServerPolicy` 严格隔离，放宽任一方绝不连带放宽另一方；内置助手每轮可读范围严格锁定到 `(window_id, session_id, host_id, connection_generation)`，绝不随其他窗口切换越权读取；外部策略默认全禁用写工具、跨会话读、SFTP 与命令正文读；Tools 与 Resources（`nebulaterm://hosts`、`nebulaterm://sessions`、`nebulaterm://sessions/{id}/output`）经同一权限与启发式脱敏网关（明确标注 `redact_context` 为启发式脱敏而非完整 DLP）；`list_snippets` 仅返回元数据，`list_hosts` 不暴露密码/私钥内容且默认省略本地私钥路径 |
| **本地 MCP Server（`127.0.0.1` + `--mcp-stdio` 桥接）** | 默认关闭（`enabled = false`），仅绑定本机环回 `127.0.0.1:<port>/mcp`（默认 `38420`），严格遵循 **MCP `2025-11-25` Streamable HTTP**，同时提供轻量非 GUI 入口 `nebulaterm --mcp-stdio` 供 stdio 客户端桥接 | 长效 Bearer Token 常量时间校验并支持一键轮换（立即吊销旧 Token 及存量 Bearer 会话）；严格校验 `Host`、`Origin`（非环回返回 `403`）与 `MCP-Protocol-Version`；JSON-RPC 通知返回空体 `202 Accepted`、`GET /mcp` 返回 `405`、过期/吊销会话返回 `404`、`DELETE /mcp` 撤销会话；在途请求于等待 UI 前即登记可撤销会话身份与代次，会话关闭、令牌轮换或停止服务立即中止在途等待与未决票据；`ReadOnlyOnly` 在 `tools/call` 分发层硬性拦截写工具；短期桥接凭据 `mcp-runtime.json` 仅落于 **OS 用户私有运行目录**（Unix 核验 `0700`/`0600` 与属主、Windows 强制受保护私有 DACL 与属主校验并拒绝 `Everyone`/非受信任主体 ACE、全平台防符号链接/重解析点与双实例活 PID 冲突），`--mcp-stdio` 不为 `202` 通知伪造输出且 `--url` 模式绝不读取或携带本地运行凭据；数据目录迁移前自动触发 **Draining** 排空保护 |
| **外部 MCP Client 安全接入** | 内置 AI 助手可连接外部 **`stdio`**（经 `proc-tree` 托管进程树）与 **`Streamable HTTP`**（`2025-11-25`）MCP Server；支持区分 Claude/Cursor（`mcpServers`）与 VS Code（`servers`）格式的 JSON 互导 | **新导入服务强制默认停用（`enabled = false`）** 且导入零进程启动；拒导含不支持变量占位符（`${...}`）的配置；全字段扫描 `headers`/`env`/`args`（含短选项、紧连与等号写法）/URL 查询参数，手填与导入敏感头（含 `Cookie`）统一加密转存至绑定接收端的凭据库且拒绝明文落盘或跨端点泄漏，运行期按目标绑定恢复 `:arg:`/`:url:` 凭据、删除/替换配置同步清理全部关联密文，导出仅留脱敏占位引用；工具分页统一去重游标并限量；`stdio` 首次启动或改配置前弹出**独立启动确认窗**（明示完整路径/参数/`cwd`/环境变量名，用户拒绝启动数为 `0`），强制环境变量白名单并禁止显式 `env` 恢复 `LD_PRELOAD`/`DYLD_*`/`NODE_OPTIONS`/`PYTHONSTARTUP`/`SSH_AUTH_SOCK` 等受限注入变量；**绝不信任服务端自报 `readOnlyHint: true`**，工具授权与连接配置指纹分离，支持跨窗口即时撤销工具授权与淘汰旧连接池 |
| **终端写工具与受控 SFTP 边界** | 提供 `open_session`、`send_command`、`sftp_list_dir`、`sftp_read_file`、`sftp_write_file`、`sftp_mkdir`、`sftp_delete` 等受控工具，并在 `danger.rs` 提供高危风险静态标注 | **首版对任意 `send_command` 强制逐次 GUI 审批**（风险分级器仅用于 UI 标注与理由提示，绝不作为自动放行依据），每次写操作签发一次性 **`ApprovalTicket`**（120s TTL，绑定窗口/会话/`connection_generation`/参数摘要/`policy_epoch`/工作区），终态（完成/拒绝/取消/超时）即时释放动作正文与终端基线快照并改用有界 TTL 墓碑防重放；写入前在目标窗口 UI 线程实时 `sync_viewport()` 原子复核非密码态、无待发认证队列且连接未变后消费（重复批准最多执行 1 次）；`send_command` 拒绝多行脚本，尾部等待期间进入密码提示态立即截断扣留输出；区分 `dispatched`/`completed`/`outcome_unknown` 且对 `outcome_unknown` **绝不自动重试**；受控 SFTP 审批冻结不可变主机配置快照并在弹窗展示实际目标（变更即拒），强制每主机 **`ai_sftp_allowed_roots`** 绝对路径白名单（默认空即全拒，禁相对路径/`~`/`..`/`/etc`/`/boot`/`.ssh`）、远端真实路径与逐级父目录符号链接 **fail-closed** 核验，文件正文与命令库正文读取接入单次可过期审批入口，`sftp_write_file` 如实返回「单步原子覆盖或带备份回滚两步替换（第二步前目标可能短暂不存在）」语义 |
| **命令预测与描述转命令** | **默认纯本地零网络**：融合当前 `scope_key` 命令历史（`local` / `host:<id>`）、个人 Snippets 与内置 **180+ 条运维词典** 提供上方悬浮 Popover 与行尾内联预览；支持 `# 描述` / `Ctrl + L` / 自然语言意图三合一触发，离线态检索内置 **66+ 条中英文运维意图词典** | 跨主机命令历史默认隔离，历史入库自动过滤空白、多行与敏感凭据输入（`contains_sensitive_cli_input`，覆盖带空格密码参数与带认证 URL）；在线描述转换、LLM 输入前缀外发与附带终端上下文**均默认关闭**，离线态严格零网络请求；密码提示态、待发认证队列、广播模式、敏感输入、IME 组字态及多行/`#!`/`#` 注释块前置零联网拦截；按用途（前缀预测 vs 描述转命令）、端点、模型与已批准终端上下文行数分别保存独立外发授权，前缀预测具备独立首次授权入口，扩大上下文范围或切换端点/模型时强制重新确认；异步响应绑定五元组修订号 **`CommandAssistRevision`**（窗口/会话/连接代次/输入修订号/请求号）防迟到串台，转换结果仅回填底部输入框（支持 1–3 候选切换、高危警告与「还原原描述 / 按原样发送」），**绝不自动执行** |

---

## 本地操作追踪（审计日志）边界说明

| 维度 | 当前实现与定位 | 明确边界（非目标） |
| :--- | :--- | :--- |
| **存储位置** | 本机工作区 SQLite 数据库 `workspace.db`（Schema v6）中的 `audit_events` 表（随工作区数据目录安全迁移一并迁移；从 v1–v5 升级至 v6 前自动通过 `VACUUM INTO` 在同目录生成不覆盖备份 `workspace.db.v{n}.pre-v6.bak` 以便人工回退恢复） | 面向个人桌面端操作回溯，**不是**防篡改合规审计系统或远程集中式 SIEM |
| **记录事件** | 会话打开、快捷命令/广播发送摘要、SFTP 传输与远程编辑保存、隧道启停、RDP 启动、MCP 工具调用/资源读取/审批/Server 启停与 Token 轮换排空、外部 MCP 导入/启动/工具授权与撤销、AI 请求与 `EgressGrant` 外发授权、命令描述转换/外发确认与历史清空、工作区导入/合并/数据目录迁移 | 仅记录操作元数据与脱敏摘要；**不记录**主机登录密码、终端交互密码、API Key / Bearer Token、私钥正文或完整敏感命令参数 |
| **脱敏与展示** | 写入前经过启发式脱敏；设置页展示数据库真实总数与最新摘要，详情页按 `sequence` 游标分页（默认首屏 200 条，支持「加载更多（+200）」） | 启发式脱敏无法保证识别全部专有密钥格式，请勿在标签或备注中存放明文凭据 |

---

## 快捷键

### 全局与窗口导航

| 快捷键 | 功能 |
| :--- | :--- |
| `Ctrl + Shift + F` | 跳转主机列表并聚焦搜索框 |
| `Ctrl + Shift + T` | 新建本地终端标签页 |
| `Ctrl + Shift + N` | 打开新的 NebulaTerm 窗口 |
| `Ctrl + Shift + A` | 显示 / 隐藏 AI 助手侧边栏 |
| `Ctrl + Shift + W` | 关闭当前活跃终端标签页 |
| `Ctrl + Tab` | 切换到下一个终端标签页 |

### 底部命令栏命令辅助（密码输入模式下完全隔离禁用）

| 快捷键 | 功能 |
| :--- | :--- |
| `Tab` | 采纳当前高亮的命令预测候选 |
| `→` | 单行且光标位于行尾、存在首选内联预览时，采纳内联补全 |
| `↑` / `↓` | 单行且预测 Popover 展开时切换候选（多行模式自动让渡给光标移动） |
| `Esc` | 关闭预测 Popover、取消在途转换请求并清除说明条 |
| `Ctrl + L` | 触发命令描述转命令（默认离线词典匹配；显式授权后走在线 LLM 转换） |

---

## 工作区架构

```text
NebulaTerm/
├── Cargo.toml                      # Workspace 清单（v0.6.0，Rust Edition 2024）
├── rust-toolchain.toml             # 固定 Rust stable 工具链及 rustfmt / clippy 组件
├── LICENSE                         # MIT 开源许可证
├── THIRD-PARTY-NOTICES.md          # 第三方依赖许可汇总（源自 Cargo.lock 元数据）
├── .gitea/workflows/ci.yml         # 内网 Gitea Actions Windows / Linux 双平台 CI 工作流
├── crates/
│   ├── app/                        # nebulaterm 主程序（GPUI 界面、mcp_bridge.rs 双向 MCP 网关与一次性票据、assistant.rs 多轮 AI 助手与 EgressGrant、command_assist.rs 命令预测与描述转换、settings_mcp.rs 设置页、migration.rs 迁移与 Draining 状态机、exit_guard.rs 退出协调器、HTTPS+Ed25519 更新器）与 nebulaterm-sign 离线签名工具
│   ├── core/                       # core-model：核心数据结构、CredentialEndpointScope、独立内外策略、LLM/MCP/命令辅助配置、协议与 SFTP 根目录校验、中英文国际化词典
│   ├── store/                      # workspace-store：SQLite Schema v6 存储（升级前自动生成 workspace.db.v{n}.pre-v6.bak 备份）、单事务主机+凭据保存、secret_entries 接收端绑定凭据库、command_history（非空 scope_key 去重与敏感过滤）、三路合并、SSH Config 预算导入与 DPAPI / Keyring+AEAD 加密库
│   ├── transport/                  # ssh-transport：OpenSSH/SFTP（含受控根目录白名单、远端真实路径与父目录符号链接 fail-closed 核验及原子覆盖/备份回滚语义）/Askpass/JumpProxy/Tunnel/Telnet/Serial/Win32 Native RDP/ZMODEM 与资源采样
│   ├── ai/                         # nebulaterm-ai：OpenAI 兼容流式 LLM 引擎、双向 MCP 2025-11-25 协议/Client/Server/--mcp-stdio 桥接与私有运行文件、启发式脱敏与敏感输入过滤（redact.rs）、静态风险分级（danger.rs）、纯本地零网络命令预测与离线运维意图词典（predict.rs）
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
.\scripts\package-windows.ps1 -Version 0.6.0 -OutDir dist\v0.6.0

# 使用仓库外离线 Ed25519 私钥签发 SHA256SUMS.txt.sig 并发布 Release
.\scripts\publish-release.ps1 -Tag v0.6.0 -DistDir dist\v0.6.0 -SigningKeyPath "$env:USERPROFILE\.nebulaterm-release-keys\release-signing.key"
```

```bash
# Linux x86_64（生成 .deb 与 .tar.gz，内含支持 --prefix / --interactive 的 install.sh）
bash scripts/package-linux.sh --version 0.6.0 --out-dir dist/v0.6.0
```

---

## 安装、数据存储与更新

- **Windows 图形化安装向导（`setup.exe`）**：
  - 支持自由浏览与自定义安装位置，选目录自动补全 `\NebulaTerm`；首次安装拒绝无本应用标识的非空目录，避免误选用户数据目录。
  - 安装完成后写入 `.nebulaterm-install-manifest.json` 产物清单；内置图形化卸载程序 `uninstall.exe` 严格仅清理清单列出的应用产物（兼容旧版无清单目录时仅清理已知内置白名单），目录完全为空时才移除目录，绝不递归删除无关用户文件。
- **本地数据目录与安全迁移**：
  - Windows：`%LOCALAPPDATA%\NebulaTerm`
  - Linux / macOS：`$HOME/NebulaTerm`
  - 可在「设置 → 本地工作区」中切换数据目录：迁移前先触发本地 MCP Server **Draining 排空**并跨窗口检测活跃录制、SFTP 传输、AI/MCP 任务与未保存远程编辑，空闲态加跨窗口写锁并在后台线程通过 `.nebulaterm-migration-staging` 暂存校验后切换，支持失败重试且自动通知所有已打开窗口热切换；数据库从 v1–v5 升级至 Schema v6 前自动在同一目录生成 `workspace.db.v{n}.pre-v6.bak` 备份；也可通过环境变量 `NEBULATERM_DATA_DIR` 自定义独立数据目录。
- **内置更新检查与验签**：
  - 默认更新仓库为官方 GitHub 仓库（`https://github.com/shxtmaker/NebulaTerm`），同时兼容 HTTPS 自建 Gitea 仓库；**全链路强制 HTTPS** 并禁止重定向降级至 HTTP。
  - 客户端内置官方离线 **Ed25519 公钥**：下载更新至 `.part` 临时文件后，必须依次通过 `SHA256SUMS.txt.sig` 签名校验与安装包流式 SHA-256 核对才会落盘并允许一键拉起安装；点击安装前还会经过统一退出保护检查未保存远程编辑，并在拉起前再次复核文件哈希。

---

## 开源协议与第三方声明

- 本项目基于 [MIT License](LICENSE) 开源。
- 全部第三方依赖许可清单见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
