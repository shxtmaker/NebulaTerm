# NebulaTerm 迭代实施计划（移除 AI CLI 改为双向 MCP 支持 + 命令预测与描述自动转命令）

> 制定日期：2026-12-09｜修订版本：**v2（按审阅报告修订，待复审）**
> 审阅依据：`H:\AI\ChatGPT\review\NebulaTerm-MCP与命令辅助-迭代方案审阅报告.md`
> 目标仓库：`http://192.168.3.100:3300/lqy/NebulaTerm.git`（基线提交 `63c02ad6f6eb6e5cd7f8fbf83a88c6732395f5b5`，`v0.5.0`；本地 `origin` 已同步更新至该地址）
> 开发 Worktree：`H:\AI\antigravity\NebulaTerm-mcp`
> 开发分支：`feat/mcp-and-command-assist`（基于 `main` 创建）
> 文档状态：**修改后待复审**；复审通过后按本计划分阶段在 Worktree 中实施并验收，本轮暂不升级版本号。

> **v2 修订摘要（逐项闭环审阅报告 8 项问题与 6 项实施顺序调整）**：
> 1. **解耦三类权限**：彻底分离「读取对象授权（Read Scope）」「工具执行权限（Execution Policy）」与「数据外发目的地授权（Egress Grant）」，并拆分内置 AI 助手与外部 MCP 客户端两套独立策略；
> 2. **收紧外部 MCP Server 安全边界（D06）**：新导入默认停用；首次启动/测试连接前独立弹窗确认完整路径、参数、工作目录与环境变量名；禁用凭不可信 `readOnlyHint` 自动放行，改为默认逐次确认 + 指纹绑定可撤销授权，禁止显式 `env` 恢复受限注入变量；
> 3. **收紧只读取数与外发防护（D05/D07）**：默认读取作用域收窄至当前选中单会话；元数据与正文分离（`list_snippets` 仅返回元数据）；Tools 与 Resources 共用同一脱敏与权限网关；不可信数据不得扩大授权；多轮外发引入显式目的地、有效期与字节预算及发送前预览；
> 4. **首版取消任意命令自动放行并增加写入前状态复核（D05/3.4）**：首版对任意 `send_command` 一律人工确认；引入一次性绑定票据（窗口/会话/连接代次/参数摘要/到期时间），写入前实时刷新视口并原子消费；拒绝 MCP 多段队列与 `OutcomeUnknown` 自动重试；
> 5. **命令预测与描述转换独立外发授权与竞态防护（D08–D11）**：拆分本地预测、本地识别、在线转换、前缀外发、上下文外发五项独立开关（联网与附带上下文均默认关闭）；广播模式/密码态/认证等待/敏感参数/IME 组字/多行脚本首行注释前置拦截；响应绑定五元组修订号防止迟到回填串台；
> 6. **修复 SQLite 历史去重 Bug（3.2）**：改用非空 `scope_key`（`local` / `host:<id>`）解决 SQLite `UNIQUE` 对 `NULL` 不去重缺陷；跨主机历史默认隔离，增补含空格密码参数与带认证 URL 过滤；
> 7. **凭据绑定接收端与运行文件加固（3.2/3.5/3.6）**：密钥绑定 `scheme+host+port+path` 接收端并禁用跨源重定向带凭据；导入覆盖 `headers`/`env`/`args`/query 参数且导出仅留引用；运行文件移至用户私有运行目录并使用短期桥接凭据，`--url` 不带本地凭据；
> 8. **如实定义 SFTP 语义与根目录白名单（3.4）**：区分直接原子覆盖与带备份回滚替换；强制每主机绝对允许根目录与真实路径/符号链接核验，后端无法保证时 fail-closed 拒绝自动操作；
> 9. **调整 M1–M7 实施顺序与门禁**：M1 增加 v5 自动备份与可恢复路径并提前拆除全部旧 CLI 引用（补齐 `crates/app/Cargo.toml`、`library.rs`、`store/tests.rs`）；固定 MCP `2025-11-25` 协议与 VS Code/Claude 配置差异；M4 先以模拟工具验通门禁再开放真实能力；M6 拆分纯本地（M6a）与联网（M6b）；M7 补齐 Windows + Linux 实测矩阵并分栏记录结果。

---

## 一、已确认产品与架构决策总表（修订版）

| 决策域 | 修订后方案 | 核心安全边界与失效条件 |
| :--- | :--- | :--- |
| **D01 AI CLI 彻底移除** | 移除全部外部 AI CLI 发现、探测、隔离启动与协议解析逻辑（`qodercli`/`claude`/`codex`/`gemini`/`opencode`/`aider`/`copilot`/`gh`/自定义 CLI 及 `scripts/install-qoder.ps1`），在 **M1** 一次性拆除所有编译期引用 | 保留启发式脱敏 `redact_context`（明确标注其非完整 DLP）；旧版工作区 JSON 中的 `ai_cli_*` / `qoder_executable` 字段由 serde 静默忽略；v5→v6 升级前自动备份 `workspace.db.v5.bak` 确保可人工回退恢复 |
| **D02 MCP 双向架构** | **MCP Server + MCP Client 双向支持**：固定首版协议为 **MCP `2025-11-25`**；外部客户端通过本地 MCP Server 访问 NebulaTerm，内置 AI 助手通过 MCP Client 连接外部 MCP Server 并可调用内置工具 | 内置 AI 助手与外部 MCP 客户端**共用底层执行器与审批票据机制，但持有两套独立策略配置**（`BuiltinAssistantPolicy` 与 `ExternalMcpServerPolicy`），放宽一方绝不连带放宽另一方 |
| **D03 统一 LLM 引擎** | 内置 **OpenAI 兼容 HTTP API** 配置（自定义 Base URL / Model / 可选快速模型 / API Key），覆盖 OpenAI、DeepSeek、Ollama、vLLM 等；API Key 复用 DPAPI / Keyring+AEAD 加密存储 | 凭据严格绑定已确认的接收端（`scheme + host + port + path_prefix`）；修改 `base_url` 立即解绑旧 Key 并要求重授权；禁止跨源重定向携带凭据；非环回 `http://` 明文发 Key 显示高危警示 |
| **D04 MCP Server 传输** | 本地 **Streamable HTTP**（`2025-11-25` 规范，仅绑定 `127.0.0.1` + Bearer Token 鉴权，默认关闭）+ 轻量 **stdio 桥接**（`nebulaterm --mcp-stdio`） | 严格校验 `Host`/`Origin`/`MCP-Protocol-Version`；通知返回空体 `202`、GET 返回 SSE 或 `405`、过期会话 `404` 触发重初始化；stdio 桥不为通知伪造响应；运行文件落于用户私有运行目录并使用短期桥接凭据，`--url` 绝不携带本地运行凭据 |
| **D05 内置工具能力、作用域与执行门禁** | **三权分离**：① **读取作用域**默认仅限当前明确选中的单会话，跨主机/跨窗口、文件正文、命令库正文均需单独授权，元数据与正文分离，Tools 与 Resources 共用同一脱敏和鉴权网关；② **写/执行门禁**：**首版对任意 `send_command` 一律强制 GUI 人工确认**，不以命令文本黑名单决定自动放行；`ReadOnlyOnly` 在分发执行层强制拒绝；③ **一次性审批票据**：绑定请求、来源、工作区、窗口、会话、连接代次、参数摘要与有效期，写入前实时刷新视口并原子消费 | 密码提示态或存在待发认证队列时，读写一律拒跑；首版拒绝 MCP 多段输入；高危风险分类器仅用于风险标注与原因提示，未识别输入一律确认或拒绝；区分 `Dispatched` / `Completed` / `OutcomeUnknown`，禁止自动重试 `OutcomeUnknown` 写操作；SFTP 强制按主机配置绝对根目录白名单并如实区分原子覆盖与带备份回滚替换 |
| **D06 MCP Client 启动、配置与工具审批** | 支持 **`stdio`**（`proc-tree` 托管 + 环境白名单 + 受限变量注入黑名单）+ **`Streamable HTTP`**（`2025-11-25`）；可视化配置 + 区分 `mcpServers`（Claude）与 `servers`（VS Code）的 JSON 互导（不支持的变量引用明确报错） | **新导入配置默认停用（`enabled = false`）**；首次启动或测试连接前独立确认完整程序路径、参数、工作目录与环境变量名；遵循 MCP 规范**不信任服务端自报 `readOnlyHint`**，工具默认逐次确认，允许对「特定服务 + 特定工具」授予绑定指纹（目标地址/命令/参数/cwd/`inputSchema` 哈希/权限范围）的授权，任一要素变更自动撤销授权 |
| **D07 AI 助手侧边栏与外发授权** | 升级为**多轮对话消息流**（流式输出、可折叠工具卡片、审批卡片、代码块一键回填底部输入框、手动附带脱敏终端输出），支持调用内置工具与已授权外部 MCP 工具 | **外发授权（Egress Grant）显式绑定接收端（LLM Origin+Model）、允许来源（当前会话/已授权主机）、有效期与累计字节预算**；首次外发或越界外发先经预览确认；终端/文件/工具输出按不可信数据封装，绝不允许扩大当前读取或外发授权；限制单轮工具数、总调用数、累计结果字节与总耗时 |
| **D08 命令预测交互形态** | **上方悬浮候选列表 Popover（6–8 条）+ 单行首选内联预览**：`Tab` / 行尾 `→` 采纳、`↑/↓` 切换、`Esc` 关闭、**`Enter` 保持原发送语义** | 密码提示态（`PWD_CTX`）、广播模式、IME 组字态下禁用预测；异步结果绑定五元组修订号（窗口/会话/连接代次/输入修订号/请求编号），任何编辑/切标签/进入密码态/按 Esc 立即作废旧响应 |
| **D09 命令预测数据源与历史隐私** | **本地零延迟为主（M6a 独立交付）+ 可选 LLM 异步增强（M6b，默认关闭）**：本地融合「非空 `scope_key` 命令历史 + Snippets + 内置运维词典」 | `scope_key` 区分 `local` 与 `host:<id>` 修复 SQLite `NULL` 去重问题；**跨主机历史默认隔离**；仅记录确认发送成功的单行命令，提供关闭记录开关；过滤含空格密码参数、带认证 URL 及脱敏命中行；LLM 输入前缀外发需独立开关与授权 |
| **D10 命令描述自动转换触发** | **三合一触发**（`# 描述` / 按钮与 `Ctrl+L` / 本地智能自然语言识别），但**本地识别与在线转换彻底解耦**：在线转换默认关闭，首次联网前须明示数据范围并确认外发授权 | 未开启在线转换时命中自然语言**零网络请求**，仅走本地词典匹配或保留原文供取消/「按原样发送」；自动排除多行脚本与首行 `# comment` / `#!/bin/bash`；广播模式、密码态、认证等待、敏感参数、IME 组字态下前置禁止创建在线请求 |
| **D11 描述转换结果呈现与上下文控制** | **回填输入框（绝不自动执行）+ 上方紧凑说明条**（简释、1–3 候选切换、高危警告标签、「还原原描述」撤销、「按原样发送」逃生口）；未配置/未开启在线转换时自动降级至本地运维意图词典 | **自动附带终端上下文默认关闭（`false`）**，开启前需用户确认外发脱敏范围与行数上限；响应同样受五元组修订号约束，过时结果绝不覆盖用户当前输入 |

---

## 二、总体架构与 Crate 变更全景

```mermaid
flowchart TB
    subgraph ExtClient["外部 MCP 客户端 (Claude / Cursor / VS Code / Antigravity)"]
        EXT_HTTP["Streamable HTTP 客户端\n(MCP 2025-11-25)"]
        EXT_STDIO["stdio 客户端"]
    end

    subgraph App["nebulaterm (crates/app)"]
        STDIO_BRIDGE["--mcp-stdio 轻量桥接入口\n(用户私有运行文件 + 短期桥接凭据)"]
        MCP_SRV_HOST["AppShellController\n全局 MCP Server 宿主 + 跨窗口路由器"]
        SETTINGS["设置页\n(LLM / 外部MCP Server / 外部MCP Client / 权限与外发)"]
        ASSISTANT["右侧多轮 AI 助手\n(Chat + Egress Grant + Tool Loop + 审批)"]
        CMD_BAR["底部命令输入框\n(本地预测 Popover + 修订号护栏 + 独立授权在线转换)"]
        GATE["统一策略与一次性票据网关\n(Read Scope / Execution Policy / Egress Grant /\n实时状态复核 / 审计写入)"]
    end

    subgraph CoreAI["nebulaterm-ai (crates/ai 重构)"]
        REDACT["redact.rs\n启发式脱敏 + 敏感参数过滤"]
        DANGER["danger.rs\n高危命令风险标注器"]
        LLM["llm.rs\nOpenAI 兼容流式 + 接收端绑定"]
        MCP_PROTO["mcp/protocol.rs\nMCP 2025-11-25 类型与校验"]
        MCP_CLI["mcp/client.rs\nstdio(proc-tree) + Streamable HTTP"]
        MCP_SRV["mcp/server.rs\n127.0.0.1 Streamable HTTP Server"]
        PREDICT["predict.rs\n本地融合预测 + 意图检测 + 离线词典"]
    end

    subgraph Data["core-model & workspace-store"]
        MODEL["Preferences / 独立内外策略 /\nSFTP 根目录白名单 / 凭据绑定元数据"]
        SQLITE["SQLite Schema v6 (升级前自动备份 v5)\n(workspace / audit_events / host_credentials /\nsecret_entries / command_history[scope_key])"]
    end

    subgraph ExtMcp["外部 MCP Servers"]
        S1["stdio MCP Server\n(独立启动确认 + 注入变量黑名单)"]
        S2["Streamable HTTP MCP Server\n(Origin 绑定凭据 + 禁跨源重定向)"]
    end

    EXT_HTTP -->|Bearer Token + Host/Origin/Version| MCP_SRV
    EXT_STDIO --> STDIO_BRIDGE -->|本地环回 HTTP + 短期桥接 Token| MCP_SRV
    MCP_SRV --> MCP_SRV_HOST -->|ExternalMcpServerPolicy| GATE
    ASSISTANT -->|BuiltinAssistantPolicy + Egress Grant| GATE
    ASSISTANT --> LLM
    ASSISTANT --> MCP_CLI
    CMD_BAR --> PREDICT
    CMD_BAR -.->|独立外发授权后| LLM
    CMD_BAR --> DANGER
    MCP_CLI --> S1
    MCP_CLI --> S2
    GATE --> SQLITE
    SETTINGS --> MODEL --> SQLITE
```

### Workspace 与文件级变更清单（已补齐全部遗漏项）

| 范围 | 动作 | 归属阶段 | 说明 |
| :--- | :--- | :--- | :--- |
| `Cargo.toml` | 修改 | M1 | 将 `qoder-ai` 成员依赖重命名为 `nebulaterm-ai`（路径保持 `crates/ai`）；后续阶段引入 HTTP/TLS 依赖并同步更新 `Cargo.lock` 与 `THIRD-PARTY-NOTICES.md` |
| `crates/ai/` | 重构 | M1–M3/M6 | M1 删除 `client.rs`、`discovery.rs`、`process.rs`、`protocol.rs`、`bin/mock_qoder_fixture.rs`、`tests/startup_cancel.rs`，落地 `redact.rs` + `danger.rs`；M2 落地 `llm.rs`；M3 落地 `mcp/*`；M6 落地 `predict.rs` |
| `scripts/install-qoder.ps1` | 删除 | M1 | 移除旧版 Qoder CLI 安装脚本 |
| `crates/core/src/lib.rs` | 修改 | M1 | 移除 `AiCliPreset`、`AiCliSelection`、`default_ai_cli_presets` 及 4 个 AI CLI 偏好字段；新增 `LlmConfig`、`ExternalMcpServerPolicy`、`BuiltinAssistantPolicy`、`McpServerSettings`、`McpClientServerConfig`、`CommandAssistSettings` 及每主机 `sftp_allowed_roots` |
| `crates/core/src/i18n.rs` | 修改 | M1–M6 | M1 清理旧 `ai.cli_*`/`ai.unisolated_*` 词条并新增过渡/基础词条；M4–M6 同步补齐全部双语词条 |
| `crates/store/src/lib.rs`, `vault.rs`, `tests.rs` | 修改 | M1 | `SCHEMA_VERSION` 升级至 `6`（升级前自动生成 `workspace.db.v5.bak`）；新增 `secret_entries`（含接收端绑定元数据）与 `command_history`（非空 `scope_key`）；更新 `merge_workspace` 与旧 CLI 迁移测试 |
| `crates/app/Cargo.toml` | 修改 | M1 | 将 `qoder-ai.workspace = true` 替换为 `nebulaterm-ai.workspace = true` |
| `crates/app/src/library.rs` | 修改 | M1 | 将 `library.rs#L647` 等 8 处 `qoder_ai::redact_context` 更新为 `nebulaterm_ai::redact_context` |
| `crates/app/src/assistant.rs` | 重构 | M1 / M5 | M1 拆除旧 CLI 依赖提供可编译过渡壳层；M5 完成多轮对话流、Egress Grant、折叠工具卡片与审批流 |
| `crates/app/src/shell.rs` | 修改 | M1 / M4–M6 | M1 拆除 `setting_cli`/`scan_ai_clis`/`select_ai_cli`/`allow_unisolated_ai_cli` 及旧布局断言；M4 接入审批弹窗；M5 落地新设置页卡片；M6 落地底部预测 Popover 与 NL 转换条 |
| `crates/app/src/main.rs` | 修改 | M3 / M4 | M3 接入 `--mcp-stdio` 早期非 GUI 桥接分支；M4 在 `AppShellController` 托管全局 MCP Server、跨窗口路由与 Draining 迁移钩子 |
| `crates/app/src/mcp_bridge.rs` | 新增 | M4 | 实现三权校验网关、一次性 `ApprovalTicket`、实时视口/队列复核、Mock 工具底座与全部真实终端/SFTP 工具执行器 |
| `crates/app/src/command_assist.rs` | 新增 | M6 | 封装底栏预测 Popover、单行内联预览、五元组修订号防串台状态机、本地/在线描述转换与紧凑说明条 |
| `crates/app/src/migration.rs` | 修改 | M4 / M5 | 扩展活跃任务检测与迁移前 MCP Server Draining（拒新接单 + 等待在途退出 + 迁后恢复） |
| `crates/transport/src/sftp.rs` | 扩展 | M4 | 为 MCP/AI SFTP 增加远端 `realpath` / 逐级父目录符号链接检测支持（无法可靠检测时返回显式不支持错误以触发 fail-closed） |
| `README.md` | 修改 | M7 | 移除“受控 AI CLI 权限与版本矩阵”，替换为双向 MCP 安全架构、凭据边界、SFTP 语义与命令辅助说明 |

---

## 三、核心模块详细设计

### 3.1 AI CLI 彻底移除、v5→v6 可恢复升级与旧数据兼容

1. **M1 一次性清零旧 CLI 引用**：
   - 同步清理全部 13 处受影响文件（`Cargo.toml`、`crates/ai/*`、`crates/app/Cargo.toml`、`crates/app/src/{assistant,library,shell}.rs`、`crates/core/src/{lib,i18n}.rs`、`crates/store/src/{lib,tests}.rs`、`scripts/install-qoder.ps1`），保证 M1 结束时 `cargo test --workspace` 即可通过且仓库内零残留 `qoder_ai` / `qodercli` / `ai_cli` 业务引用。
2. **v5→v6 升级前自动备份与可恢复路径**：
   - 鉴于基线 v0.5.0（[crates/store/src/lib.rs#L210](file:///H:/AI/antigravity/NebulaTerm-mcp/crates/store/src/lib.rs#L210)）遇到更高 `user_version` 会直接拒绝打开，**单纯回退旧版可执行文件无法读取已升级的 v6 数据库**；
   - 因此 `Store::open` 在检测到文件型数据库 `version < 6` 时，先以只读/快照方式使用 `VACUUM INTO`（复用 `backup_to` 机制）在同目录自动生成一次性升级前备份 `workspace.db.v{version}.pre-v6.bak`（若已存在同名文件则顺延时间戳后缀，绝不覆盖已有备份），并同步保留校验日志；
   - 整个 Schema v6 迁移在单个 `IMMEDIATE` 事务内执行：失败时事务回滚、原 v5 数据库完好无损；升级成功后若用户确需降级回 v0.5.0，只需关闭应用并用 `workspace.db.v5.pre-v6.bak` 替换 `workspace.db` 即可完整恢复。
   - `Preferences` 不加 `deny_unknown_fields`，静默忽略旧 JSON 中遗留的 `qoder_executable`、`ai_cli_id`、`ai_cli_executable`、`allow_unisolated_ai_cli`。
3. **启发式脱敏与敏感参数过滤（`crates/ai/src/redact.rs`）**：
   - 保留现有私钥、Bearer、键值赋值正则并明确文档说明其为**启发式脱敏而非完整 DLP**（命令标志、编码凭据、非标准输出仍可能漏检，不能替代权限与外发确认）；
   - 新增专门的 `contains_sensitive_cli_input(text: &str) -> bool`（供命令历史入库过滤与在线预测/转换前置门禁复用），额外拦截：
     - 带空格或等号的常见凭据选项：`-p <val>`、`--password <val>`、`--passwd <val>`、`--passphrase <val>`、`--token <val>`、`--api-key <val>`、`--secret <val>`、`-u user:pass` / `--user user:pass`、`mysql -p...`、`sshpass -p ...`；
     - 带认证信息的 URL：`scheme://user:pass@host`；
     - 常见令牌前缀（`sk-`、`ghp_`、`gho_`、`github_pat_`、`glpat-`、`xoxb-`、`AKIA`、`eyJ` JWT 特征等）及 `redact_context(text) != text`。

---

### 3.2 数据模型、SQLite Schema v6 与接收端绑定凭据库

#### 1. 核心配置结构（`crates/core/src/lib.rs`）

- **主机级 SFTP 根目录白名单**（新增至 `Host`）：
  ```rust
  /// 允许 MCP / 内置 AI 助手访问该主机的远端绝对根目录白名单（默认为空 = 拒绝 MCP/AI SFTP 访问）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub ai_sftp_allowed_roots: Vec<String>,
  ```
- **独立内外策略与凭据接收端绑定**：
  ```rust
  /// 凭据绑定的接收端范围（用于防改 URL / 覆盖导入偷渡旧凭据）。
  #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
  pub struct CredentialEndpointScope {
      pub scheme: String,      // "https" | "http"
      pub host: String,        // 小写规范化主机名或 IP
      pub port: u16,           // 显式端口（https=443, http=80）
      pub path_prefix: String, // 规范化路径前缀（如 "/v1" 或 "/mcp"）
  }

  #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
  #[serde(default)]
  pub struct LlmConfig {
      pub base_url: String,
      pub model: String,
      pub fast_model: String,
      #[serde(default, skip_serializing_if = "is_false")]
      pub has_saved_api_key: bool,
      /// API Key 绑定确认时的接收端；与当前 base_url 不匹配时强制拒绝复用旧 Key
      pub api_key_bound_scope: Option<CredentialEndpointScope>,
      pub timeout_secs: u64,        // 默认 60，范围 5..=300
      pub max_tool_rounds: u8,      // 默认 8，范围 1..=20
      pub max_tools_per_round: u8,  // 默认 4，范围 1..=10
      pub max_total_tool_calls: u8, // 默认 16，范围 1..=50
      pub max_tool_result_bytes: usize, // 单对话累计结果字节预算，默认 65_536
      pub max_turn_duration_secs: u64,  // 单轮对话总耗时上限，默认 180
  }

  /// 外部 MCP 客户端访问 NebulaTerm 本地 MCP Server 的独立策略。
  #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
  #[serde(default)]
  pub struct ExternalMcpServerPolicy {
      /// 默认仅开放只读元数据/受控读取；写操作默认禁用或需逐次人工确认
      pub allow_write_tools: bool,             // 默认 false（即默认 ReadOnlyOnly）
      pub allow_cross_session_read: bool,      // 默认 false（仅当前活跃会话）
      pub allow_sftp_read: bool,               // 默认 false
      pub allow_sftp_write: bool,              // 默认 false
      pub allow_snippet_content_read: bool,    // 默认 false
  }

  /// 内置 AI 助手访问 NebulaTerm 内置工具的独立策略（与外部 MCP 策略完全隔离）。
  #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
  #[serde(default)]
  pub struct BuiltinAssistantPolicy {
      pub allow_builtin_tools: bool,           // 默认 true
      pub allow_write_tools: bool,             // 默认 true（所有写操作仍强制 GUI 确认）
      pub allow_cross_host_read: bool,         // 默认 false（需单次/会话级显式授权）
      pub allow_sftp_read: bool,               // 默认 false（且须主机配置 ai_sftp_allowed_roots）
      pub allow_sftp_write: bool,              // 默认 false（且须主机配置 ai_sftp_allowed_roots）
      pub allow_snippet_content_read: bool,    // 默认 false（仅 list_snippets 元数据）
  }

  #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
  #[serde(default)]
  pub struct McpServerSettings {
      pub enabled: bool,                       // 默认 false
      pub port: u16,                           // 仅绑定 127.0.0.1，默认 38420
      pub external_policy: ExternalMcpServerPolicy,
      pub max_terminal_lines: usize,           // 默认 200，上限 1000
      pub max_sftp_bytes: usize,               // 默认 512 KiB，上限 4 MiB
  }

  /// 外部 MCP Server 已显式授权的工具指纹记录（任一字段变更自动撤销）。
  #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
  pub struct ApprovedExternalToolGrant {
      pub tool_name: String,
      pub input_schema_sha256: String,
      pub target_fingerprint: String, // stdio: abs_cmd+args+cwd 哈希；http: origin+path 哈希
      pub granted_at: String,
  }

  #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
  #[serde(default)]
  pub struct McpClientServerConfig {
      pub id: String,
      pub name: String,
      pub enabled: bool,                       // 新导入强制默认 false
      pub transport: McpClientTransport,
      /// Stdio 字段（首次启动/变更后须独立启动确认，记录已确认指纹）
      pub command: String,
      pub args: Vec<String>,
      pub cwd: Option<PathBuf>,
      pub env: BTreeMap<String, String>,       // 仅非敏感且通过注入黑名单校验的变量
      pub env_secret_keys: Vec<String>,        // 引用加密库中转存的敏感 env 变量名
      pub launch_confirmed_fingerprint: Option<String>,
      /// Streamable HTTP 字段
      pub url: String,
      pub headers: BTreeMap<String, String>,   // 仅非敏感自定义请求头
      pub header_secret_keys: Vec<String>,     // 引用加密库中转存的敏感请求头名
      #[serde(default, skip_serializing_if = "is_false")]
      pub has_saved_auth_token: bool,
      pub auth_bound_scope: Option<CredentialEndpointScope>,
      /// 显式逐工具授权清单（默认为空 = 所有工具每次均人工确认）
      pub approved_tools: Vec<ApprovedExternalToolGrant>,
  }

  #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
  #[serde(default)]
  pub struct CommandAssistSettings {
      pub local_prediction_enabled: bool,          // 默认 true（纯本地）
      pub record_command_history: bool,            // 默认 true（可独立关闭）
      pub cross_host_history_enabled: bool,        // 默认 false（跨主机历史默认隔离）
      pub nl_local_detect_enabled: bool,           // 默认 true（仅本地识别/离线词典）
      pub nl_online_convert_enabled: bool,         // 默认 false（须首次外发授权开启）
      pub llm_prediction_prefix_egress_enabled: bool, // 默认 false（独立控制输入前缀外发）
      pub llm_prediction_debounce_ms: u64,         // 默认 600，范围 250..=2000
      pub nl_include_terminal_context: bool,       // 默认 false（须显式开启与确认范围）
      pub nl_terminal_context_lines: usize,        // 默认 20，范围 5..=60
      pub max_history_entries: usize,              // 默认 2000
      /// 已确认的命令辅助在线外发端点快照（变更 LLM Base URL/Model 后自动失效需重新确认）
      pub online_egress_confirmed_scope: Option<CredentialEndpointScope>,
  }
  ```

#### 2. SQLite Schema v6（修复 `NULL` 唯一约束缺陷）

- `secret_entries`（复用 `vault.rs` DPAPI / Keyring+AEAD，AAD 绑定 `"nebulaterm-secret-v1:<secret_key>"`）：
  ```sql
  CREATE TABLE secret_entries (
      secret_key TEXT PRIMARY KEY,
      bound_scope TEXT,           -- JSON 序列化的 CredentialEndpointScope（本地 MCP Server Token 可为 NULL）
      secret BLOB NOT NULL,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  ```
  - 读取凭据时提供 `Store::load_scoped_secret(key, expected_scope)`：若 `bound_scope` 与当前请求目标的 `CredentialEndpointScope` 不一致，**直接返回 `ScopeMismatch` 错误并拒绝解密使用**，防止改 URL 或同名覆盖导入偷渡凭据。
- `command_history`（修复 SQLite `UNIQUE(host_id, command)` 对 `NULL` 产生重复行的已复现 Bug）：
  ```sql
  CREATE TABLE command_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scope_key TEXT NOT NULL,     -- "local" 或 "host:<host_id>"，严禁 NULL
      host_id TEXT,                -- 冗余检索列（删除主机时同步清理），不参与唯一约束
      command TEXT NOT NULL,
      use_count INTEGER NOT NULL DEFAULT 1,
      last_used_at INTEGER NOT NULL,
      UNIQUE(scope_key, command)
  );
  CREATE INDEX idx_command_history_scope_recent
      ON command_history (scope_key, last_used_at DESC, use_count DESC, id DESC);
  ```
  - `UPSERT` 严格使用 `ON CONFLICT(scope_key, command) DO UPDATE SET use_count = use_count + 1, last_used_at = excluded.last_used_at`；
  - 删除主机时同步删除对应 `scope_key = "host:<id>"` 的历史记录。

---

### 3.3 OpenAI 兼容 LLM 引擎与外发安全（`crates/ai/src/llm.rs`）

1. **协议与容错**：
   - 支持 `POST <base_url>/chat/completions`（SSE 流式 + Tool Calling 分片重组 + 结构化 JSON 容错提取）与 `probe_connection`；
   - 全链路 `Arc<AtomicBool>` 取消令牌、单行 SSE（1 MiB）与总响应体（8 MiB）硬上限；
2. **凭据接收端绑定与重定向防护**：
   - 发起请求前强制校验 `CredentialEndpointScope::from_url(&config.base_url)` 与 `secret_entries.bound_scope` 一致；
   - **禁止跨源重定向携带凭据**：HTTP 客户端配置为手动处理或拒绝重定向（若返回 `3xx` 跨源跳转，一律中止并报错，绝不向跳转目标重发 `Authorization` 头）；
   - 非环回 `http://` 且携带 API Key 时，在设置页与首次外发确认弹窗中显示明文传输警告。

---

### 3.4 三权分离网关、一次性审批票据与内置工具集

#### 1. 风险分级器重新定位（`crates/ai/src/danger.rs`）

- 风险分级器**不再作为命令自动放行依据**，仅输出 `RiskAssessment { level: RiskLevel, reasons: Vec<RiskReason> }` 用于 UI 警示标注与风险说明：
  - `ReadOnlyHint`（仅作展示参考，不免确认）
  - `StandardOrUnknown`（普通或无法静态判定语法：复合语句 `&&`/`;`/`|`/`$(...)`、重定向 `>`/`>>`、脚本解释器 `python`/`bash -c`/`sh -c`、未知 Shell 或交互程序）
  - `HighRisk`（破坏性删除 `rm -rf`/`shred`/`find -delete`、磁盘 `dd`/`mkfs`/`fdisk`、关机重启 `shutdown`/`reboot`、权限破坏 `chmod -R 777`、管道执行 `curl|sh`、防火墙清空 `iptables -F`、破坏性 DB/容器操作、系统敏感路径或 `sftp_delete`）

#### 2. 一次性审批票据与写入前实时复核（TOCTOU 防护）

每次写操作或越权读取确认生成唯一 `ApprovalTicket`：
```rust
pub struct ApprovalTicket {
    pub ticket_id: String,
    pub request_id: String,
    pub caller: ToolCaller,                // ExternalMcp { session_id } | BuiltinAssistant { turn_id }
    pub workspace_dir: PathBuf,
    pub window_id: u64,
    pub target_session_id: Option<String>,
    pub expected_conn_generation: Option<u64>,
    pub tool_name: String,
    pub normalized_args_sha256: String,
    pub policy_epoch: u64,                 // 策略收紧时全局递增，立即作废旧票据
    pub expires_at: Instant,               // 默认 120s
    pub consumed: bool,
}
```
- **写入前原子校验流程（在目标窗口 UI 线程执行）**：
  1. 校验 `!ticket.consumed`、`Instant::now() <= ticket.expires_at`、调用方任务未取消、`policy_epoch` 未变更、工作区目录未迁移；
  2. 若目标为终端会话：确认会话仍存活、所属主机与 `connection_generation` 未发生重连或切换；
  3. 立即调用 `terminal.sync_viewport()`，校验 **`!terminal.is_at_password_prompt()`** 且 **`terminal.pending_command_queue.is_none()`**；
  4. 标记 `ticket.consumed = true` 后方可执行写入（重复批准/重放严格只执行一次，后续返回 `already_consumed`）。
- **执行结果三态与禁重试规则**：
  - 所有写工具统一返回明确状态字段：`outcome_state: "dispatched" | "completed" | "outcome_unknown"`；
  - `send_command` 在写入 PTY 后若发生超时、断连、窗口关闭或取消，标记 `outcome_unknown`；**MCP 客户端与内置 AI 助手工具循环严禁对 `outcome_unknown` 自动重试**。

#### 3. 内置工具清单与权限边界（Tools 与 Resources 共用同一网关）

| 工具 / Resource | 类别 | 默认可用范围与审批规则 | 关键安全约束 |
| :--- | :--- | :--- | :--- |
| `list_hosts` / `nebulaterm://hosts` | 只读元数据 | 仅返回主机 `id`/`label`/`protocol`/`group`/`tags` | 不返回密码、不返回私钥内容、默认省略本地私钥绝对路径 |
| `list_sessions` / `nebulaterm://sessions` | 只读元数据 | 默认仅返回当前已授权会话（跨窗口/全会话枚举须显式开启 `allow_cross_session_read`） | 附带 `connection_generation` 与 `is_at_password_prompt` 状态 |
| `read_terminal_output` / `nebulaterm://sessions/{id}/output` | 只读正文 | 仅允许读取当前授权作用域内会话；跨会话/跨主机需单独授权；**强制 `redact_context` 脱敏** | **密码提示态强制拒绝读取**；读取前实时 `sync_viewport()` 复核；外发给 LLM 须经 Egress Grant 校验 |
| `list_snippets` | 只读元数据 | 仅返回 `id`/`name`/`group`（**不返回命令正文**） | 防止一条列表调用批量泄露脚本中的内嵌参数 |
| `read_snippet_content` | 只读正文 | 需开启 `allow_snippet_content_read` 并单独确认；**强制脱敏** | 按单条 `snippet_id` 最小化读取，外发受 Egress Grant 约束 |
| `list_port_forwards` | 只读元数据 | 返回转发名称、绑定端口、目标主机与状态 | 不暴露凭据 |
| `sftp_list_dir` | 只读元数据 | 需开启 `allow_sftp_read` + 主机已配置 `ai_sftp_allowed_roots` | 仅允许列出授权根目录及其安全子目录内的条目 |
| `sftp_read_file` | 只读正文 | 需开启 `allow_sftp_read` + 命中 `ai_sftp_allowed_roots` + 单次/会话授权；**强制统一脱敏**（取消可选脱敏） | 校验真实规范路径与父目录无符号链接逃逸；拒绝二进制与 `.ssh`/私钥路径；受 `max_sftp_bytes` 上限 |
| `open_session` | 写操作 | 需开启 `allow_write_tools` + **逐次 GUI 确认**（绑定票据） | 记录审计日志 |
| `send_command` | 写操作 | 需开启 `allow_write_tools` + **首版对任意命令一律强制 GUI 确认**（展示风险等级、理由、目标会话、完整命令） | **拒绝多行/多段交互脚本**；写入前实时复核非密码态且无待发队列；可选等待尾部输出期间持续复核权限与非密码态，一旦出现密码提示立即截断不返回该段输出 |
| `sftp_write_file` | 写操作 | 需开启 `allow_sftp_write` + 命中 `ai_sftp_allowed_roots` + **逐次 GUI 确认** | 见下节 SFTP 能力与 fail-closed 约束 |
| `sftp_mkdir` | 写操作 | 需开启 `allow_sftp_write` + 命中 `ai_sftp_allowed_roots` + **逐次 GUI 确认** | 校验父目录位于允许根目录且无符号链接穿透 |
| `sftp_delete` | 高危写 | 需开启 `allow_sftp_write` + 命中 `ai_sftp_allowed_roots` + **高危强制 GUI 确认** | 非递归，校验真实目标路径在允许根目录内且不跟随符号链接 |

#### 4. SFTP 能力边界与 Fail-closed 规则（对齐 `crates/transport/src/sftp.rs`）

- **如实区分替换语义**：
  - 基线 [sftp.rs#L523](file:///H:/AI/antigravity/NebulaTerm-mcp/crates/transport/src/sftp.rs#L523) `commit_single_upload` 先尝试直接覆盖 `rename`（若服务端支持则为单步原子覆盖）；若不支持则回退为 `rename target -> bak`、`rename tmp -> target`、`-rm bak` 的**带备份回滚两步替换**（第二步前目标可能短暂不存在）。所有文档、工具返回结果与确认弹窗均如实标明「原子覆盖或带备份回滚替换」，不虚标严格原子性。
- **主机绝对根目录隔离与真实路径核验**：
  - 基线 [sftp.rs#L1212](file:///H:/AI/antigravity/NebulaTerm-mcp/crates/transport/src/sftp.rs#L1212) 按字面处理路径且不展开 `~`。因此 MCP/AI SFTP 工具：
    1. **拒绝含 `~` 或相对路径的输入**，要求规范 POSIX 绝对路径（拒绝 `..`、`\0`、控制字符）；
    2. 操作前在远端执行真实路径解析（`realpath` / 逐级父目录与目标 `lstat` 核验），确认解析后的真实路径及其全部父目录均严格位于主机 `ai_sftp_allowed_roots` 白名单内、未穿过符号链接，且不在高敏系统目录（`/etc/*`、`/boot/*`、`*/.ssh/*`）；
    3. **Fail-closed**：若远端 OpenSSH/SFTP 后端不支持可靠的真实路径或父目录符号链接核验，或无法保证校验与写入期间不被替换，**一律拒绝自动/静默执行**（返回明确不支持原因）。

---

### 3.5 MCP Server（MCP `2025-11-25` Streamable HTTP + `--mcp-stdio` 桥接）

1. **协议合规细节（[MCP 2025-11-25 Transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)）**：
   - 端点 `http://127.0.0.1:<port>/mcp`（强制环回绑定，拒绝任意非环回地址）：
     - `POST /mcp`：校验 `Authorization: Bearer <token>`（常量时间比较）、`Host` 仅允许 `127.0.0.1:<port>`/`localhost:<port>`、存在 `Origin` 时仅放行环回或拒绝、`MCP-Protocol-Version` 协商头校验；
       - JSON-RPC 请求返回 `200 OK`（`application/json` 或按需 `text/event-stream`），带 `Mcp-Session-Id`；
       - JSON-RPC 通知（Notifications，无 `id`）与客户端响应返回 **空体 `202 Accepted`**；
       - 未知或已过期 `Mcp-Session-Id` 返回 **`404 Not Found`**；
     - `GET /mcp`：返回只读通知 SSE 流或显式返回 `405 Method Not Allowed`（首版固定返回 `405` 并在规范测试中覆盖，待需服务端主动推送时升级为 SSE）；
     - `DELETE /mcp`：终止指定 `Mcp-Session-Id` 会话并撤销该会话所有未决审批票据。
   - **分发层硬门禁**：`ExternalMcpServerPolicy.allow_write_tools == false` 时，即使外部客户端绕过 `tools/list` 直接构造 `tools/call` 调用写工具，分发层仍强制返回 JSON-RPC 权限错误，零执行。
2. **用户私有运行目录与短期桥接凭据**：
   - 长期 HTTP 客户端 Token 存于 SQLite `secret_entries`（`mcp_server:bearer_token`，支持一键轮换，轮换后立即吊销旧 Token 及存量会话）；
   - 另在每次 MCP Server 启动时于内存中生成**进程级短期桥接凭据**（仅用于本机 `--mcp-stdio` 桥接，服务停止/重启自动失效），写入**OS 用户私有运行目录**（Unix 优先 `$XDG_RUNTIME_DIR/nebulaterm/mcp-runtime.json`，核验目录 `0700` 与文件 `0600` 及当前 UID 属主；Windows 写入 `%LOCALAPPDATA%\NebulaTerm\run\mcp-runtime.json`，拒绝写入共享盘或自定义开放权限目录），内容包含 `{ "url", "pid", "started_at", "bridge_token", "data_dir_hash" }`；
   - 双实例启动冲突时检测已有存活 PID 并拒绝静默抢占覆盖，提示端口/实例占用；进程崩溃后下次启动按 PID 存活校验安全清理陈旧运行文件。
3. **轻量 `--mcp-stdio` 桥接行为**：
   - 启动早期解析 `--mcp-stdio` 而不初始化 GPUI；
   - 默认读取用户私有运行目录中的 `mcp-runtime.json`（校验属主、权限、PID 存活与环回地址），逐行转发 JSON-RPC，维护 `Mcp-Session-Id` 与 `MCP-Protocol-Version`，遇 `404` 透传错误以便客户端重新 `initialize`；
   - **收到客户端 Notification（无 `id`）且服务端返回空体 `202` 时，绝不向 `stdout` 伪造任何 JSON-RPC 响应**；
   - 若显式指定 `--url`，**绝不读取或携带本地 `mcp-runtime.json` 的 `bridge_token`**，仅允许使用显式环境变量（如 `NEBULATERM_MCP_TOKEN`）且校验目标地址合法性。

---

### 3.6 MCP Client（`stdio` + `Streamable HTTP`）与安全导入导出

1. **配置导入导出规范（区分 `mcpServers` 与 `servers`）**：
   - 兼容识别 Claude Desktop / Cursor 格式（顶层 `"mcpServers": { ... }`）与 VS Code 格式（顶层 `"servers": { ... }`，含 `"type": "stdio" | "http"` 区分）；
   - 若 JSON 中出现不支持的变量占位符（如 `${input:...}`、`${workspaceFolder}`、`${env:...}`），**立即明确报错并拒绝导入该项**，绝不按字面值传入命令或请求头；
   - **全字段敏感扫描**：扫描 `headers`（含 `Authorization`、`X-API-Key`、`Cookie`、任意含 `token`/`key`/`secret`/`auth` 的头名）、`env` 键值、`args` 凭据参数与 `url` 查询参数：
     - 检出敏感字段时弹窗逐项提示「转存至本地加密凭据库（并绑定接收端）」或「拒绝导入该项」；
   - **导出脱敏**：导出配置 JSON 时仅输出不含明文密钥的占位引用（如 `"<stored-in-vault>"` 或省略敏感字段），绝不导出明文凭据；
   - **新导入项强制默认停用（`enabled = false`）**，导入完成不启动任何子进程或网络探测。
2. **Stdio 启动前独立确认与环境变量注入防护**：
   - 首次启用、点击「测试连接」或修改 `command`/`args`/`cwd`/`env` 后首次启动前，必须弹出**独立启动确认窗**，明示：
     - 解析后的完整可执行文件路径（禁止相对多段路径，校验扩展名规则）；
     - 完整参数数组 `args`；
     - 工作目录 `cwd`；
     - 将传入的环境变量名清单（含明文与凭据库变量名）。
   - 用户拒绝后，进程启动计数严格为 `0`；
   - **环境变量白名单 + 注入黑名单双重防护**：子进程默认仅继承最小安全系统环境变量，且**禁止显式 `env` 覆盖或恢复受限注入/凭据变量**（`LD_PRELOAD`、`LD_LIBRARY_PATH`、`DYLD_*`、`NODE_OPTIONS`、`PYTHONSTARTUP`、`PYTHONPATH`、`BASH_ENV`、`ENV`、`PROMPT_COMMAND`、`SSH_AUTH_SOCK`、`SSH_ASKPASS*`、`GIT_SSH_COMMAND`、`PERL5OPT`、`RUBYOPT`、`COMSPEC`、`PATHEXT`）。
3. **Streamable HTTP Client（MCP `2025-11-25`）**：
   - 完整实现 `initialize` → `notifications/initialized`（接受 `202`）→ `tools/list` → `tools/call`，自动附带 `MCP-Protocol-Version` 与 `Mcp-Session-Id`，收到 `404` 会话失效时自动重新初始化；
   - 凭据按 `CredentialEndpointScope` 绑定，禁止跨源重定向带凭据；
4. **不信任服务端注解 + 指纹绑定工具授权**：
   - **绝不凭服务端自报 `readOnlyHint: true` 自动执行外部工具**；
   - 默认对所有外部工具调用逐次确认；用户可在审批弹窗勾选「本会话信任此服务的此工具」或保存至 `approved_tools`（绑定 `tool_name + input_schema_sha256 + target_fingerprint`）；
   - 一旦服务端修改 `command`/`args`/`cwd`/`url`、同名工具变更 `inputSchema` 或扩展权限，旧授权自动失效并重新弹窗确认。

---

### 3.7 多轮对话 AI 助手与外发授权（`crates/app/src/assistant.rs`）

1. **外发授权（Egress Grant）与预览门禁**：
   - 对话会话持有显式 `EgressGrant { destination_scope, model, allowed_session_ids, allowed_host_ids, expires_at, bytes_used, max_bytes_budget }`；
   - 首次向 LLM 端点发送带终端/文件内容的请求、或读取作用域发生扩展（如跨主机读取、读取文件正文、读取命令库正文）、或累计外发字节超出预算时，**暂停自动循环并展示脱敏内容预览与外发确认卡片**（标明接收端地址、模型名、数据来源、字节数及启发式脱敏局限提示）；
   - 终端输出、远端文件与外部工具返回值均以独立 JSON 数据块标记为 `UNTRUSTED_DATA` 注入消息，且网关层硬约束：**模型输出或工具结果绝不能修改 `EgressGrant` 或扩大读取/写权限**。
2. **多轮循环资源配额与窗口隔离**：
   - 强制约束四个硬配额：`max_tool_rounds`（默认 8）、`max_tools_per_round`（默认 4）、`max_total_tool_calls`（默认 16）、`max_tool_result_bytes`（默认 64 KiB）与 `max_turn_duration_secs`（默认 180s），触顶即止并给出清晰提示；
   - 多窗口隔离：关闭某个窗口时，仅取消该窗口的对话任务、审批票据与绑定会话工具调用，其他窗口及全局 MCP Server 继续正常运行。

---

### 3.8 输入框命令预测与修订号护栏（`crates/ai/src/predict.rs` + `crates/app/src/command_assist.rs`）

1. **纯本地融合预测（M6a 独立可交付，零网络请求）**：
   - 数据源：
     1. 当前 `scope_key` 命令历史（`local` 或 `host:<id>`）——默认隔离跨主机历史；仅在用户显式开启 `cross_host_history_enabled` 时合并其他范围历史；
     2. 个人快捷命令库 Snippets（按 `name` 与 `command` 匹配）；
     3. 内置 150+ 条高频运维命令与子命令词典（中英文简述）。
   - 确定性打分与稳定并列条件：`(match_score DESC, last_used_at DESC, use_count DESC, id DESC)`；
   - **性能指标拆分验收**：在 2,000 条 SQLite 命令历史样本下分别实测「冷启动首次加载」与「热输入内存缓存查询排序（目标 P95 < 5 ms）」，并与 GPUI 界面渲染帧耗时分开度量记录。
2. **可选 LLM 异步防抖预测（M6b，默认关闭）**：
   - 仅当 `llm_prediction_prefix_egress_enabled == true` 且 `online_egress_confirmed_scope` 与当前 LLM 端点匹配时启用；
   - 仅发送通过敏感过滤且非密码态/非广播态/非多行的单行前缀，到达后经五元组修订号校验才可追加至候选列表。
3. **五元组修订号防串台机制（预测、转换、候选切换、撤销共用）**：
   ```rust
   #[derive(Debug, Clone, PartialEq, Eq)]
   pub struct CommandAssistRevision {
       pub window_id: u64,
       pub session_id: String,
       pub connection_generation: u64,
       pub input_revision: u64,
       pub request_id: u64,
   }
   ```
   - 任意输入变更、切标签页、重连、进入密码态、开启广播或按 `Esc` 立即递增 `input_revision` 并取消在途请求；
   - 后台线程返回时必须五元组完全匹配当前活跃状态，否则直接丢弃结果，**严禁回填覆盖当前输入框**。
4. **按键矩阵（绑定 `CMD_CTX`，密码态 `PWD_CTX` 完全隔离）**：
   - `Tab`：采纳当前高亮候选（或触发「转换为命令」项）；
   - `Right`（仅单行且光标位于文本末尾且存在前缀预览时）：采纳首选内联补全；
   - `Up` / `Down`（单行且 Popover 展开时）：切换候选；多行编辑时让渡给光标上下移动；
   - `Esc`：收起 Popover、取消在途转换、清除说明条并递增 `input_revision`；
   - `Enter`：保持原发送命令语义；`Shift+Enter` 保持插入换行。

---

### 3.9 命令功能描述自动转换为命令（三合一触发与独立外发门禁）

1. **请求创建前硬性前置门禁（任一命中即禁止联网，请求数 = 0）**：
   - 处于密码提示态（`is_at_password_prompt()`）或存在待发认证队列（`pending_command_queue.is_some()`）；
   - **广播模式（`broadcast_mode == true`）**：首版彻底禁用在线命令辅助；
   - 命中敏感输入过滤（`contains_sensitive_cli_input(text)`，覆盖抢先输入密码、带空格密码选项与带认证 URL）；
   - 输入法处于组字态（IME composition）；
   - 多行脚本（含 `\n`）或以 `#!`（Shebang）/ `# ` 紧跟多行脚本注释开头。
2. **本地识别与在线外发解耦**：
   - **默认态（`nl_online_convert_enabled == false`）**：
     - `# 描述`、`Ctrl+L` 或本地自然语言意图识别命中时，**绝不发起网络请求**，直接检索内置 60+ 条中英文运维意图本地词典；
     - 命中本地词典则回填候选与说明条；未命中则保留原文不变，在说明条提供「按原样发送」「取消」以及「配置/启用在线转换」入口；
   - **开启在线转换（`nl_online_convert_enabled == true`）**：
     - 首次开启或 LLM 端点变更时弹出明确外发告知窗（展示目标端点、模型、是否附带终端上下文及行数上限），经用户确认写入 `online_egress_confirmed_scope` 后生效；
     - **附带终端上下文默认关闭（`nl_include_terminal_context == false`）**；仅在用户显式开启且目标会话非密码态时，才附带脱敏后的最近 `nl_terminal_context_lines` 行输出；
     - 转换结果经五元组修订号核验 + `danger::assess_command` 二次静态标注后回填输入框（**绝不自动执行**），说明条支持 1–3 候选切换、「↩ 还原原描述」、「按原样发送」与高危警告。

---

## 四、分阶段实施路线图（按审阅意见重构 M1–M7）

原则：**每个里程碑结束时整个 Workspace 均可编译通过且单测全绿**；先以模拟工具验通授权/审计/取消，再开放真实读写；本地预测/离线转换独立先行，联网与真实读写在拒绝场景测试全绿后开放。

| 阶段 | 范围与主要产出 | 必过自动化验收标准 |
| :--- | :--- | :--- |
| **M1 清理 AI CLI、升级可恢复 Schema v6 与修复历史 DDL** | ① 删除全部旧 AI CLI 代码与 `install-qoder.ps1`；同步更新 `Cargo.toml`、`crates/app/Cargo.toml`、`crates/app/src/{assistant,library,shell}.rs`（拆除旧 CLI 依赖，保留过渡态使全库可编译）、`crates/core/src/{lib,i18n}.rs`、`crates/store/src/{lib,tests}.rs`；② 落地 `crates/ai/src/{redact,danger}.rs`（含敏感参数过滤）；③ Schema v6（升级前自动生成 `workspace.db.v{n}.pre-v6.bak`、`secret_entries` 含接收端绑定、`command_history` 非空 `scope_key`） | ① 全 workspace 可编译且零旧 CLI 引用；② 使用副本验证 v1–v5→v6 升级、中途失败回滚、备份文件恢复旧版 v0.5.0；③ SQLite 实测本地 `local` 与远程 `host:a` 重复 `pwd` UPSERT 均为 `1 行/计数 2`；④ 含空格密码参数/认证 URL/多行草稿过滤与跨主机隔离测试；⑤ `danger.rs` 覆盖复合/重定向/解释器/高危矩阵 |
| **M2 OpenAI 兼容 LLM 引擎与凭据绑定** | 实现 `crates/ai/src/llm.rs`（SSE 流式、Tool Calling 分片重组、结构化 JSON 容错、取消令牌、字节上限、连接探测、接收端 Scope 强校验、禁止跨源重定向带凭据） | Loopback Mock HTTP 集成测试：流式文本、多工具调用、取消中止、超时、畸形 SSE、修改 `base_url` 拒绝复用旧 Key、302 跨源重定向零凭据泄露 |
| **M3 MCP `2025-11-25` 协议、Client/Server 与 `--mcp-stdio` 桥接** | ① 实现 `mcp/protocol.rs`、`mcp/client.rs`（`stdio` via `proc-tree` + 注入变量黑名单 + 启动确认指纹 + 工具指纹授权；`Streamable HTTP`）与区分 `mcpServers`/`servers` 的 JSON 互导（变量引用报错、全字段敏感扫描、导出脱敏）；② 实现 `mcp/server.rs`（`127.0.0.1`、Bearer Token、Host/Origin/Version 校验、通知空体 `202`、GET `405`、`404` 会话过期）+ 用户私有运行目录短期桥接凭据 + `--mcp-stdio` 桥接 | ① 导入不启动进程、拒绝测试连接进程启动数 = 0；② 注入 `LD_PRELOAD`/`NODE_OPTIONS`/`SSH_AUTH_SOCK` 被拒；③ 谎报 `readOnlyHint: true`、变更 `inputSchema`/地址/参数均拒绝沿用旧授权；④ 通知空体 `202` 且 stdio 桥不伪造响应、会话 `404` 重初始化；⑤ 轮换 Token、双实例冲突、崩溃残留、宽权限目录拒绝、`--url` 不带本地凭据；⑥ `servers`/`mcpServers` 与 `${...}` 报错测试 |
| **M4 模拟工具门禁底座 → 开放真实终端与 SFTP 工具** | ① **M4a（先用模拟工具验收）**：实现 `mcp_bridge.rs` 三权网关（独立内外策略）、一次性 `ApprovalTicket`、配额上限（单轮/总调用/字节/耗时）、跨窗口路由（关发起窗口仅撤销相关任务）、迁移 Draining 状态机与审计记录；② **M4b（门禁通过后接入真实能力）**：接入全部 12 项真实工具、写入前 `sync_viewport()` + 密码态/队列复核、拒绝 MCP 多段输入、`OutcomeUnknown` 禁重试、扩展 `sftp.rs` 真实路径/父目录符号链接检测与主机根目录白名单 | ① 弹窗期间触发密码提示/关窗/重连/取消/收紧策略后点旧批准新增写入 = 0，重复批准最多执行 1 次；② 命令发出后进入密码态，等待输出分支不返回密码段内容；③ 直接构造 `tools/call` 覆盖 `ReadOnlyOnly`、复合/重定向/多行/交互程序均被拦截；④ 假凭据 canary 测试（主机 B 文件、命令库、旧对话）：A 输出诱导取数时零读取 B、出站请求与审计零包含 canary；⑤ SFTP 父目录链接、相对路径、`~/.ssh`、绝对主目录、覆盖不支持、二次 rename 失败回滚及回滚失败测试 |
| **M5 设置页改造与多轮 AI 助手侧边栏** | 落地完整设置页卡片（LLM、外部 MCP Server、外部 MCP Client、内外策略与外发开关、每主机 SFTP 根目录配置）；完成 `assistant.rs` 多轮流式对话、Egress Grant 预览确认、折叠工具卡片、内联审批与代码块回填；对接 `migration.rs` Draining 协调 | 设置页布局/保存/三路合并测试；Egress Grant 越界/超字节预算拦截测试；关窗与迁移时取消在途对话/审批与清理子进程回归测试 |
| **M6 命令预测与描述自动转命令（拆分为 M6a 纯本地 + M6b 联网）** | ① **M6a（纯本地，零网络，可提前独立交付）**：实现 `predict.rs` 本地历史/Snippets/150+ 运维词典/本地意图识别/60+ 离线意图词典 + `command_assist.rs` Popover、内联预览、说明条与五元组修订号状态机；② **M6b（授权与竞态验收通过后启用）**：接入独立外发授权的在线描述转换与可选防抖 LLM 预测 | ① 未启用联网时所有输入/回车场景出站请求数严格为 0；② 2,000 条历史冷启动与热查询延迟基准（区分查询耗时与渲染耗时）；③ 连续按 Enter、中文 IME 组字、多行脚本与首行 `# comment`/`#!/bin/bash`、广播模式、密码抢先输入、模型超时、A 慢响应晚于 B 编辑返回测试（验证输入文本、请求数、PTY 写入字节数） |
| **M7 跨平台实测矩阵、文档同步与最终验收** | 更新 `README.md`、`THIRD-PARTY-NOTICES.md`、`i18n.rs` 全量双语核对；在 Windows 与 Linux 双平台跑通全量质量门禁与真实环境实测，按「模拟项 / 真实联调项 / 未执行项」分栏输出验收报告，依据跨平台结果把关真实读写开放 | 见第五节完整门禁与双平台实测矩阵 |

---

## 五、质量门禁、安全红线与跨平台实测矩阵

### 5.1 编译与自动化测试硬门禁（Windows & Linux）

```powershell
# Windows（在 H:\AI\antigravity\NebulaTerm-mcp 执行）
.\scripts\cargo.ps1 fmt --all -- --check
.\scripts\cargo.ps1 clippy --workspace --all-targets --locked -- -D warnings
.\scripts\cargo.ps1 test --workspace --locked
.\scripts\cargo.ps1 test -p ssh-transport local_pty_input_resize_and_cleanup --locked -- --ignored
```

- Linux 侧同步复用 [.gitea/workflows/ci.yml](file:///H:/AI/antigravity/NebulaTerm-mcp/.gitea/workflows/ci.yml#L139) 的 `cargo fmt --check`、`clippy -D warnings`、`cargo test --workspace --locked`、Linux PTY 测试与 OpenSSH 回环 E2E 测试。

### 5.2 复审与合并前必过安全红线

- [ ] **外部 MCP 零隐式执行**：导入默认停用；拒绝测试连接进程启动数 = 0；谎报 `readOnlyHint`、修改 `inputSchema`/参数/地址/目录均不能复用旧授权；显式 `env` 禁止注入受限变量；
- [ ] **三权解耦与零跨主机窃密**：未授权时主机 A 终端不可信输出无法诱导读取主机 B 文件、命令库正文或旧对话，出站 LLM/MCP 请求与审计日志零包含 canary 假凭据；Tools 与 Resources 经同一权限与脱敏网关；
- [ ] **首版任意 `send_command` 强制审批 + TOCTOU 零写入**：弹窗期间触发密码态/重连/关窗/取消/收紧策略后旧批准写入字节 = 0；重复批准最多执行 1 次；命令后出现密码提示不返回该段输出；`OutcomeUnknown` 不自动重试；
- [ ] **命令辅助零静默外发与防串台**：未开启在线转换时零网络请求；广播模式、密码态、认证等待、敏感输入、IME 组字、多行脚本与 `#` 注释行均零联网；A 会话慢响应晚于 B 编辑返回时不覆盖输入；
- [ ] **SQLite 历史与升级可恢复**：`scope_key` 本地/远程去重实测通过；v5→v6 升级前自动落盘 `.bak` 且回滚/旧版恢复演练通过；跨主机历史默认隔离；
- [ ] **凭据与运行文件安全**：改 Base URL / 覆盖导入不复用旧凭据；跨源重定向不带凭据；导出零明文；运行文件位于用户私有目录且校验权限与属主，`--url` 不带本地凭据；
- [ ] **SFTP 如实语义与 fail-closed**：未配置 `ai_sftp_allowed_roots` 默认拒跑；父目录符号链接逃逸、相对路径、`~` 与无法核验符号链接的后端均拒跑；覆盖不支持与二次 rename 失败回滚验证通过。

### 5.3 Windows + Linux 跨平台实测矩阵（验收报告强制分栏记录）

验收报告须严格分三栏登记每一项：**① 模拟测试结果**、**② 真实环境联调结果**、**③ 未执行项及原因**：

| 验证域 | Windows (`x86_64 MSVC`) | Linux (`x86_64 GNU`) |
| :--- | :--- | :--- |
| **本地 PTY + 密码态阻断** | 复用 `local_pty_input_resize_and_cleanup` + MCP 密码态写入/读取阻断实测 | 复用 Linux PTY 测试 + `sudo`/密码态阻断实测 |
| **OpenSSH 回环 SFTP 回滚与链接防护** | 复用 `ssh_fixture.py` 回环测目录白名单、符号链接拒跑、二次 rename 失败回滚 | 复用 Linux OpenSSH 回环测同矩阵 |
| **真实 `stdio` 进程树清理** | Job Object 回收多层后代进程无残留验证 | `setsid` `-pgid` 回收后代进程无残留验证 |
| **凭据库异常降级** | DPAPI 加密 + 接收端 Scope 失配拒用 | 系统密钥环不可用 fail-closed 拒存拒跑验证 |
| **运行文件权限与双实例** | `%LOCALAPPDATA%\NebulaTerm\run` 权限校验、崩溃残留与双实例冲突 | `$XDG_RUNTIME_DIR` `0700`/`0600` 校验、宽权限目录 fail-closed 拒写 |
| **独立外部 MCP 客户端联调** | 使用独立 Streamable HTTP 与 `--mcp-stdio` 客户端实测握手、审批、拒绝、通知 `202` 与 `404` 重连 | 同左 Linux 实测 |
| **命令预测性能基准** | 2,000 条历史冷启动与热查询延迟（与 UI 帧渲染分离计时） | 同左 Linux 基准 |
