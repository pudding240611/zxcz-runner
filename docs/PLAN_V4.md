# zxcz-runner 精简与 `zxcz-v1` 结构化协议方案（Plan v4）

> 本文档固化经 3 轮 Codex 交叉审计与双仓源码复核后的最终执行方案。
> 本次仅落盘方案文档；Phase 1–6 的代码改动按阶段独立提交、独立验证。

---

## 一、定位与核心决策

本仓库（当前工作树约 87 MB，不含 `.git`）是专用于 `zxcz-code` A+ 远程工作区架构（`zxcz-code` 仓库中 `docs/REMOTE_WORKSPACES_A_PLUS.md`）的独立 **Loopback MCP 网关（Server）+ 零 AI 账号远端执行器（Runner）**。

### 已确认的三项决策

1. **删除 `project_validate` 及 `crates/webcodex-validation`（468K）**：
   - `zxcz-code` 的 `RemotePolicy.ts` 允许列表未包含 `project_validate`。
   - `crates/webcodex-validation` 在生产代码（`evidence.rs`、`required_evidence.rs`）直接依赖 `webcodex-workflow-session`，并非轻量独立模块。
   - 同步移除 `project_build`、`project_format`、`cargo_fmt`、`cargo_check`、`cargo_test`、`go_test` 及 `list_jobs` 中对应的 `validation.action` 投影。
2. **保留 `runner_quic`（`quinn`）传输**：
   - 与 WebSocket（`/api/agents/ws`）及 HTTP Polling 兜底并存，复用 `rustls`，适配跨公网或弱网 Runner。
3. **暂保持三二进制名称与打包契约不变**：
   - 继续产出 `webcodex-server`、`webcodex-runner`、`webcodex`（对齐 [`.github/workflows/fork-runtime.yml`](../.github/workflows/fork-runtime.yml) 的 `linux-x64`、`linux-arm64`、`darwin-arm64` 归档与 `SHA256SUMS`），避免破坏现有部署脚本与 `systemd` unit。

---

## 二、保留与切除全景清单

### 1. 保留的精简工具集（严格对齐真实调用方）

- **模型暴露工具**（对齐 `zxcz-code` `apps/server/src/workspace/RemotePolicy.ts`）：
  - 文件与检索：`read_files`、`list_project_files`、`read_project_overview`、`search_project_texts`
  - Git 状态：`get_git_status`
  - 变更写入：`edit_project_files`、`write_project_file`、`apply_patch`
  - 命令与作业控制：`run_shell`、`run_process`、`observe_jobs`、`stop_job`
  - 注：`RemotePolicy.ts` 中出现的 `read_file` 与 `search_project_files` 在 Runner 中不存在，属于客户端历史死条目，于 Phase 6 在 `zxcz-code` 侧清理。
- **工作台内部控制与 Git Diff 面板直调工具**（`zxcz-v1` 直接暴露且统一携带 `project` 参数，不经 `call_runtime_tool`）：
  - `list_jobs`
  - `fence_execution_requests`（新增原子查询 + 墓碑封堵工具）
  - `review_changes`
  - `read_workspace_changes`
  - `read_git_log`
  - `read_git_blob`（新增受限历史版本单文件读取）
- **运维与项目生命周期工具**（供 `webcodex` CLI 与运维接口使用）：
  - `list_projects`、`register_project`、`unregister_project`、`unregister_projects`、`create_project`、`resolve_workspace`、`list_runners`、`get_runtime_status`、`read_tool_manifest`
  - 过渡期：`call_runtime_tool` 仅在 Phase 2–5 保留，供未切换的 `zxcz-code` 使用；Phase 6 退役。

### 2. 明确删除的无调用方工具

`list_project_tracked_files`、`search_file_context`、`apply_unified_diff`、`read_git_diff_hunks`、`write_job_input`、`commit_git_paths`、`read_git_review_summary`、`run_script`、`run_job`、`wait_for_job_readiness`、`wait_for_job_terminal`、`run_detached_process`、`project_validate`、`project_build`、`project_format`、`cargo_fmt`、`cargo_check`、`cargo_test`、`go_test`。

### 3. Workspace Crates 边界

- **彻底删除的 9 个 Crates**：
  1. `webcodex-browser`
  2. `webcodex-computer`
  3. `webcodex-computer-control`
  4. `webcodex-code-mode`
  5. `webcodex-lsp`
  6. `webcodex-openai-tunnel`（含自带 `webcodex-tunnel` 二进制）
  7. `webcodex-persistent-shell`
  8. `webcodex-validation`
  9. `webcodex-workflow-session`
- **保留并内部瘦身的 13 个 Crates + Root Package**：
  - `webcodex`（root server）、`webcodex-admin`、`webcodex-build-info`、`webcodex-cli`、`webcodex-core`、`webcodex-environment`（仅保留 Linux/macOS 环境与服务辅助）、`webcodex-process`、`webcodex-runner`、`webcodex-runner-config`、`webcodex-runner-registry`、`webcodex-store`、`webcodex-tool-contracts`、`webcodex-tool-runtime-contracts`、`webcodex-workspace`。

### 4. 按完整垂直切片切除的非核心域

严禁只删目录或 Crate，每个切片必须同步清理「Tool 定义/Schema → Server 路由/Runtime → Runner Dispatch/能力注册 → CLI → Crate/静态资源 → 测试」。

- **前端、桌面、生态与内嵌 MCP HTML Apps**：
  - 非运行时目录：`apps/desktop`、`artifacts/`、`npm/`、`extensions/`、`integrations/`、`download/`、`examples/`、9 个冗余 GitHub workflows（保留 [`.github/workflows/fork-runtime.yml`](../.github/workflows/fork-runtime.yml) 与精简 PR 检查）、桌面/Windows/UI/UX/benchmark 文档与脚本。
  - Web 控制台：`src/console_web.rs`（`include_str!` 引用 `frontend/dist/*`）、`src/runtime_console_http*`、`admin_web` 路由，随后删除 `frontend/`。
  - 内嵌 MCP HTML Apps（~7.1 MB）：`src/mcp/app_registry*`、10 个 `src/mcp_*_app.html`（含 `mcp_work_result_app.html`、`mcp_pdf_app.html`、`mcp_spreadsheet_app.html`、`mcp_docx_app.html` 等）及 `docx`/`pdf_document`/`artifacts` 预览分块工具。
- **Runner / Server 冗余或违反 A+ 边界的执行面**：
  - `coding_agent`（Runner `coding_agent/*` + Server `coding_agents`，严守 A+ 远端 Runner 零 AI CLI、零 AI 账号铁律）。
  - `ssh_resource_gateway.rs` + Runner `ssh` / `remote_shell` / `managed_ssh` + `session_shell`。
  - Server 与 Runner `mcp_gateway`（`mcp_tool`）。
  - `plugins/` + `plugin_gateway.rs` + Runner `plugin.rs` + CLI `plugin*`。
  - `detached_job`（连同 `crates/webcodex-runner/src/webcodex_runner/transport/bootstrap.rs` 中的 `recover_detached_jobs`、`JobManager` detached 状态/停机分支、`DetachedProcessJobs` 能力、`SCOPE_JOB_DETACH` 与 `run_detached_process` 整片切除；普通 `run_shell` / `run_process` 走标准 `JobManager` 进程树，不依赖它）。
  - `workspace-checkpoints` feature 与 `checkpoints` 工具。
  - `X-WebCodex-MCP-Profile: host_code_mode` 选项（`src/mcp/request_policy.rs:96`）随 `webcodex-code-mode` 一起删除。
- **隧道、OAuth 2.1、公网入口与 Windows 平台代码**：
  - `cloudflare_host`、`cloudflare_ingress`、`server_tunnels`、`project_entry_*`、`oauth_http/`、`public_ingress_auth/`、CLI `connect` / `oauth` / `cloudflare` / WSL2 NAT 控制器、`windows-sys` 及 Windows SCM/计划任务代码。
  - **关键必改约束（`public_ingress_auth` 解耦）**：`src/mcp.rs`（374、617 行）与 `src/auth/middleware.rs`（299 行）当前必经 `public_ingress_auth` 校验 `/mcp` 请求（无公网入口时回退至 `auth::require_mcp_request_authority` 与 `auth::middleware::require_mcp_json_request`）。删除 `public_ingress_auth` 时**必须将其直接改接至上述两个 `auth` 函数**，并保留/补齐 `Host` / `Origin` 权威性单测。
- **Workflow Session 与多窗口编排域**：
  - `webcodex-workflow-session`（`src/` 与其他 crate 约 30 个文件引用）、`model_workflow`、`sessions/*`、`work_on_project`、`agent_wake`、`agent_tasks`、`agent_waits`、`job_terminal_attention`、`goals`、`memory`、`skills`、`communication`、`window_*`、`peer_*`。

---

## 三、`zxcz-v1` 结构化协议契约

### 1. 已验证的现状根因

- `src/mcp/cli/text.rs:119` 主动执行 `result.remove("structuredContent")`，将输出压成省略 exit-0 状态头、尾部拼接 `next: observe_jobs ...`、行格式不统一的纯文本。
- `src/tool_runtime/result_projection.rs` 在 MCP 渲染前就从 `ToolResult.output` 中删掉了同步成功时的 `execution_state`、`exit_code`、`job_id`、`terminal` 等关键字段。
- `src/tool_runtime/job_query.rs:205` 与 `crates/webcodex-runner-registry/src/job_updates.rs:1303,1843` 三处硬编码默认 20 条上限，且 `job_query.rs:228` 只做字面量 `status == job.status` 匹配，漏掉活跃态变体与 `recovering`。
- `src/tool_runtime/git/log.rs:42` 未输出父提交 `%P`，`review_changes` 不支持单提交/根提交对比。

### 2. 极简表面设计（不加 `json_only`，不另写第二套渲染器）

唯一消费方是 `zxcz-code`，`zxcz-v1` 只在现有 `cli` 路径上增加一个表面开关：

- 新增请求头值 `X-WebCodex-MCP-Surface: zxcz-v1`（同步允许 `X-WebCodex-MCP-Project` 在 `zxcz-v1` 下生效；过渡期保留 `cli` 行为完全不变）。
- 在 `src/tool_runtime/result_projection.rs` 执行破坏性稀疏化**之前**，克隆完整规范 `ToolResult`（`{ "success": bool, "output": Value, "error": string | null }`）写入 `result.structuredContent`。
- `src/mcp/cli/text.rs` 在 `zxcz-v1` 下**保留 `result.structuredContent` 不删除**，`content[0].text` 继续复用现有紧凑文本供模型阅读（节省上下文 Token）。
- `zxcz-v1` 的 `tools/list` 直接暴露 `list_jobs`、`fence_execution_requests`、`review_changes`、`read_workspace_changes`、`read_git_log`、`read_git_blob`（均包含 `project` 属性），消除 `call_runtime_tool` 二次包装。

### 3. 职责边界保持干净

- **不修改 `_meta` 底层逻辑**：现有 `tools/call` 返回路径（`mcp_runtime_tool_result_fallback`）本身不向工具返回顶层注入 `_meta`（`_meta` 仅由 `mcp_stateless_result` 注入到 `tools/list` 等响应，`zxcz-code` 当前照常运行）。只需通过契约测试保证新增输出 Schema 不含被 `BLOCKED_RESPONSE_KEY`（`blob|data|_meta|authorization|token|secret|password|env`）拒绝的键名。
- **不把 `cwd` 改名为 `workdir`**：保留规范字段名 `cwd`，不在 Runner 协议层迁就消费方脱敏正则。正确分层是：`zxcz-code` 内部读取并校验完 `result.structuredContent` 后，**剥离 `structuredContent`，仅将脱敏后的 `content[0].text` 转发给模型**。
- **`read_revision` 保持 JS 安全整数不变**：`src/tool_runtime/read_revisions.rs` 的 `MAX_JSON_SAFE_INTEGER` 已限定为 `(1 << 53) - 1`，无需改成字符串；Phase 6 直接在 `zxcz-code` 侧简化 `RemoteRevision.ts` 中的 `u64` / `JSON.rawJSON` 冗余逻辑。

### 4. 规范任务生命周期、恢复叠加态与 `list_jobs` 截断语义

- 严格复用 `crates/webcodex-core/src/runner_job_lifecycle.rs` 的 12 个 `RunnerJobLifecycle` 线格式状态值：
  - 活跃：`queued`、`agent_queued`、`started`、`running`、`stop_requested`
  - 终态：`completed`、`failed`、`stopped`、`timeout`、`timed_out`、`lost`、`cancelled`
- 执行与 Job 输出显式保留三个正交字段（不把 `recovering` 混入 `RunnerJobLifecycle`）：
  - `lifecycle`：上述 12 个规范状态之一
  - `terminal: bool`（处于活跃态或 Server 恢复叠加态时一律为 `false`）
  - `server_recovery_state: "none" | "recovering"`（Server 断线恢复叠加态）
- `list_jobs` 支持服务端伪状态过滤 `status: "active"`（匹配全部活跃态及 `recovering`），过滤先于排序和分页；**同时修改 `src/tool_runtime/job_query.rs:205` 与 `crates/webcodex-runner-registry/src/job_updates.rs:1303,1843` 三处默认 20 条上限**（`status: "active"` 默认 `limit` 提升至 `100`，上限 `256`）。
- **明确截断语义**：`JOB_INVENTORY_MAX_ACTIVE_JOBS = 64` 仅约束单 Runner 上报清单，Server 侧排队任务可能超出该值，因此**不能承诺“活跃任务永不截断”**；必须如实返回 `truncated: bool`，`zxcz-code` 遇 `truncated == true` 按信息不完整 fail-closed 处理。

### 5. 复用 `client_request_id` 的原子墓碑封堵围栏（消除网络在途竞态）

遵循 A+「绝不在 Hub 侧自动重试副作用命令」原则：`client_request_id` 仅用于**唯一准入互斥与中断归属确认**，永远不重放副作用。

- 直接复用 `crates/webcodex-core/src/runner_protocol/job.rs:125` 已有的 `ShellJobInfo.client_request_id: Option<String>` 字段，并在 `run_shell` / `run_process` 入参开放可选 `client_request_id`（1..=128 安全 ASCII 字符）。
- SQLite 新增有界表 `wc_execution_admissions`（主键 `(principal_partition, project_id, client_request_id)`）与持久化单调序号表 `wc_execution_admission_meta(singleton_id = 1, next_seq, min_retained_seq)`：
  - `initialize` 及每次执行/围栏响应返回 `current_admission_seq`；调用方必须在**发出执行请求之前**获取并保存该序号作为 `sent_after_seq`。
  - **执行准入**（入队 `RunnerRegistry` 之前，单键互斥 + SQLite `IMMEDIATE` 事务）：
    - 若同键记录已存在（含 `fenced_cancelled` 墓碑）：一律 fail-closed 拒绝执行，返回既有记录状态及 `job_id`（若存在）。
    - 否则写入 `state = 'admitted_uncertain'`（分配 `++next_seq` 与请求指纹 SHA-256）。
    - `RunnerRegistry` 分配 `job_id` 后原子更新为 `job_assigned(job_id)`；同步终态完成且无后台提升时更新为 `completed_sync`。
    - 任何入队后网络中断、Runner 断线或 Server 重启都保留 `admitted_uncertain` / `job_assigned`，绝不回退为未执行。
  - **原子查询 + 墓碑封堵工具 `fence_execution_requests(project, items: [{ client_request_id, sent_after_seq }])`**（严格按 `(principal_partition, project_id)` 隔离）：
    - 记录存在：返回精确状态及 `job_id`。
    - 记录不存在且 `sent_after_seq >= min_retained_seq`：**在同一 SQLite `IMMEDIATE` 事务内原子插入 `state = 'fenced_cancelled'` 墓碑记录**并返回 `fenced_not_admitted`。即使原请求仍在回环网络在途，随后到达 Server 也会撞上墓碑被直接拒绝，彻底消除“查询返回未准入后晚到请求仍执行”的竞态。
    - 记录不存在且 `sent_after_seq < min_retained_seq`：返回 `evicted_unknown`（fail-closed）；清理过期记录时同步推进 `min_retained_seq`，且不允许已驱逐窗口内的旧 ID 重新准入。

### 6. Git 能力补齐

- `read_git_log`（`src/tool_runtime/git/log.rs:42`）：在 `git log --pretty=format:...` 增加 `%P`，输出 `parents: string[]`，并支持可选 `first_parent?: bool`。
- `review_changes`：新增 `scope: { kind: "commit", commit, parent_policy?: "first_parent" | "exact", parent_commit? }`；根提交自动对比 Git 空树，Merge 提交必须显式指定 `first_parent` 或 `parent_commit`，否则 fail-closed。
- 新增 `read_git_blob`：按精确 commit SHA（`HEAD` 或 40/64 位 hex）读取单文件，严格复用 `read_files` 的相对路径约束、敏感路径拒绝、UTF-8/二进制校验及字节/行范围上限。

---

## 四、SQLite 存储演进与备份回滚策略

- **保留 `data_dir/webcodex.db` 文件路径不变**（兼容 `src/config.rs:756`、环境清单与现有 `systemd` 部署配置）。
- **不使用依赖上游报错文案的哨兵表**；改用 `PRAGMA user_version`（设为 `1001`）标记二开库版本：
  - 首次打开既有 `user_version < 1001` 的 `webcodex.db` 时，在执行任何迁移写入之前，自动通过 SQLite 在线备份生成一致性快照 `webcodex.db.pre-zxcz-<timestamp>.bak`。
  - 回滚到 `v0.5.1` 的标准步骤：停服 → 将对应 `webcodex.db.pre-zxcz-<timestamp>.bak` 恢复为 `webcodex.db` → 启动旧二进制。
- 迁移事务内幂等执行：
  - `DROP TRIGGER IF EXISTS` 清理 `window_inventory` 在 `action_events` 与 `action_event_workflow_links` 上的全部 6 个触发器。
  - `DROP VIEW IF EXISTS` 清理 `code_mode_nested_tool_usage` 与 `code_mode_action_traces` 2 个视图。
  - 创建 `wc_execution_admissions` 与 `wc_execution_admission_meta` 并写入 `PRAGMA user_version = 1001`。
- 移除废弃域 `ensure_*_schema`、`migrate_legacy_managed_oauth_operator_messages` 与 OAuth 表清理 SQL；全新库仅创建保留核心表：`users`、`api_keys`、`account_credentials`、`pairing_codes`、`wc_job_receipts`、`wc_execution_admissions`、`wc_execution_admission_meta`、`project_references`、`admin_project_*`、`server_instance`、`action_sessions`、`action_events`。
- 保留对核心保留表（`users`、`api_keys`、`wc_job_receipts`、`action_events`）必填列的启动校验，确保损坏库在写 WAL 前 fail-closed。
- 兼容既有 `action_events` 列形状（移除 `action_event_workflow_links` 写入器，废弃列写 `NULL` / 默认值），避免重建大表。

---

## 五、6 阶段实施路线图（协议改造前置至 Phase 2）

| 阶段 | 目标与内容 | 退出验证 |
| --- | --- | --- |
| **Phase 1** | **静态资产、前端控制台与内嵌 MCP HTML Apps 切除**：清理 `apps/desktop`、`artifacts/`、`npm/`、`extensions/`、`integrations/`、`download/`、`examples/`、冗余 workflows/docs/scripts；垂直切除 `console_web` + `runtime_console_http` + `frontend/` 及 `mcp/app_registry*` + 10 个 `src/mcp_*_app.html` + `docx`/`pdf_document`/`artifacts` 预览工具。 | `cargo check -p webcodex -p webcodex-cli` |
| **Phase 2** | **`zxcz-v1` 结构化协议与 Job/Git 能力落地（高优解痛点）**：仅触碰保留模块（`request_policy.rs`、`cli.rs`、`cli/text.rs`、`result_projection.rs`、`job_query.rs`、`job_updates.rs`、`wc_execution_admissions` + `fence_execution_requests`、`git/log.rs`、`review_changes.rs`、`read_git_blob`），保留 `cli` 并存，让 `zxcz-code` 可尽早接入删减正则。 | 靶向单测：投影/表面、`list_jobs` 三处上限与 `active`/`truncated`、墓碑封堵竞态、Git `parents`/root commit/`read_git_blob` |
| **Phase 3** | **Runner 与 Server 无关执行域垂直切片切除**：按独立可编译切片依次切除 `coding_agent` → `browser` → `computer` → `lsp` → `persistent_shell` & `ssh` → `plugins` & `mcp_gateway` → `code_mode`（含 `host_code_mode`）& `workspace-checkpoints` → `detached_job` → `webcodex-validation`（`project_validate`/`project_build`/`project_format`/`cargo_*`/`go_test`）及零调用工具，同步更新 `Cargo.toml` 与 `workspace-boundaries.toml`。 | 每个切片后执行 `cargo check` 与受影响 crate 靶向单测 |
| **Phase 4** | **隧道、OAuth 2.1、`public_ingress_auth` 改接与 Windows 平台移除**：切除 `webcodex-openai-tunnel`（含 `webcodex-tunnel` bin）、`cloudflare_*`、`server_tunnels`、`project_entry_*`、`oauth_http`、`public_ingress_auth`（将 `/mcp` 直接改接至 `auth::require_mcp_request_authority` / `require_mcp_json_request` 并补测 `Host` / `Origin` 校验），移除 Windows 专属代码。 | 靶向单测：`/mcp` Host/Origin 权威性、Bearer PAT/Runner token 鉴权、`cargo check` |
| **Phase 5** | **`webcodex-workflow-session` 与编排域切除 + SQLite 收敛 + 文档对齐**：切除 `webcodex-workflow-session`（约 30 个引用文件）及 `sessions`/`agent_*`/`goals`/`memory`/`skills`/`communication`/`window_*`/`peer_*`；落地 `webcodex.db` 自动在线备份迁移与 `webcodex-store` 瘦身；重写 [`AGENTS.md`](../AGENTS.md) 第 1/5 节、`src/mcp/cli.rs` `INSTRUCTIONS`、[`README.md`](../README.md) 与 [`docs/zxcz-code-fork.md`](zxcz-code-fork.md)。 | store 迁移/触发器清理/备份单测 + `python3 scripts/check_markdown_links.py` 零报错 |
| **Phase 6** | **跨仓切换与旧表面收尾**：`zxcz-code` 切换至 `zxcz-v1`（内部读取并剥离 `structuredContent`、简化 `RemoteRevision.ts`、删除近万行正则解析、清理 `read_file` / `search_project_files` 死条目）；稳定后在本仓移除 `call_runtime_tool` 与旧 `cli` 兼容分支。 | 双仓联调 smoke + CI [`.github/workflows/fork-runtime.yml`](../.github/workflows/fork-runtime.yml) 全量构建打包 |

---

## 六、本地验证与资源约束

严格遵守 [`AGENTS.md`](../AGENTS.md) 第 0、3 节：

- 本地仅执行最小靶向命令（`cargo check -p <crate>` 或 `cargo test -p <crate> <filter>`），不传高并发 `-j` 参数，不跑全量 `cargo test --workspace`、`--all-targets` 或 `--release`。
- 纯文档变更仅运行 `python3 scripts/check_markdown_links.py` 与 diff 审查。
- 全量测试矩阵与三端（`linux-x64`、`linux-arm64`、`darwin-arm64`）发布打包统一由 GitHub Actions [`.github/workflows/fork-runtime.yml`](../.github/workflows/fork-runtime.yml) 承担。
