# zxcz-runner

**面向 [zxcz Code](https://github.com/pudding240611/zxcz-code) A+ 远程工作区的独立 Runner 与 `zxcz-v1` MCP 网关。**

本仓库基于 [yyjeqhc/webcodex](https://github.com/yyjeqhc/webcodex)（Apache-2.0）独立维护与精简演进，专门服务于 [zxcz Code](https://github.com/pudding240611/zxcz-code) 的 [A+ 远程开发架构](https://github.com/pudding240611/zxcz-code/blob/main/docs/REMOTE_WORKSPACES_A_PLUS.md)：

- **[zxcz Code](https://github.com/pudding240611/zxcz-code)**（工作台 / 控制面）：承载 Web、原生 macOS/iOS 客户端、会话编排、多模型账号与 Provider CLI。
- **[zxcz-runner](https://github.com/pudding240611/zxcz-runner)**（本仓库，执行面）：运行在**零 AI CLI、零 AI 账号**的远端 Mac / Linux 开发机或隔离容器中，以及工作台主机本地回环 MCP 网关上，负责受控的文件读写、文本搜索、Git 审查与 Shell/Process/Job 作业生命周期管理。

Standalone remote workspace **Runner & `zxcz-v1` MCP Gateway** for **[zxcz Code](https://github.com/pudding240611/zxcz-code)** (independently maintained and slimmed down from [yyjeqhc/webcodex](https://github.com/yyjeqhc/webcodex) under the Apache-2.0 license).

---

## 仓库定位与架构关系

```text
Web / macOS / iOS clients
           │
           ▼
   zxcz Code (control hub)          <-- https://github.com/pudding240611/zxcz-code
   - Sessions, Multi-Agent, Providers (Codex / Claude / Antigravity)
   - Thin integration: RemoteBinding / RemotePolicy / RemoteGit / RemoteJobBridge
           │
           │ Loopback MCP (HTTP + scoped PAT, X-Zxcz-MCP-Surface: zxcz-v1)
           ▼
   zxcz-runner Gateway (Server)     <-- THIS REPO (zxcz-server)
           │
           │ Authenticated Runner connection (HTTP / WebSocket / QUIC)
           ▼
   zxcz-runner Agent (Runner)       <-- THIS REPO (zxcz-runner)
   - Authorized project checkout only (account-free Mac / Linux / container)
   - Files, Search, Git diffs/history, Shell/Process & observable Jobs
```

## 工作区包与二进制 · Workspace Layout & Binaries

精简后工作区包含 **14 个 Cargo 包**（根包 `zxcz-server` + 13 个 `crates/zxcz-*`）与 **3 个核心二进制**：

- **3 个二进制**：
  - `zxcz`（`crates/zxcz-cli`）：运维与管理 CLI（Server/Runner 管理、健康检查、`ops smoke-preflight` 等）。
  - `zxcz-server`（根包 `src/bin/zxcz-server.rs`）：`zxcz-v1` MCP 网关、Runtime HTTP API 与 Runner 注册/调度控制面。
  - `zxcz-runner`（`crates/zxcz-runner`）：远端无账号执行代理（受控文件/Patch/Git/Shell/Process/Job 执行与进程树管理）。
- **14 个包**：`zxcz-server`（root）、`zxcz-admin`、`zxcz-build-info`、`zxcz-cli`、`zxcz-core`、`zxcz-environment`、`zxcz-process`、`zxcz-runner`、`zxcz-runner-config`、`zxcz-runner-registry`、`zxcz-store`、`zxcz-tool-contracts`、`zxcz-tool-runtime-contracts`、`zxcz-workspace`。

## `zxcz-v1` 协议与核心契约 · Protocol Highlights

完整契约详见 [docs/zxcz-code-fork.md](docs/zxcz-code-fork.md)：

- **专用结构化 MCP 表面**：仅保留 `zxcz-v1`（+ `direct` profile）；请求头仅认 `X-Zxcz-MCP-Surface: zxcz-v1` / `X-Zxcz-MCP-Profile` / `X-Zxcz-MCP-Project` / `X-Zxcz-MCP-Budget-Secs`（旧 `X-WebCodex-MCP-*` 请求头已移除）；`initialize` 返回 `capabilities.experimental.zxcz`。
- **`zxcz` 运行时配置与平滑升级兼容**：环境变量规范使用 `ZXCZ_*`，默认目录为 `~/.zxcz-server` 与 `~/.zxcz-runner`；同时为存量节点保留 `WEBCODEX_*` 环境变量与 `webcodex.db` 只读回退兼容（命中时打印迁移告警）。
- **无损结构化输出**：`zxcz-v1` 在文本渲染外保留稀疏化前（pre-sparsification）的 `structuredContent = { success, output, error }`，彻底消除客户端文本反解析。
- **直出工具集与兼容网关**：`tools/list` 直出 **19 个高频核心工具**（未设默认项目时含 `list_projects`），其余 34 个保留工具中的运维/诊断能力继续通过 `call_runtime_tool` 访问。
- **正交作业生命周期与防重放围栏**：执行与作业结果统一暴露正交字段 `lifecycle`、`terminal`、`server_recovery_state`；`wc_execution_admissions` 与 `fence_execution_requests` 提供持久化 tombstone 围栏，所有执行及围栏响应（含早期参数/鉴权失败）均携带单调递增的 `current_admission_seq`。
- **Git 提交校验与存储迁移**：已提交 Git 视图严格校验 40 位十六进制 SHA-1 commit ID（SHA-256 仓库支持列入下阶段 Backlog）；SQLite 数据库自动升级至 `PRAGMA user_version = 1001`，升级前自动执行在线备份 `<db_path>.pre-zxcz-<ts>.bak` 以支持安全回滚。

## 构建、升级与优化路线 · Docs & Roadmap

- [zxcz Code 适配、`zxcz-v1` 线协议、迁移回滚与下阶段优化 Backlog](docs/zxcz-code-fork.md)
- [zxcz Code A+ 远程工作区架构文档](https://github.com/pudding240611/zxcz-code/blob/main/docs/REMOTE_WORKSPACES_A_PLUS.md)
- 独立发布流水线：[`.github/workflows/fork-runtime.yml`](.github/workflows/fork-runtime.yml)（产出 `linux-arm64`、`linux-x64`、`darwin-arm64` 压缩包与 `SHA256SUMS`）
- 上游参考文档：[Architecture](docs/ARCHITECTURE.md) · [MCP](docs/MCP.md) · [Authentication](docs/AUTH_MODEL.md) · [Runtime installation](docs/runtime-installation.md)

## 许可与署名 · License & Attribution

本项目基于 [yyjeqhc/webcodex](https://github.com/yyjeqhc/webcodex) 衍生，完整保留上游版权声明与 **[Apache-2.0 许可证](LICENSE)**。感谢 WebCodex 原作者与贡献者。
