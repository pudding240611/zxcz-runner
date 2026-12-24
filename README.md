<p align="right"><a href="README.md">中文 / English</a> · <a href="README.zh-CN.md">简体中文（上游说明）</a></p>

# zxcz-runner

**面向 [zxcz Code](https://github.com/pudding240611/zxcz-code) A+ 远程工作区的独立 Runner 与 MCP 网关。**

本仓库基于 [yyjeqhc/webcodex](https://github.com/yyjeqhc/webcodex)（Apache-2.0）独立维护与演进，专门服务于 [zxcz Code](https://github.com/pudding240611/zxcz-code) 的 [A+ 远程开发架构](https://github.com/pudding240611/zxcz-code/blob/main/docs/REMOTE_WORKSPACES_A_PLUS.md)：

- **[zxcz Code](https://github.com/pudding240611/zxcz-code)**（工作台 / 控制面）：承载 Web、原生 macOS/iOS 客户端、会话编排、多模型账号与 Codex / Claude / Antigravity 等 Provider CLI。
- **[zxcz-runner](https://github.com/pudding240611/zxcz-runner)**（本仓库，执行面）：运行在**零 AI CLI、零 AI 账号**的远端 Mac / Linux 开发机或隔离容器中，以及工作台主机本地回环 MCP 网关上，负责受控的文件读写、文本搜索、Git 审查与 Shell/Job 作业生命周期管理。

Standalone remote workspace **Runner & MCP Gateway** for **[zxcz Code](https://github.com/pudding240611/zxcz-code)** (independently maintained and slimmed down from [yyjeqhc/webcodex](https://github.com/yyjeqhc/webcodex) under the Apache-2.0 license).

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
           │ Loopback MCP (HTTP + scoped PAT)
           ▼
   zxcz-runner Gateway (Server)     <-- THIS REPO
           │
           │ Authenticated Runner connection (reverse tunnel / Tailscale)
           ▼
   zxcz-runner Agent (Runner)       <-- Account-free remote Mac / Linux / container
   - Authorized project checkout only
   - Files, Search, Git diffs, Shell & observable Jobs
```

## 精简与演进计划 · Slimming & Roadmap

本仓库当前以 `webcodex v0.5.1` 及 `zxcz` 适配提交为起点，后续将面向 `zxcz Code` 的真实需求持续精简和演进：

1. **协议面向 `zxcz Code` 稳定化**：为 `list_jobs` / `observe_jobs` / `stop_job` / `run_shell` 提供严格结构化 JSON 契约，并原生支持 `status=active` 活跃任务查询，消除纯文本反解析和分页截断隐患。
2. **代码库精简**：逐步移除 `zxcz Code` A+ 架构不需要的模块（如独立 Desktop GUI、Web Runtime Console、Browser / Computer Control、独立 Workflow Session / Agent 编排子系统等），保持二进制轻量、构建快速、安全边界清晰。
3. **独立构建与发版**：通过 [`.github/workflows/fork-runtime.yml`](.github/workflows/fork-runtime.yml) 独立产出 `linux-arm64`、`linux-x64`、`darwin-arm64` 二进制压缩包与 `SHA256SUMS`，与 `zxcz Code` 解耦升级。

## 构建与部署参考

- [zxcz Code 适配与构建发布说明](docs/zxcz-code-fork.md)
- [zxcz Code A+ 远程工作区架构文档](https://github.com/pudding240611/zxcz-code/blob/main/docs/REMOTE_WORKSPACES_A_PLUS.md)
- 上游参考文档：[Architecture](docs/ARCHITECTURE.md) · [MCP](docs/MCP.md) · [Authentication](docs/AUTH_MODEL.md) · [Runtime installation](docs/runtime-installation.md)

## 许可与署名 · License & Attribution

本项目基于 [yyjeqhc/webcodex](https://github.com/yyjeqhc/webcodex) 衍生，完整保留上游版权声明与 **[Apache-2.0 许可证](LICENSE)**。感谢 WebCodex 原作者与贡献者。
