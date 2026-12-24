# WebCodex CLI

`webcodex` 是面向 Unix（Linux 与 macOS）的统一操作与开发命令行。它覆盖项目设置、
Server 与 Runner 生命周期、设备接入、令牌管理和只读运维检查。

远程操作（用户、令牌、pairing、运维检查）走 Server HTTP API，CLI 是它们的便捷
客户端；本地操作（项目设置与服务管理）直接运行在主机上，无法通过 Server API 完成。

从源码构建会产生三个二进制：

- `webcodex` —— 本文档介绍的统一命令。
- `webcodex-server` —— Server 进程（用 `webcodex server ...` 启动与托管）。
- `webcodex-runner` —— 实际执行项目工作的 Runner 进程（用
  `webcodex runner ...` 启动与托管）。

`webcodex --help` 会列出顶层命名空间。本分支聚焦与 `zxcz-code` 配合的 Unix
（Linux/macOS）部署；旧版 Tunnel、OAuth 2.1、公网入口与 Windows 子命令已移除。

## 命令总览

### 环境配置

个人新安装可执行 `webcodex environment configure --create --runner --scope user`，
再运行 `webcodex environment status`。同机用户/Runner 凭据由内部生成，无需手动
pairing。Linux 退出登录后的持续运行取决于 linger；macOS LaunchAgent 需要该用户
保持登录。旧服务不会被自动接管。

| 命令 | 用途 |
| --- | --- |
| `webcodex environment configure [--scope user\|system]` | 选择创建/加入与本机 Runner/查看端。新环境默认用户级服务，已有环境保留原作用域；system 明确选择机器启动服务并请求系统授权。 |
| `configure --create --project PATH` / `configure --create --no-project` | 创建或继续配置本机 Server + Runner / 仅 Server 环境。 |
| `configure --join URL --project PATH --code-stdin` | 带项目加入；从 stdin 读取一次性 Runner 配对码，完成凭据保存、项目注册、服务安装和就绪检查。 |
| `configure --join URL --no-project --token-file PATH` | 从受保护文件读取用户 API 凭据，仅作为查看端加入；不创建本机 Runner 身份或服务。省略文件选项时使用隐藏终端输入。 |
| `resume` | 核实已保存进度，只补做缺失步骤，不静默改绑环境。 |
| `invite` | 在环境的本机 Server 创建 Runner 短期邀请；显示的 code 属于敏感信息。 |
| `add-project PATH` | 复用已有 Runner 身份；查看端需先完成 Runner 接入。 |
| `status --json` / `doctor --json` | 查看已保存配置、Server 连通性、Runner/项目就绪状态和结构化诊断。 |
| `start COMPONENT` / `stop COMPONENT` / `restart COMPONENT` | 显式控制环境所拥有的 `server` 或 `runner`。 |
| `repair-user-credential [--token-file PATH]` | 核实并替换已保存用户凭据，不配对 Runner 或改变服务状态。 |

完整命名空间（含安装器升级/恢复）见 `webcodex environment --help`。早于 v0.4.6 的
安装须先经过[兼容策略](compatibility-policy.md)规定的 v0.4.6 桥接。公开环境命令支持
`--json` 和 `--environment-dir PATH`。不要将 token、配对码或服务密码放入命令行参数。
配对兑换结果不确定时，先阅读恢复诊断，再显式通过 `resume --new-pairing-code --code-stdin`
提供替换码，不自动重放旧码。

旧版独立 Tunnel 服务已退役；执行环境升级前请先停止、卸载遗留的
`webcodex-tunnel-<profile>` 服务并移除 `tunnel.json`。

### 本地统一更新（Linux 终端）

`webcodex environment update` 用于在 Linux 上检查、下载、应用、继续或回滚本地官方
统一安装包（不会更新远程 Runner 安装）。

| 命令 | 作用 |
| --- | --- |
| `environment update status` | 查看本地安装、已缓存候选包和记录的事务状态。 |
| `environment update check` | 发现最新官方稳定版本，不下载、不安装。 |
| `environment update download --version VERSION` | 下载并校验该稳定版本到私有缓存。 |
| `environment update apply --version VERSION --yes` | 重新校验缓存候选包和 Environment，准备托管服务并派发安装助手。 |
| `environment update resume --operation-id ID --yes` | 仅当 Core 证明记录的操作可安全继续时重试完成机制。 |
| `environment update rollback --operation-id ID --yes` | 仅当 Core 证明尚未开始替换时恢复，或为已恢复操作解除维护状态。 |

所有命令接受 `--environment-dir PATH` 与 `--json`。Linux 应用、继续和恢复要求交互式
终端 TTY、显式 `--yes` 及常规系统 sudo 授权。

### 设备接入

| 命令 | 用途 | 说明 |
| --- | --- | --- |
| `webcodex login <server-url> --code <wc_pair_...> [--project PATH]` | 用一次性登录码把本机接入 Server | 普通 managed 接入入口；`--project` 选择实际项目，`--allowed-root` 指定以后允许添加项目的父目录；`--print-mcp-config` 可打印 MCP 连接信息。 |
| `webcodex project register --config PATH <PROJECT>` | 给现有 Runner 再添加一个项目 | 写入该 Runner 的项目配置；不要求 Server 在线即可持久化，运行中的 Runner 是否需 reload 以命令输出为准。 |
| `webcodex pairing create` | Server/admin 侧：创建短期 pairing code | 需要 server bootstrap/admin 认证。 |
| `webcodex logout <server-url> [--user USER|--all]` | 移除本机对某 Server 的凭据 | 只有一个 saved user 时自动选择；多个 saved user 时须指定 `--user USER` 或 `--all`。 |

本地 `login --project` 与 `project register` 显式选择现有项目时，会自动持久化 exact
canonical root 授权，不扩大到父目录。需要新授权的 symlink 路径须显式选择 canonical
目标。root login 会提示项目命令拥有 root 权限；Linux system service 安装命令明确
包含 `--allow-root-runner`。

### Runner 生命周期

Runner 可执行文件是 `webcodex-runner`，规范 CLI 生命周期命名空间是 `runner`。

| 命令 | 用途 |
| --- | --- |
| `webcodex runner init` | 手动生成 `runner.toml` 配置 |
| `webcodex runner install` | 安装、启用并启动 Runner 服务 |
| `webcodex runner run` | 前台运行 `webcodex-runner`。省略 `--profile` 和 `--config` 时，由 `webcodex-runner` 自行解析配置。 |
| `webcodex runner start` | 启动 hosted 后台 Runner 或已安装的 profile 服务 |
| `webcodex runner stop` | 停止 |
| `webcodex runner restart` | 重启 |
| `webcodex runner status` | 检查 Runner 生命周期、配置与连通性 |
| `webcodex runner logs` | 读取 Runner 日志（有界） |
| `webcodex runner uninstall` | 移除服务单元（需要 `--confirm`） |

服务命令接受 `--scope user|system`。非 root 用户默认 user scope；root 默认 system scope。

### Server

| 命令 | 用途 |
| --- | --- |
| `webcodex server init` | 初始化/更新 Server env 文件与所选 data directory（创建 bootstrap token） |
| `webcodex server install` | 安装 Linux systemd `webcodex.socket` + `webcodex.service` pair；默认 WorkingDirectory 跟随所选 env 的 `WEBCODEX_DATA` |
| `webcodex server run [--env-file PATH]` | 前台运行 `webcodex-server`（direct bind）；`--env-file` 通过 `WEBCODEX_ENV_FILE` 精确传递路径 |
| `webcodex server start` / `stop` | 一致地启动或停止 socket activation 与 Server process |
| `webcodex server restart` | 只 restart Server process，保持受管 listener socket active |
| `webcodex server status` | 检查 authoritative socket/service 状态、HTTP 可达性与构建版本 |
| `webcodex server logs` | 读取 Server service journal |
| `webcodex server uninstall` | stop/disable/remove 受管 socket/service pair |

## Controller（CLI 管理工具）

`webcodex controller` 是 Linux/Unix 场景下的 CLI 管理工具，提供命令行和只读 TUI
概览入口，沿用 Server 与 Runner 的运行契约。Server 可配置为本地托管或远程观察；
Runner 仍在本机由 Controller 托管。

    webcodex controller init
    webcodex controller doctor
    webcodex controller install

默认配置位于 `~/.config/webcodex/controller.toml`。运行中的 Controller 通过
`$XDG_RUNTIME_DIR/webcodex/controller.sock`（未设置 `XDG_RUNTIME_DIR` 时使用当前用户
专属的 `/tmp` runtime 目录）提供本地 Unix Socket 控制接口。

常用操作：

    webcodex controller start
    webcodex controller status
    webcodex controller restart
    webcodex controller restart server
    webcodex controller restart runner
    webcodex controller logs --lines 100
    webcodex controller logs -f
    webcodex controller stop
    webcodex controller uninstall --confirm

只读终端概览：

    webcodex controller tui
    webcodex controller tui --config /path/to/controller.toml --service-file /path/to/controller.service --user-token-file /path/to/user-token

界面展示 Controller 来源与运行状态、systemd 服务状态、Server/Runner 的状态、PID 和重启次数，项目 ID、路径、库存同步状态和截断提示，下方持续显示实时日志。状态每 2 秒刷新，项目每 10 秒刷新；不可访问时显示具体错误，并将保留的旧数据标记为过期。项目查询沿用已有凭据选择及在线 Runner 检查。TUI 要求交互式 stdin/stdout 和至少 80×24 的终端，仅提供观察功能，进入或退出均不改变 Controller、服务或项目状态。

Tab 切换项目/日志焦点，方向键及 PageUp/PageDown 滚动，Space 暂停/恢复日志自动滚动，`r` 刷新状态和项目，`q` 或 Ctrl+C 退出。日志首次读取 100 行，缓存最多 500 行和 1 MiB；缓存淘汰、连接断开及输出超限均明确提示。断开后每 2 秒重连；运行中的旧 Controller 不支持日志跟随时提示更新并停止重连。退出会清理 TUI 的查询与日志观察进程并恢复终端。

项目管理：

    webcodex controller project list
    webcodex controller project register /path/to/project
    webcodex controller project remove <project-id-or-path>

Controller 的 `[server]` 支持 `mode = "local"` 与 `mode = "remote"`。local 模式要求 `env_file`，Controller 会启动并监督 `webcodex-server`；remote 模式要求 `url`，Controller 只探测远程 Server，不启动本地 Server。两种模式下 Runner 都使用本机 `runner.toml`，且其中的 `server_url` 必须与 Controller 配置的 Server 一致。Controller 不接管已经由 `webcodex.service` / `webcodex.socket` / `webcodex-runner.service` 管理的同类本地实例。

旧版 `[tunnel]` 与 `server.mode = "wsl2_nat"` 已退役。既有的 v1 `controller.toml` 中保留禁用状态的 `[tunnel]`（`enabled = false`）仍可被接受且不会重新写出；启用的 `[tunnel]`、`mode = "wsl2_nat"` 或残留的 `server.interface` / `server.scheme` / `server.port` 字段会在校验时返回明确迁移提示。

两种模式均由 Controller 守护进程使用用户 API 凭据持续查询指定 Runner 的在线状态：启动后立即查询，之后每 10 秒查询一次，单次超时 3 秒，响应上限 1 MiB。首次观测前为 `starting`；Server 确认在线后为 `ready`；明确非在线且进程存活时为 `running_offline`；凭据不可用、无权访问、不可见或查询失败时为 `running_unverified`。失败会立即撤销旧在线结论，超过 30 秒的观测也不再有效。观测不阻塞 IPC，不触发重启。停止或更换 Runner 进程会清空旧观测。

TUI、`status` 和在线 `doctor` 共用守护进程状态；JSON 的 Runner 快照提供可选 `observed_at` 和 `observation_error`，文本和 TUI 同时展示观测时间及错误分类。`doctor` 将配置检查与运行状态分开；守护进程不可用时，Runner 在线状态为未知。项目命令仍自行检查在线状态，不使用展示缓存作为执行依据。

`controller install` 默认安装 user service 到 `~/.config/systemd/user/webcodex-controller.service`，并通过 `systemctl --user` 管理 Controller 生命周期。`status` 会优先读取正在运行的 Controller Unix Socket，并同时显示 systemd 状态；Socket 不可用时仍可显示已安装 service 状态。`logs` 优先读取 Controller 内存中的组件日志，Controller 不可达时回退到 user journal。添加 `-f` 或 `--follow` 可先输出最近日志，再持续读取新增日志，按 Ctrl+C 退出；`--lines N` 控制首次读取的行数。内存日志跟随连接断开或读取速度落后时会明确报错，可重新运行命令读取最新日志。`stop` 会自动识别前台 Controller 与 systemd service；无组件参数的 `restart` 优先重启已安装 service，否则重启前台 runtime。`restart server|runner` 始终通过 Controller IPC 操作组件。`uninstall --confirm` 只删除 Controller unit，不删除 `controller.toml` 或 `controller.env`。

所有 `controller project` 命令均要求 `runner.enabled=true`，且指定 Runner 在 Server 上在线并对当前凭据可见；Controller 守护进程本身不必运行。Runner 离线、目标不可访问或版本不支持时明确报错，不回退本地 registry，也不自动启动 Runner。

三个命令及 TUI 的用户凭据优先级为：命令行 `--user-token-file PATH` → `controller.toml` 的 `runner.user_token_file` → 默认连接扫描。扫描按原始 Server URL 和 Runner ID 匹配，优先选择包含当前 Runner 配置文件的连接；仅在零匹配时，兜底读取所使用的 `runner.toml` 路径同级的 `webcodex-user-token`，不递归扫描，也不要求 `server.toml`。连接歧义、选中连接的凭据不可用、显式文件无效均报错，不继续回退。Runner transport 凭据不能替代用户凭据。守护进程使用相同规则，但没有命令行凭据覆盖；只给 TUI 传入凭据不会配置守护进程。每轮观测重新读取凭据文件，支持原路径轮换；修改 Controller 配置需要重启 Controller。

Runner 超过 100 个项目时，可使用 Server 返回的完整项目 ID（例如 `agent:runner-a:demo`）删除，命令会在 Server 侧精确筛选库存。短 ID 和路径匹配要求库存未截断，以便可靠拒绝歧义目标。

`project list` 调用 `list_projects`，仅列出指定 Runner 的可见项目，并显示库存同步及截断状态（最多 100 项）。`project register PATH` 复用在线按路径解析或注册 API，只使用 Runner 当前已有路径权限，不扩展 `[policy].allowed_roots`。`project remove ID-OR-PATH` 从完整库存中解析唯一项目，携带 revision 调用 `unregister_project`；只注销项目，不删除工作目录、不收缩 allowed_roots、不停止 Runner。操作在线生效，无需重启 Runner。revision 冲突直接报错；变更响应丢失时报告结果未知，不自动重试或补删本地文件。使用 `--json` 时，成功 API 结果输出到 stdout，命令失败以 JSON 输出到 stderr 并返回非零退出码。

使用 `webcodex server install --service-file /path/name.service` 时，会派生同目录的
`/path/name.socket`。后续 `start`、`stop`、`restart`、`status`、`logs` 和 `uninstall`
应传入相同的 `--service-file` 来管理或检查该自定义 pair；省略时仍操作默认的
`webcodex.service` / `webcodex.socket` pair。

Runner 配置术语中，`project_registry_dir` 是 Project registry TOML 文件目录，不是 workspace root；`[policy].allowed_roots` 只限制哪些文件系统路径可以注册，Project record 才指向实际 workspace。

### 运维（只读操作检查）

| 命令 | 用途 |
| --- | --- |
| `webcodex ops status` | 汇总 runtime、工具、任务、Runner 与项目 |
| `webcodex ops runners` | 简洁的 Runner fleet 状态 |
| `webcodex ops runner --client-id <id>` | 精确读取单个 Runner 的注册与构建状态 |
| `webcodex ops projects` | 项目清单与 smoke 适用性 |
| `webcodex ops smoke-preflight --project <id>` | 为某项目做 deploy smoke 预检 |

`ops` 命令只读。支持 `--server-url`、`--token-file`、`--env-file`、`--token`、
`--json` 与 `--strict`。优先使用 `--token-file`；`--token` 容易泄露到 shell
历史或进程列表。`--strict` 会让 FAIL 报告以状态码 2 退出。

### 凭据与账号

Server API 支持管理用户与令牌；`auth status` 读取本地设备连接状态，`create-local`
命令在本地生成凭据并仅向 Server 注册其 hash。

| 命令 | 用途 | 说明 |
| --- | --- | --- |
| `webcodex auth status` | 显示本机已登录哪些 Server | 只读；支持 `--dir` 与 `--json`。 |
| `webcodex users create` | 创建用户；`--issue-credential` 返回一次性 account credential | Server/admin 侧；使用 `--server-url`。 |
| `webcodex users list` | 列出用户 | |
| `webcodex tokens create-local` | 本地生成 `wc_pat_*` 个人 API 令牌并注册其 hash | 使用 `--server-url`、`--username` 与 account credential。 |
| `webcodex tokens create` | Admin：在服务端创建 PAT | 使用 `--server-url`。 |
| `webcodex tokens generate` | 离线生成令牌素材 | **不会**在 Server 注册。 |
| `webcodex tokens list` / `revoke` / `register-hash` | 列出或撤销 PAT；注册外部计算的 hash | Admin 侧；使用 `--server-url`。 |
| `webcodex runner-tokens create-local` | 本地生成 `wc_agent_*` Runner 令牌并注册其 hash | 使用 `--server-url` 并绑定 `--client-id`。 |
| `webcodex runner-tokens create` / `list` / `revoke` / `register-hash` | Admin 变体 | |

所有面向 Server 的 credential 命令统一使用 canonical `--server-url`。
本地 `tokens create-local` / `runner-tokens create-local` 使用 `--username` 与 account
credential；admin token management 也使用相同的 plural namespace。

### 高级与兼容命令

| 命令 | 用途 | 说明 |
| --- | --- | --- |
| `webcodex pairing create` | Server/admin 侧：创建短期 pairing code | 需要 server bootstrap/admin 认证。 |
| `webcodex tokens generate` | 离线生成令牌素材 | 若需要服务端注册 hash，把输出配 `tokens register-hash` 使用。 |
| `webcodex tokens register-hash` | Admin：注册外部计算的 PAT hash | 使用 `--server-url`。 |
| `webcodex runner-tokens register-hash` | Admin：注册外部计算的 Runner 令牌 hash | 使用 `--server-url`。 |

## 凭据说明

WebCodex 把 bootstrap 管理、账号接入、runtime API 访问与 Runner 连接分开。
不要跨 surface 复用同一凭据。完整模型见 [AUTH_MODEL.md](AUTH_MODEL.zh-CN.md)。

| 凭据 | 前缀 | 由谁创建 | 用途 | 不要用于 |
| --- | --- | --- | --- | --- |
| Server bootstrap token | （env `WEBCODEX_TOKEN`） | `webcodex server init` | server/admin 设置、建用户、pairing | MCP、Runner、日常使用 |
| Account credential | `wc_acct_...` | `webcodex users create --issue-credential` | 本地创建令牌 | MCP、Runner |
| 个人 API 令牌（PAT） | `wc_pat_...` | `webcodex tokens create-local` | MCP、REST API | Runner 连接 |
| Runner 令牌 | `wc_agent_...` | `webcodex runner-tokens create-local` | 仅 `webcodex-runner` 传输 | MCP、REST |

### 实际使用规则

- 普通 managed setup：`webcodex login` 会创建本地 user/API 与 Runner 凭据；直接使用它报告的路径和 MCP 连接值。
- `WEBCODEX_TOKEN` 只留在 Server；它不是 MCP 或 Runner 凭据。
- `wc_agent_*` 只用于 Runner transport；`wc_pat_*` 才是普通 managed user API token。
- 优先使用 `--token-file`，不要把完整配置文件粘贴进聊天。

## 常用示例

日常完整使用：先启动普通 Server（参见 [部署指南](DEPLOYMENT.zh-CN.md)），再在项目机器上完成一次性登录并启动 Runner：

```bash
webcodex login https://your-server.example --code <wc_pair_...> \
  --allowed-root "$HOME/git" \
  --project "$HOME/git/my-repo" \
  --print-mcp-config
webcodex runner run --config <login-reported-runner-config>
```

Linux 上把已经验证过的 Runner 改为 user service：

```bash
webcodex runner install --scope user --config <login-reported-runner-config>
webcodex runner status --scope user --config <login-reported-runner-config>
webcodex ops status --server-url https://your-server.example \
  --token-file <login-reported-webcodex-user-token> --strict
```

## 代理与网络

CLI 请求默认遵循标准代理环境变量（`HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`、
`NO_PROXY`）。用 `--proxy http://HOST:PORT` 为单次调用覆盖，或用
`--no-system-proxy` 忽略代理环境直连。这些 flag 只影响 CLI 自身的 HTTP 请求。
