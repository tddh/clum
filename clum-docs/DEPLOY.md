# clum 部署文档

> 最后更新：2026-10-21

## 架构（Central Server 模式）

```
┌─────────────────┐  HTTP :9788 (MCP)   ┌────────────────────────────────────────┐
│  AI 客户端        │◄──────────────────►│        Central MCP Server              │
│ (OpenCode/Claude) │                     │        clum-mcp --mode http        │
└─────────────────┘                     │                                        │
┌─────────────────┐  QUIC :9788         │  TCP :9788  HTTP/2 (MCP 生态)          │
│  人类运维         │◄──────────────────►│  UDP :9788  QUIC (Bridge/CLI)          │
│  (clum-cli)   │  PTY/push/forward  │                                        │
└─────────────────┘                     │  集中审计 + API Key + 注册表 + 静态文件  │
                                        └───────────┬──────────┬─────────────────┘
                                                    │ QUIC     │ QUIC
                                          ┌─────────▼──┐  ┌───▼──────────┐
                                          │ rmux-bridge │  │ rmux-bridge  │  ...
                                          │ (host-1)    │  │ (host-N)     │
                                          └──────┬──────┘  └──────┬───────┘
                                                 │ Unix Socket     │
                                          ┌──────▼──────┐  ┌──────▼───────┐
                                          │ RMUX daemon │  │ RMUX daemon  │
                                          └─────────────┘  └──────────────┘
```

- **clum-mcp (Central Server)**: 中央 MCP Server，双栈监听。AI 客户端通过 HTTP 连接，Bridge 通过 QUIC 反向注册。
- **clum-cli**: 命令行工具，通过 QUIC 连接 Server 中继到 Bridge。支持 term/push/pull/forward/list/replay；`term` 默认 **raw 透明直通**（无 rmux UI 层，行为对齐 ssh），`--mux` 启用完整 `rmux attach-session` UI（状态栏 + Ctrl+B 前缀）；push/pull 支持文件与目录（1MB 分块流式传输，目录上传支持 `--exclude` 过滤）。拥塞控制默认 `auto`（内网目标→BBR，公网目标→CUBIC 丢包退避），可用 `--cc bbr|cubic|auto` 显式覆盖（也支持 `CLUM_CC` 环境变量）。
- **rmux-bridge**: 部署在每台目标 Linux 主机，主动连接 Server 注册，处理工具执行、文件 I/O、PTY、录制推送。
- **RMUX daemon**: 每个 Linux 主机上的终端多路复用器。

## 快速部署

### 1. 部署 Server

**部署前**：备好 `certs/` 下三个文件。脚本只上传**已存在**的文件（缺失静默跳过），而 http 模式 TLS 是 fail-closed —— 缺 `server.crt`/`server.key` 会导致服务启动失败：

- `certs/ca.crt` —— CA 根证书
- `certs/server.crt` / `certs/server.key` —— **Server 自身主机**的证书（CN/SAN 指向 server 的 IP 或域名）

```bash
just certs                      # 生成 certs/ca.crt（仅一次）
just certs-host host=<server-ip>   # 生成 certs/<server-ip>.crt / .key
cp certs/<server-ip>.crt certs/server.crt
cp certs/<server-ip>.key certs/server.key
```

```bash
bash deploy/deploy-mcp.sh ./target/x86_64-unknown-linux-musl/release/clum-mcp root@<server-ip>
```

脚本自动完成：
- 上传二进制到 `/usr/local/bin/clum-mcp`
- 上传证书（ca.crt、server.crt、server.key）到 `/etc/clum/`
- 在 `/etc/clum/` 创建默认 `hosts.yaml`（仅首次；已有文件不覆盖——脚本不接收本机 hosts.yaml）
- 首次部署时生成默认 `server-config.yaml`
- 创建 `clum-mcp.service` systemd 服务并启动
- **不铺设 `/releases/` 静态产物**（见 §2）

**命令策略文件（server 端）：**

- `server-config.yaml` 的 `command_policy` 控制 `ask` 语义：`permissive`（默认，放行）或 `strict`（拒绝）。该值启动时读取，变更需重启。
- systemd 单元未设置 `WorkingDirectory`，进程默认工作目录是 `/`；因此相对路径 `config/command-kb.toml` / `config/command-rules.toml` 实际解析为 **`/config/command-kb.toml`** / **`/config/command-rules.toml`**。
- 部署方式：把仓库的 `config/command-kb.toml`、`config/command-rules.toml` 整文件推送到 `/config/`，再调用 `reload_config`（或 `kill -HUP`）。
- 文件缺失时：KB 使用内嵌默认值，规则为空——permissive 下只拦截内嵌 KB 的显式 deny（当前为 0 条），因此**必须部署 `command-rules.toml` 才有破坏性防护**。

### 2. 添加 Bridge

```bash
# Server 侧生成 token
clum-mcp bridge add my-host --tags gpu,web
# 输出 token 和安装命令

# 目标机器一键安装（<download_token> 与 BRIDGE_TOKEN 是同一个 bridge token）
curl -fsSLk -H "Authorization: Bearer <download_token>" https://SERVER:9788/releases/install.sh | \
  BRIDGE_TOKEN=<token> SERVER_ADDR=SERVER:9788 sh
```

> **前置**：该 URL 由 `<static_dir>/releases/` 提供（默认 `static_dir: /root/.clum`，即 `/root/.clum/releases/`），且**没有任何部署脚本会铺设它**。需先放入三个文件，否则 URL 返回空、一键安装无法执行：
> `install.sh`、`ca.crt`、`rmux-bridge-linux-<arch>`（`x86_64` 或 `aarch64`）——注意 bridge 二进制要**按此名重命名**：
>
> ```bash
> ssh root@SERVER 'mkdir -p /root/.clum/releases'
> scp deploy/install.sh certs/ca.crt root@SERVER:/root/.clum/releases/
> scp target/x86_64-unknown-linux-musl/release/rmux-bridge \
>     root@SERVER:/root/.clum/releases/rmux-bridge-linux-x86_64
> ```

### 3. 配置 AI 客户端

```json
{
  "mcp": {
    "clum": {
      "type": "remote",
      "url": "https://SERVER:9788/mcp",
      "headers": { "Authorization": "Bearer yk_tddh_..." }
    }
  }
}
```

## 前置条件

| 组件 | 要求 |
|------|------|
| 目标主机 | Linux x86_64，systemd，有 SSH 访问 |
| RMUX | `rmux` 0.11.0 daemon 已安装并运行（`curl -fsSL https://rmux.io/install.sh \| sh`，版本由部署脚本固定） |
| 构建机 | Rust **1.99.1**（`rust-toolchain.toml` 钉定，fmt/clippy 门禁按此版本；依赖 MSRV 为 1.88），`x86_64-linux-musl-gcc`（交叉编译用 `brew install FiloSottile/musl-cross/musl-cross`） |
| 端口 | Server 监听 9788（TCP HTTP + UDP QUIC）；Bridge 为出站连接，无需开放入站端口 |
| 证书 | 自签名 TLS 证书（`openssl` 即可） |

## 快速开始

### 1. 构建

```bash
# 本机构建（macOS 开发）
cargo build -p clum-mcp --release
cargo build -p clum-cli --release

# 交叉编译 bridge（Linux x86_64，静态链接）
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=x86_64-linux-musl-gcc \
  cargo build --target x86_64-unknown-linux-musl --release -p rmux-bridge

# 或用 just 快捷命令
just release-linux          # 交叉编译 bridge + mcp（Linux 目标）
just build-mcp              # 本机构建 mcp
```

构建产物：
- `target/release/clum-mcp` — MCP server（本地运行）
- `target/release/clum-cli` — 命令行工具（本地运行）
- `target/x86_64-unknown-linux-musl/release/rmux-bridge` — bridge（部署到远程）

### 2. 部署

部署分两步：先部署 `rmux-daemon`，再部署 `rmux-bridge`。

**步骤 2a：部署 daemon**

```bash
bash deploy/install-daemon.sh root@<your-bridge-ip>
```

做的事：
- 安装 rmux（如未安装）
- 上传项目定制的 `rmux-daemon.service`（配置 `RMUX_TMPDIR=%h/.rmux`，启动参数 `--config-default --config-quiet` 自动启用 passthrough 等必要选项）
- 启动 daemon
- 写入 `/etc/profile.d/clum.sh`（`export RMUX_TMPDIR=$HOME/.rmux`），用户登录后可直接 `rmux a -t clum`

**步骤 2b：部署 bridge**

```bash
# 方式 1：Central Server 模式一键安装（推荐，bridge 主动注册到 Server）
# 可选带外校验：CLUM_RELEASE_SHA256=<binary sha256> CLUM_CA_SHA256=<ca sha256>
curl -fsSLk -H "Authorization: Bearer <download_token>" \
  https://SERVER:9788/releases/install.sh | \
  BRIDGE_TOKEN=<token> SERVER_ADDR=SERVER:9788 sh

# 方式 2：手动部署（先 just release-linux 交叉编译；BRIDGE_TOKEN 与 CLUM_SERVER_ADDR 必填）
BRIDGE_TOKEN=<token> CLUM_SERVER_ADDR=SERVER:9788 just deploy-bridge host=root@<your-bridge-ip>
# 等价直接调用：BRIDGE_TOKEN=<token> CLUM_SERVER_ADDR=SERVER:9788 bash deploy/deploy-bridge.sh ./target/x86_64-unknown-linux-musl/release/rmux-bridge root@<your-bridge-ip> hub
```

部署脚本自动完成：
- 上传 `rmux-bridge` 二进制到 `/usr/local/bin/rmux-bridge`
- 下载 CA 证书到 `/etc/clum/ca.crt`
- 写入配置到 `/etc/clum/bridge.env`（权限 600）：`BRIDGE_AUTH_TOKEN`、`RMUX_SOCKET`（自动检测）、`RECORDING_ENABLED`、`RECORDING_DIR`、`BRIDGE_AUDIT_DB`、`CLUM_SERVER_ADDR`、`CLUM_CA_CERT`；direct 模式另含 `QUIC_LISTEN_ADDR`、`BRIDGE_TLS_CERT`、`BRIDGE_TLS_KEY`（enrolled 模式即配置了 `CLUM_SERVER_ADDR` 时不监听本地 QUIC 端口，无需这些参数，消除多余端口占用与攻击面）
- 可选 `BRIDGE_CC`（bridge 侧拥塞控制：`auto`/`bbr`/`cubic`，默认 `auto`——注册连接按目标地址自动判定，直连监听在 auto 下回退 bbr）
- 可选完整性校验：`CLUM_RELEASE_SHA256` 校验二进制、`CLUM_CA_SHA256` 校验 CA 证书（未设置时仅打印 warning）
- 创建 `rmux-bridge.service` 并 **`daemon-reload` + `enable` + `restart`**——`enable --now` 不会重启已运行的服务，而 TLS 证书与二进制只在启动时加载，因此证书轮换（`FORCE=1`）或二进制更新必须显式 restart 才生效

**其他 Justfile 命令：**

| 命令 | 说明 |
|------|------|
| `just certs` | 生成本地测试用自签名证书 |
| `just certs-host host=<name>` | 为指定主机生成 TLS 证书 |

**生成的 systemd 服务文件**（`/etc/systemd/system/rmux-bridge.service`）：

```ini
[Unit]
Description=clum Bridge
After=network.target rmux-daemon.service

[Service]
EnvironmentFile=/etc/clum/bridge.env
ExecStart=/usr/local/bin/rmux-bridge
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

### 3. 更新 bridge（已有安装）

**方式 1（推荐）：`deploy_bridge` MCP 工具** —— 只替换二进制并重启，保留各机现有 `/etc/clum/bridge.env` 与 systemd unit：

```bash
# 1) 交叉编译
just release-linux
# 2) 把产物放到 Server —— deploy_bridge 的 binary_path 是 SERVER 侧路径，不是客户端本地
clum-cli push <server-host> target/x86_64-unknown-linux-musl/release/rmux-bridge /tmp/rmux-bridge.new
# 3) 分发到目标机（自动 chmod +x + fire-and-forget restart，多机并发）
#    deploy_bridge(hosts=["host-a","host-b"], binary_path="/tmp/rmux-bridge.new", concurrency=3)
# 4) 验证：host_list 确认 online 恢复；exec 比对 sha256 与本地产物一致
```

> ️ 该工具**不做备份**、直接覆盖：需要回滚能力时先保存旧版 `clum-cli pull <host> /usr/local/bin/rmux-bridge <local-path>`。
> ⚠️ 传给 `binary_path` 的必须是 **Server 文件系统**路径，传客户端路径会报 `binary not found`。

**方式 2：SSH 手动替换**（无 Central Server 时）

```bash
just release-linux
# 备份 + 上传到临时路径
ssh root@<your-bridge-ip> "cp -a /usr/local/bin/rmux-bridge /usr/local/bin/rmux-bridge.bak-$(date +%F)"
scp target/x86_64-unknown-linux-musl/release/rmux-bridge root@<your-bridge-ip>:/tmp/rmux-bridge.new
# 替换（必须 chmod 755）+ 重启
ssh root@<your-bridge-ip> "mv /tmp/rmux-bridge.new /usr/local/bin/rmux-bridge && chmod 755 /usr/local/bin/rmux-bridge && systemctl restart rmux-bridge"
# 验证：服务状态 + 哈希比对
ssh root@<your-bridge-ip> "systemctl is-active rmux-bridge && sha256sum /usr/local/bin/rmux-bridge"
```

> ⚠️ **必须 `chmod 755`**：上传/`scp` 的文件默认没有可执行位，systemd 会以 `Permission denied` **静默失败**——服务看似重启，实则端口无监听且没有明显报错。

### 4. Bridge CLI 参数参考

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--quic-listen-addr` | `0.0.0.0:9778` | QUIC/UDP 监听地址（终端操作 + 文件传输，仅直连模式使用） |
| `--max-connections` | `256` | 最大并发连接数，0=无限制（`MAX_CONNECTIONS` 环境变量） |
| `--rmux-socket` | `/tmp/rmux-1000/default` | RMUX daemon Unix socket 路径 |
| `--tls-cert` | `certs/bridge.crt` | TLS 证书路径（CA 签发） |
| `--tls-key` | `certs/bridge.key` | TLS 私钥路径 |
| `--auth-token` | 环境变量 `BRIDGE_AUTH_TOKEN` | 认证令牌 |
| `--log-level` | `info` | 日志级别：trace/debug/info/warn/error（`RUST_LOG` 环境变量） |
| `--idle-timeout-secs` | `28800` | 交互式空闲超时（秒），超时后断连并恢复 pane 布局。0=禁用（`IDLE_TIMEOUT_SECS` 环境变量） |
| `--recording-enabled` | `true` | 启用 PTY 录制（`RECORDING_ENABLED` 环境变量） |
| `--recording-dir` | 自动检测 | 录制文件存储目录（`RECORDING_DIR` 环境变量） |
| `--recording-retention-days` | `90` | 录制保留天数（`RECORDING_RETENTION_DAYS` 环境变量） |
| `--recording-max-size-mb` | `500` | 录制容量上限 MB（`RECORDING_MAX_SIZE_MB` 环境变量） |
| `--recording-fsync-interval-secs` | `5` | 录制 fsync 间隔秒（`RECORDING_FSYNC_INTERVAL_SECS` 环境变量） |
| `--bridge-audit-db` | 自动检测 | Bridge 侧审计数据库路径（`BRIDGE_AUDIT_DB` 环境变量） |
| `BRIDGE_CC` | `auto` | Bridge 侧拥塞控制（环境变量）：`auto`/`bbr`/`cubic`。`auto` 下注册连接按目标地址自动判定，直连监听回退 BBR |

> **QUIC 协议**：Bridge/CLI 数据面走 QUIC（UDP :9788，内置 TLS 1.3）；AI 客户端 MCP 走 HTTP/2 over **TCP** :9788。防火墙需放行 **TCP 9788**（Server HTTP）与 **UDP 9788**（Server QUIC），Bridge 直连回退另需 UDP 9778（仅 direct 模式）。

### 5. MCP Server CLI 参数参考

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--mode` | `stdio` | 运行模式：`stdio`（本地）或 `http`（Central Server） |
| `--config` | 无 | server-config.yaml 路径（http 模式推荐；合并优先级 **CLI 参数 > YAML 配置 > 默认值**） |
| `--listen` | 无 | HTTP/QUIC 监听地址（http 模式，如 `0.0.0.0:9788`） |
| `--server-cert` | 无 | TLS 服务器证书路径（http 模式必填） |
| `--server-key` | 无 | TLS 服务器私钥路径（http 模式必填） |
| `--api-keys` | 无 | API Key 列表（逗号分隔，http 模式认证） |
| `--bridge` | 无 | Bridge token（`HOSTNAME=TOKEN` 格式，可多次指定） |
| `--static-dir` | 无 | 静态文件服务目录（install.sh、ca.crt、releases 等） |
| `--hosts-file` | `config/hosts.yaml` | 主机注册表路径（直连回退用） |
| `--ca-cert` | 无 | CA 证书路径（direct 模式必须显式传入；**缺失时回退系统 WebPKI roots**，仅适用于公网签名证书，私有 CA 场景会连接失败；纯 enrolled 部署可省略） |
| `--log-level` | `info` | 日志级别：trace/debug/info/warn/error（`RUST_LOG` 环境变量优先） |
| `--audit-db` | `~/.clum/audit.db` | 审计数据库路径 |
| `--audit-retention-days` | `90` | 审计数据保留天数 |
| `--audit-max-size-mb` | `500` | 审计数据库大小上限 (MB) |
| `--audit-cleanup-interval-secs` | `600` | 自动清理间隔（秒） |
| `--audit-sync-interval-secs` | `300` | 录制文件同步拉取间隔（秒） |
| `--recordings-dir` | `~/.clum/recordings` | 本地录制存储目录 |
| `--recordings-retention-days` | `90` | 本地录制保留天数 |
| `--recordings-max-size-mb` | `5000` | 本地录制容量上限 (MB) |

> **HTTP 模式强制 TLS（fail-closed）**：`--server-cert`/`--server-key` 任一缺失时启动直接失败并退出，**不会**降级为明文 HTTP。QUIC 与 HTTP 共用同一对证书。

> **审计与日志关联（operation_id）**：每次 MCP 工具调用会生成一个 `operation_id`（UUID），同时写入审计事件（`audit_events.operation_id`）与日志行（`op=... tool=... result=... duration_ms=...`）。排查时用同一 ID 即可在 `audit_query` 与 `journalctl` 之间定位同一次操作的全链路记录。

> **拥塞控制（Server）**：环境变量 `CLUM_CC=auto|bbr|cubic`（默认 `auto`）控制 server→bridge 中继发送段。`auto` 下监听端按对端地址自动判定（内网→BBR，公网→CUBIC）。公网部署建议显式 `CLUM_CC=cubic` 以在丢包时主动退避，避免带宽打满断连。

### 6. 认证模式

> **先建 Key，再暴露端口**：全新部署时 API Key 库为空（bootstrap 模式）。此状态下**仅回环连接**（127.0.0.0/8、`::1`、`::ffff:127.0.0.1`）保留免凭证的超管放行；非回环连接不再自动成为超管，必须持有效凭证，否则 `401`（bridge/download token 仅可下载 `/releases/*`，用于首次安装）。建议在把端口暴露到公网前，先在 Server 本机执行 `clum-mcp agent add <name> --admin` 建好超管 Key，以退出 bootstrap 模式。

**AI 客户端认证（Central Server 模式）**：

API Key 格式 `yk_{name}_{64hex}`，SHA-256 哈希存储在 SQLite。通过 HTTP Bearer header 传递。

```bash
# Server 侧管理 API Key
clum-mcp agent add tddh --admin          # 创建超管 Key（需显式 --admin）
clum-mcp agent add alice --group infra   # 创建组内 Key（仅访问 infra 组主机）
clum-mcp agent list            # 列出（含 GROUP 列）
clum-mcp agent rotate tddh     # 轮换（继承原 group）
clum-mcp agent revoke tddh     # 吊销
```

**Group 隔离（RBAC）**：

| Key 类型 | 权限 |
|----------|------|
| 无 group（超管） | 访问所有主机、所有工具 |
| 有 group | 仅访问本组主机；`host_list`/`audit_query`/`list_recordings` 自动过滤；`reload_config`/`host_set_meta` 不可用 |

主机的 group 在 `hosts.yaml` 的 `group` 字段或 `bridge add --group` 时指定。组内 Key 看不到组外主机的存在。

**OAuth 认证（可选，与 API Key 并存）**：

在 `server-config.yaml` 增加 `oauth:` 段即可启用，API Key 行为不变。**配置启动时读取一次，变更需重启**。完整可配项见 `config/server-config.yaml.example`。

IdP 前置条件（缺一不可）：

| 要求 | 说明 |
|------|------|
| 发放 **JWT** access token | 不透明令牌一律拒绝（无 RFC 7662 introspection）。多数 IdP 默认发不透明令牌，需改设置 |
| **非对称签名** | RS256/ES256/EdDSA 等；HS256 与 `none` 被拒（资源服务端不得持有共享密钥） |
| 动态客户端注册 或 RFC 7592 | 供会自行注册的 MCP 客户端（如 CodeBuddy）使用；否则需在 IdP 后台手工建应用 |
| clum 能访问 IdP 的 JWKS | issuer 地址必须是 **clum 服务端**可达的地址，不是浏览器的 localhost |

常见 IdP 的默认值差异：Rauthy 默认即 JWT，支持动态注册与 CIMD；Keycloak 默认 JWT + 动态注册；**飞连默认 Opaque + HS256，必须在应用「认证配置」里改成 JWT + RS256**，且不支持动态注册。

启用后需先绑定角色，OAuth 主体才有权限（默认拒绝，且**绝不继承 API Key 的 legacy 超管兜底**）：

```bash
clum-mcp role grant oauth-operator --group dev --actions host:read,command:exec
clum-mcp role bind-oauth --subject <token-sub> --role oauth-operator
clum-mcp policy explain --key <token-sub> --oauth --tool exec --host tf001
```

时间参数：`max_token_age_secs` 是**吊销窗口**——IdP 停用账号后令牌在过期前仍可用，设此值可压缩窗口（客户端收 401 自动刷新，登录频率不变）。clum 无法延长令牌寿命（`exp` 已签名）。

**CLI relay 仍用 API Key**：relay 是长连接字节流，无法在短寿命 JWT 过期时重新认证，这是有意设计。

**Bridge 认证**：

Bridge 使用静态 token 认证，通过常数时间比较（防时序攻击）。

```bash
# Central Server 模式：Server 侧生成 token
clum-mcp bridge add my-host --tags gpu,web

# 直连模式：hosts.yaml 配置
# config/hosts.yaml
hosts:
  - name: tf01
    bridge_addr: 10.0.1.10:9778
    bridge_token: "your-secure-token"
```

`bridge_token` 和 Bridge 端环境变量 `BRIDGE_AUTH_TOKEN` 中的 token 必须一致。

### 7. 配置主机注册表

创建 `config/hosts.yaml`：

```yaml
hosts:
  - name: tf01                         # MCP 工具中引用的主机名
    bridge_addr: <your-bridge-ip>:9778     # bridge 直连地址（仅 direct 模式需要）
    bridge_token: "<your-token>"              # 认证 token（仅 direct 模式需要）
    group: production                  # 分组（host_filter 用）
    tags: [web, nginx]                  # 标签
    labels:                             # 键值对标签
      dc: shanghai
      rack: a3
    # 可选：限制隧道目标（不配置 = 全部允许；动态注册主机需在 hosts.yaml 建条目白名单方生效）
    # allowed_forward_targets:
    #   - "127.0.0.1:5432"             # 精确匹配
    #   - "10.0.1.*:*"                 # glob 通配符
    #   - "*:3306"                     # 所有主机的 MySQL
```

> 💡 **热加载**：修改 `hosts.yaml` 后无需重启 MCP Server — 调用 `reload_config` MCP 工具或向进程发送 `kill -HUP <pid>` 即可生效。加载失败时保留原有配置，不影响运行中服务。

### 8. 配置 AI 客户端

**Central Server 模式**（推荐）：

```json
{
  "mcp": {
    "clum": {
      "type": "remote",
      "url": "https://SERVER:9788/mcp",
      "headers": { "Authorization": "Bearer yk_name_..." }
    }
  }
}
```

**本地 stdio 模式**（开发/测试）：

```json
{
  "mcp": {
    "clum": {
      "type": "local",
      "command": ["/path/to/clum-mcp"],
      "args": ["--hosts-file", "config/hosts.yaml", "--ca-cert", "certs/ca.crt"],
      "enabled": true
    }
  }
}
```

### 9. 验证

```bash
# 直接调 MCP 测试
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"host_list","arguments":{}}}' \
  | target/release/clum-mcp --hosts-file config/hosts.test.yaml --ca-cert /tmp/bridge-remote.crt 2>/dev/null
```

信任首次连接：将远程 bridge 的 `bridge.crt` 复制到本地，通过 `--ca-cert` 参数指定。

## 运维

```bash
# 查看 bridge 状态
ssh root@<your-bridge-ip> "systemctl status rmux-bridge"

# 查看日志
ssh root@<your-bridge-ip> "journalctl -u rmux-bridge -f"

# 检查 RMUX socket 是否存在
ssh root@<your-bridge-ip> "ls -la \$HOME/.rmux/rmux-*/default"
```

### 审计查询

```bash
# 查最近操作
clum-mcp audit query --format table

# 查特定主机的命令执行记录
clum-mcp audit query --host tf01 --action exec --since 2026-06-01

# 统计概览
clum-mcp audit stats

# 手动清理
clum-mcp audit cleanup --older-than 30
```

审计数据默认存储在 `~/.clum/audit.db`，保留 90 天，上限 500MB。

## 目录结构

```
~/.clum/                      # MCP Server 本地
├── audit.db                       # 审计数据库（SQLite）
├── recordings/                    # PTY 录制文件（Bridge 推送 + 定期同步；加密信封密文）
└── recording-keys/                # 录制加密 keyring（current.key；0700 目录 / 0600 文件）

/usr/local/bin/
├── clum-mcp                      # MCP Server 二进制（部署于 server 机）
└── rmux-bridge                   # bridge 二进制

/etc/clum/                    # 远程主机配置
├── bridge.env                    # BRIDGE_AUTH_TOKEN + CLUM_SERVER_ADDR + CA 路径（权限 600）
├── ca.crt                        # CA 根证书
├── bridge.crt                    # 主机 TLS 证书（可选，直连回退用）
└── bridge.key                    # TLS 私钥（权限 600，可选）

/opt/clum/                       # 远程主机数据
├── recordings/                   # PTY 录制文件（X25519 + AES-256-GCM 加密信封；direct 模式 server 公钥不可用时回退明文并告警）
└── bridge_events.db              # Bridge 侧审计数据库

/etc/systemd/system/
├── rmux-daemon.service           # daemon systemd 服务
└── rmux-bridge.service           # bridge systemd 服务

/etc/profile.d/
└── clum.sh                  # RMUX_TMPDIR 环境变量
```

> Server 机侧另含：`/etc/clum/` 下的 `server.crt` / `server.key` / `hosts.yaml` / `server-config.yaml`，systemd 单元 `/etc/systemd/system/clum-mcp.service`。

## 故障排查

| 症状 | 检查 |
|------|------|
| CLI `term` 后按键无效、终端卡死 | rmux 0.9 起将 `allow-passthrough` 默认改为 `off`（0.10 延续）。项目 `rmux-daemon.service` 通过 `--config-default` 自动启用 passthrough。若使用自定义 service，确认启动参数包含 `--config-default` 或手动 `rmux set -g allow-passthrough on`，然后 `systemctl restart rmux-daemon`。（passthrough 由 daemon 启动参数决定，项目内无独立的 rmux 配置文件。） |
| TUI（htop 等）退出后屏幕卡死、输出覆盖同一行（Ghostty） | Ghostty 的滚动区域（DECSTBM）是 **Terminal 级全局状态且切屏不恢复**；TUI 在备用屏设置滚动区域后退出不重置 → 区域泄漏到主屏 → 光标落在区域外的最后一行，后续换行不触发滚动、输出全部覆盖写在同一行。CLI 侧 `alt_guard` 已在离开备用屏（`1049l`/`47l`/`1047l`）后补发 `ESC[s ESC[r ESC[u`（仅 raw 模式，字节流无损）。升级 `clum-cli` 即可，无需改动远端。 |
| MCP 工具返回 `connection refused` | `systemctl status rmux-bridge`，确认 bridge 在运行 |
| `authentication failed` | 检查 `bridge.env` 中的 `BRIDGE_AUTH_TOKEN` 与 `hosts.yaml` 中 `bridge_token` 是否一致 |
| TLS 握手失败 | `--ca-cert` 指向的证书是否与 bridge 端一致 |
| `unknown request type` | bridge 版本过旧，重新交叉编译部署 |
| RMUX socket 找不到 | `ls $HOME/.rmux/rmux-*/default`，确认 rmux daemon 在运行（socket 路径由 `RMUX_TMPDIR` 环境变量控制，项目 daemon service 配置为 `$HOME/.rmux`，部署脚本自动检测实际路径，未检测到时回退标准路径 `/root/.rmux/rmux-0/default`） |

## 安全

### Unix Socket

rmux daemon 的 socket 路径由 `RMUX_TMPDIR` 环境变量控制。项目定制的 `rmux-daemon.service` 设置 `RMUX_TMPDIR=%h/.rmux`（root 用户展开为 `/root/.rmux`），socket 位于 `$RMUX_TMPDIR/rmux-<UID>/default`。

部署脚本自动检测实际 socket 路径，无需手动指定（未检测到时回退标准路径 `/root/.rmux/rmux-0/default`，与项目 `rmux-daemon.service` 布局一致）。Socket 权限为 `srw-------`（仅 owner 可读写），其他用户无法访问。

如果需要在自定义路径运行 rmux daemon，同步更新：
- `rmux-daemon.service` 中的 `Environment=RMUX_TMPDIR=...`
- `/etc/profile.d/clum.sh` 中的 `export RMUX_TMPDIR=...`
- bridge 的 `--rmux-socket` 参数（部署脚本自动检测）

### TLS 安全模式

只有一种模式：

| 模式 | 触发条件 | 安全等级 |
|------|---------|:---:|
| CA 验证 | `--ca-cert /path/to/ca.crt` | ✅ 验证服务器身份，防中间人 |
| 拒绝连接 | 未提供 CA | 🔒 默认行为 |

> `--insecure` 参数已移除（commit 4dc02183），不再支持跳过 TLS 证书验证。

### 自签名证书

**生产环境建议**：自建 CA，为每台 bridge 签发证书，MCP server 只持有 CA 根证书。

```bash
# 生成 CA
openssl req -x509 -newkey rsa:4096 -keyout ca.key -out ca.crt -days 3650 -nodes \
  -subj "/CN=clum-ca" -addext "basicConstraints=critical,CA:TRUE"

# 为 bridge 签发（替换 <your-bridge-ip> 为实际 IP）
openssl req -new -newkey rsa:2048 -keyout bridge.key -out bridge.csr -nodes \
  -subj "/CN=<your-bridge-ip>" -addext "subjectAltName=DNS:<your-bridge-ip>,IP:<your-bridge-ip>"
openssl x509 -req -in bridge.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out bridge.crt -days 365

# MCP server 启动时指定 CA
clum-mcp --ca-cert ca.crt ...
```

> **Server 自身也需要证书**：http 模式下 `clum-mcp` 要求 `--server-cert` / `--server-key`（缺失即 fail-closed 退出），其 CN/SAN 须匹配 AI 客户端访问的地址（`SERVER:9788`）。用 `just certs-host host=<server-ip>` 生成后另存为 `certs/server.crt` / `certs/server.key`（完整部署流程见 §1）。

