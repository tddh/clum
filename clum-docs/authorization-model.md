# clum 权限模型完整方案

> 状态：**P0/P1/P2 已实施（2026-10-20）**；P3 为提案。
> 本方案描述现状、目标模型与后续路线。
> 关系：`clum-docs/authorization-design.md` 是最初的设计与 P0 实施记录；本文是
> 结合项目理念与架构的**完整方案**，后续以本文为准。
> 原则：默认拒绝；能力先于命令解析；审批不能提权；所有决策可审计。

---

## 1. 现状与问题

### 1.1 已落地（P0）

| 能力 | 位置 |
|---|---|
| principal / role / grant / binding 四表，策略与审计同库 | `crates/clum-mcp/src/policy.rs` |
| 68 工具 → capability 映射，守卫测试 | `crates/clum-mcp/src/capability.rs` |
| capability + 资源选择器判定，先于命令规则引擎 | `tools/mod.rs::authorize` |
| legacy 迁移（`legacy-superadmin` / `legacy-group:*`），旧 key 行为不变 | `policy.rs::migrate_legacy` |
| 策略热加载（revision + ≤1s 节流），失败保留旧快照 | `policy.rs` |
| `role list/grant/bind/unbind`、`policy explain` | `policy_cli.rs` |
| CLI relay 按 purpose 判定 capability（term/forward/push/pull/list） | `quic_server.rs` |
| `require_approval` 升级为 `ask`（审批关闭时 permissive 放行 / strict 拒绝；开启时走弹窗） | `tools/mod.rs::escalate_to_ask` |
| 策略变更写入审计哈希链 | `policy_cli.rs` |
| **form 弹窗审批（A1，2026-12-28）**：`approval.enabled=true` 时 ask → MCP form elicitation（MRTR），Submit 才执行 | `approval.rs` + `http_server.rs`，见 §9 与 INVARIANTS §14 |
| HTTP `/recordings` 接入 `recording:read` + selector | `http_server.rs` 认证中间件 |
| 无 host 工具按 role selector 过滤 | `tools/mod.rs::allowed_host_names` |
| `command:read` 只读执行（白名单、默认拒绝） | `capability.rs` + `tools/mod.rs` + `clum-command-kb` |

### 1.2 仍缺 / 已知边界

| 缺口 | 影响 | 归属 |
|---|---|---|
| 策略写仍为 server 本机 CLI | CLI 不在 MCP 请求内，不经过命令规则引擎；信任边界是 shell 访问权 | 设计约束 |
| 命令分类依赖 KB 准确性 | `command:read` 只放行显式白名单，误判方向为拒绝 | 持续维护 |
| 审计写失败不阻断操作 | 审计不是强制门；但失败**已不再静默**：结果带 `audit_warning`、`audit stats` 出计数。授权判定早于审计，不受影响 | 有意取舍，见 §13 |
| 审批依赖客户端 form 能力 | `approval.enabled=true` 时 ask 走弹窗；客户端未声明 form elicitation → fail-closed 拒绝（不静默放行）。审批关闭时退回 permissive 放行 / strict 拒绝 | A1，见 §9 |
| OAuth 令牌吊销窗口 | 本地验签不查吊销：IdP 停用账号后令牌在 `exp` 前仍可用。用 `oauth.max_token_age_secs` 压缩窗口 | 已知边界，见 §4.4 |
| CLI relay 不支持 OAuth | relay 是长连接字节流，无法在短寿命 JWT 过期时重新认证；继续用 API key | 有意设计 |

### 1.3 核心矛盾

clum 的 68 个工具里，`exec` / `batch_exec` 是通用外壳：同一个 capability 既能跑
`kubectl get pods`，也能跑 `rm -rf /`。capability 只能做到“工具级”，命令语义必须
交给 KB/规则。这不是实现错误，而是**工具面冻结 + 通用 exec** 的结构性结果。

---

## 2. 理念与架构约束

| 约束 | 对权限模型的含义 |
|---|---|
| **agent-first** | 日常操作由策略自动判定；只读、低风险命令不应逐条审批 |
| **人类可选介入** | 策略写由人类执行；命令执行默认自动，`approval.enabled` 开启后高风险（ask）操作经 Agent 弹窗由人确认 |
| **双通道** | MCP 工具走完整判定；CLI relay 在连接建立时按 purpose 判定；两者共享 principal/policy |
| **工具面 68 冻结** | 不新增专用工具；新能力通过 capability 表达 |
| **默认拒绝** | 无匹配 grant → `FORBIDDEN`；未知命令 → permissive 放行 / strict 拒绝；只读未标记 → 拒绝 |
| **能力先于命令解析** | 没有 `command:exec`/`command:read` 的调用不会进入规则引擎 |
| **可审计** | principal、role、grant、capability、exec mode、command policy 全部入审计链 |
| **不是堡垒机** | 不承诺命令级强隔离；强隔离靠远端账号/沙箱（见 §13） |
| **central server + QUIC + bridge + rmux** | 授权在 server 侧完成；bridge 不参与策略判定；relay 无法逐命令裁决 |

---

## 3. 总体模型

```mermaid
flowchart TD
  K["API Key"] --> P["Principal"]
  P --> B["Bindings"]
  B --> R["Role"]
  R --> G["Grant<br/>selector × actions × require_approval"]
  T["68 tools"] --> M["Capability 映射"]
  M --> C{"capability<br/>判定"}
  G --> C
  C -->|无授权| F["FORBIDDEN"]
  C -->|有授权| E["命令规则引擎<br/>normalize → KB + rules"]
  E -->|只读模式且非只读命令| RD["COMMAND_DENIED"]
  E -->|deny| D["COMMAND_DENIED"]
  E -->|ask / require_approval| A{"approval.enabled?"}
  E -->|allow| X["执行 + 审计"]
  A -->|开启| AP["form 弹窗<br/>Submit→执行 / Decline→拒绝"]
  A -->|关闭·permissive| X
  A -->|关闭·strict| D
  AP -->|Submit| X
  AP -->|Decline/Cancel/无 form 能力| D
```

三层职责：

| 层 | 回答的问题 | 失败方向 |
|---|---|---|
| capability + selector | 这个主体能不能用这个工具、对这台主机 | 默认拒绝 |
| 命令规则 + KB | 这条命令能不能跑 | permissive：仅显式 deny 拦截；strict：未知/解析失败/ask → 拒绝 |
| 审批（A1，`approval.enabled`） | ask 是否经人确认 | 开启：弹窗 Submit 才执行，无 form 能力 fail-closed；关闭：退回 permissive/strict |

---

## 4. 主体、角色、绑定

### 4.1 主体

两种认证方式并存：**API key**（本服务签发）与 **OAuth access token**（外部 IdP 签发）。
`principals.kind` 区分二者，`principals` 表保存稳定标识：

```text
principals(id, kind='api_key', name UNIQUE, status, created_at)
```

`ApiKeyStore` 负责 API key 认证；`oauth` 模块负责 JWT 校验；`PolicyStore` 负责授权。
运行期新建、尚未 materialise 的 **API key** 走 `legacy_fallback`，行为与旧 group 规则一致。

**OAuth 主体绝不进入 `legacy_fallback`**。该兜底把「未 materialise 且无 group」视为
superadmin，这只对本服务自己签发、记录在 `api_keys` 里的 key 成立。OAuth 的 `sub` 由
IdP 命名、没有 `api_keys` 行，若落入兜底则任何能通过 IdP 认证的人都会成为超管。
因此 OAuth 主体在绑定角色前一律拒绝（`PrincipalKind::allows_legacy_fallback` 仅
`ApiKey` 为真，`check_as` / `allows_all_as` 两处都据此判定）。

授权主键固定用令牌的 `sub`（已签名、稳定）；`principal_claims` 只用于日志与审计显示，
改配置不会影响授权。绑定命令：

```bash
clum-mcp principal list                                    # 谁是谁 + 什么权限（唯一入口）
clum-mcp principal set-display --key omp-agent --display "张三（运维）"
clum-mcp role bind-oauth --subject <token-sub> --role oauth-operator
clum-mcp role bind-oauth --user alice@example.com --role oauth-operator   # 按可读名
clum-mcp role unbind-oauth --subject <token-sub> --role oauth-operator    # 撤销其权限
clum-mcp policy explain --key <token-sub> --oauth --tool exec --host tf001
```

#### 主体标识统一模型

两类凭据填**同一张表**，字段语义一致，只是来源不同：

| 字段 | OAuth | API key | 参与授权 |
|---|---|---|---|
| `name` | 令牌 `sub`（已签名、稳定） | key 名（`agent add` 时指定） | **是，唯一** |
| `kind` | `oauth` | `api_key` | 是（隔离兜底） |
| `display_name` | IdP 报来的 email/username，**自动** | 管理员填写，**手动** | 否 |

三条不变式：

1. **只有 `name` 参与授权**，其余全是展示。账号改名不会移动绑定，也不会产生第二个身份。
2. **两类标签互不覆盖**：OAuth 走 `note_display_name`（每请求以 IdP 为准，幂等）；
   管理员标签走 `set_display_name`（认证路径绝不覆盖）。给 OAuth 主体设手工标签会被
   下次登录覆盖——要标注身份请在 IdP 侧改，或直接用 `--user` 绑定。
3. **`name` 不跨 kind 复用，操作也不跨 kind 生效**：`principals.name` 全局 UNIQUE 且
   snapshot 只按 name 索引绑定。若某 IdP 用用户名作 `sub`（如 `sub: "root"`），复用该行
   会让它继承 API key 的绑定。因此**写入与判定两侧都校验 kind**：
   - 写入侧 `ensure_principal`、`insert_principal_of_kind`、`unbind_as` 冲突即报错；
   - 判定侧 `check_as` / `allows_all_as` 比对 snapshot 记录的 kind 与本次认证方式，
     不符即拒绝并 `error` 日志。**纵深防御**：写入侧无法修复早于它的历史行或手工改过的库，
     实测那种行会让 OAuth 调用方拿到超管 key 的 `command:exec`。

   撤销 OAuth 主体权限必须用 `role unbind-oauth`，`role unbind --key` 只作用于 API key。

可读名在 OAuth 主体**首次认证调用后**记录（本服务不拉取 IdP 用户目录，也不调 userinfo），
且记录发生在授权判定**之前**——被拒绝的主体同样可查，那正是需要它的时刻。
重名时报错要求用 `--subject`，绝不猜测。

> **claim 可得性依 IdP 而定**：`principal_claims` 按序取首个命中的声明。实测 Rauthy
> 即使请求 `profile` scope，access token 里也**只有 `email`**，`preferred_username`
> 与 `name` 仅存在于 userinfo 端点。clum 纯本地验签、不调 userinfo，故默认配置下
> 实际生效的是 `email`。

`principal list` 是「谁是谁 + 什么权限」的唯一入口：左连接 `api_keys` 补 GROUP/STATUS，
未 materialise 的 key 也列出并标 `(fallback)`——它们仍能通过旧兜底使用，隐去会让列表
低报实际有权者。`agent list` 保持凭据视角（前缀/轮换/最近使用），并显示 DISPLAY 列。

**审计里身份与操作分列**：`agent_name` 仍是稳定主键（哈希链输入），可读名由
`principals` join 进表格的 **WHO 列**。`detail` 只留最小认证标记
（`auth=oauth` / `auth=api_key`），不再带 `user=<label>`——`detail` 同时承载命令，
表格会截断，加标签前缀会把命令整条挤出视图（实测缺陷）。标记保留在库与
`--format json` 中，即使主体行日后被删也能判断认证方式。

> **WHO 列是「当前标签」，不是「当时标签」**：它在查询时 join `principals`，
> 所以账号改名后，历史事件也会显示新标签。取证时以 `agent_name`（链内、稳定）
> 为准；标签的历次变更本身写入哈希链，可据此还原当时的归属：
> - 管理员改标签 → `principal set-display …`（`ConfigReload`）；
> - IdP 侧改名 → `auth=oauth display-name changed from=<旧> to=<新>`，
>   **仅在实际变化时**记录一条，不会每请求刷。
>
> 两条路径都留痕，改名不会让历史归属无从追溯。

### 4.4 OAuth 认证边界

配置见 `config/server-config.yaml.example` 的 `oauth:` 段；**启动时读取一次，变更需重启**。

| 事项 | 行为 |
|---|---|
| 验证方式 | 全程进程内：JWKS 缓存验签 + `iss`/`aud`/`exp`/`nbf`/`typ`/scope。**不逐请求访问 IdP** |
| JWKS 获取 | 启动首拉；库自带每小时重读；未知 `kid` 触发重取（库限流 60s，因 `kid` 来自未验签头部）；另有 `jwks_refresh_interval_secs` 可配的自建重读 |
| 令牌寿命 | 由 IdP 决定。clum **只能更严**（`exp` 已签名），`max_token_age_secs` 按 `iat` 拒绝过老令牌 |
| 吊销窗口 | 不查吊销状态。停用账号后令牌仍可用至过期；用 `max_token_age_secs` 压缩（客户端收 401 自动刷新，登录频率不变） |
| 过期与刷新 | clum 只回 401 + RFC 6750 挑战；刷新由客户端与 IdP 完成，clum 不持有 refresh token |
| scope 与 capability | scope 是入口门槛；能否操作仍由 role/grant 判定，scope 不能替代绑定 |
| 元数据 | `/.well-known/oauth-protected-resource` 匿名可达（客户端据此发现 IdP）；仅 OAuth 启用时挂载 |
| 配置失败 | 启动失败，绝不静默退化为「只认 key」或「放行一切」 |
| `accept_static_bearer` | 仅在 OAuth **启用**时生效；关闭时恒接受 API key，避免禁用块意外锁死全部 key |
| 拒绝语义 | `insufficient_scope` 在所有路径均为 403（不降级为 401，重新登录解决不了缺 scope）；其余为 401 + 挑战 |
| `/releases/` 例外 | **任何有效凭据**均可取（含未绑定角色的 OAuth 主体）。这里只有 bridge 二进制、`install.sh`、CA 证书等 bootstrap 产物，非机密；新主机必须先能取到它们才能接入。「绑定前一律拒绝」针对的是**主机操作**（MCP 工具、`/recordings`），不含这些产物。反过来 bridge/download token **只能**访问 `/releases/*` |
| stdio 模式 | 无 HTTP 面，`oauth.enabled=true` 被忽略并在启动时告警 |
| 审计 | 认证方式写入 `detail`（`auth=oauth`），该字段已在哈希链内；不新增列以免破坏历史链。可读名走表格 WHO 列，不塞进 `detail` |

**不启用 per-tool scope**：库的 `mcp` feature 依赖 `AuthorizedToken` 扩展，静态 API key
无 scope 会被一律拒绝，或需 `static_token_bypasses_scopes` 让 key 变成全权凭证——
两者都与「API key 分角色 + OAuth 并存」冲突。工具级授权仍由 capability + selector 承担。

### 4.2 角色

| 角色 | 能力 | 说明 |
|---|---|---|
| `admin` | 全部 capability + `policy:write` | **不含** `approval:decide` |
| `operator` | 空 grant | 由管理员按 group/labels/name 授予 |
| `readonly` | 空 grant | 由管理员按资源授予读能力 |
| `legacy-superadmin` | 除 `policy:write` 外全部 | 无组旧 key |
| `legacy-group:<g>` | 同组业务能力，排除 `host:admin`/`config:reload`/`policy:write` | 有组旧 key |

多角色绑定取**并集**（allow-only）：任一 grant 匹配即允许；不存在跨角色的 deny。
命令层的 `deny` 仍然是否决。这个选择简单、可审计；需要“取交集/最严”时再引入
deny grant（当前不支持）。

### 4.3 绑定与默认拒绝

- 未 materialise 的 principal：`legacy_fallback`（兼容旧 key）。
- 已 materialise 且无绑定：**拒绝**。
- 显式 `unbind` 不会被重启迁移恢复。
- CLI `role bind` 要求 key 已由 `agent add` 创建。

---

## 5. 资源与选择器

`HostResource { name, group, labels }` 来自注册库（`bridge_store`）或 `hosts.yaml`。

```json
{"group": ["dev", "staging"]}
{"labels": {"env": "prod"}}
{"name": "tf*"}
{"all": true}
```

| 规则 | 行为 |
|---|---|
| 空 selector | 永不匹配（fail-closed） |
| `all: true` | 匹配任意主机；全局能力必须使用 |
| `group` | 主机有效 group 属于列表 |
| `labels` | 全部键值 AND |
| `name` | glob，非法模式按不匹配 |
| 无 host 上下文 | host-scoped grant 视为匹配，工具自身做结果过滤（已知残留） |
| 多主机 | 逐主机判定；任一拒绝即整体拒绝 |
| `config:reload` / `policy:write` | 无目标主机，必须 `all: true` |

`resource_type` 当前只记录语义（host/global/command/file/session/recording/audit/policy），
**判定只看 action + selector**；不要误以为 `resource_type=command` 有独立语义。

---

## 6. 能力与工具映射

### 6.1 能力清单

23 个能力（含已实施的 `command:read`）：

```text
host:read, host:admin,
session:create, session:attach, session:read, session:kill, session:write,
terminal:read, terminal:input, terminal:manage,
command:exec, command:read,
file:read, file:write,
forward:read, forward:create, forward:delete,
recording:read, audit:read,
deploy:bridge, config:reload, policy:write, usage:read
```

### 6.2 映射原则

1. 一个工具映射一个 capability；`exec` / `batch_exec` 例外（`command:exec` 或 `command:read`）。
2. 新增工具必须同步 `capability.rs`；守卫测试对比 `schema.rs`，漏映射即失败。
3. 能力字符串一旦发布不得重命名（策略行按字符串匹配）。
4. `shell_command`、`respawn_pane`、`split_pane_with`、`cmd_escape` 永远只接受
   `command:exec`——它们没有可静态判断的“只读执行”语义。
5. `send_keys` 族只接受 `terminal:input`，不属于 `command:read`。

### 6.3 只读执行（已实施）

`command:read` 已实施；完整设计见
`clum-docs/superpowers/plans/2026-10-20-command-read-capability.md`。要点：

- 只读模式只允许 `decision.read_only == true` 的命令；
- 默认拒绝，显式白名单，危险 flag/hazard 强制非只读；
- 规则 `allow` 不能提权；
- `sudo`/`doas` 前缀在 v1 视为非只读；
- 非只读命令直接 `COMMAND_DENIED`，不进入策略模式（审批不能提权）。

---

## 7. 判定管线

### 7.1 顺序

```text
1. authenticate
     API key → principal(name, group)          kind=api_key
     OAuth JWT → principal(sub), group=None    kind=oauth
     （先试 API key：本地 DB 查询无网络开销；再本地验签 JWT）
2. capability_check（默认拒绝）
     bindings → roles → grants
     selector.match(HostResource)
     tool → capability ∈ actions
     → Full / ReadOnly / FORBIDDEN
3. normalize payload
     send_keys 族统一解码（裁决 = 执行）
4. command_rule_engine（仅命令类工具）
     normalize → KB 分类 + 规则 deny/allow
     多主机取最严
5. read_only gate（仅 ReadOnly 模式）
     allow 且 read_only → 继续
     deny → 原 deny
     其余 → COMMAND_DENIED
6. require_approval 升级
     角色 grant 带 require_approval → 把 Allow 收紧为 Ask（不放宽 Deny）
7. command policy / 审批
     approval.enabled=true → Ask 走 form 弹窗（MRTR）：Submit 执行 / Decline 拒绝 /
       客户端无 form 能力 fail-closed 拒绝
     approval.enabled=false（默认）→ permissive 把 Ask 视为 Allow；strict 视为 Deny
8. execute + audit
```

### 7.2 错误码

| 场景 | error_code |
|---|---|
| 无 capability / selector 不匹配 | `FORBIDDEN` |
| 规则 deny | `COMMAND_DENIED` |
| 只读模式下的非只读命令 | `COMMAND_DENIED` |
| 规则 ask / require_approval（审批关闭·strict） | `COMMAND_DENIED` |
| ask 且客户端无 form 能力（审批开启） | `COMMAND_DENIED`（recovery_hint 指引换交互式客户端） |
| 审批 Decline/Cancel / requestState 无效/重放/指纹错配 | `COMMAND_DENIED` |
| 未知工具 | `INVALID_PARAMS`（rmcp unknown tool） |

消息必须包含 `not in your group` 或 `requires superadmin` 以保持分类器兼容
（`clum-core/error_code.rs`）。

### 7.3 多主机

- `batch_exec` / `batch_send_keys` / `batch_upload` / `batch_download`：解析 `hosts` 数组。
- capability 逐主机判定，任一失败 → 整体 `FORBIDDEN`。
- 命令规则逐主机组评估，取最严。
- 审批 scope 绑定排序去重后的主机集合。

---

## 8. 命令策略层

### 8.1 KB 三层

```text
generated.toml（safe-chains 1,586）
  ↓ 同名整条覆盖
commands.toml（人工收紧 144）
  ↓ 同名整条覆盖
config/command-kb.toml（运行时覆盖，reload_config 热加载）
```

三层合并去重后 **1,607** 条（由 `documented_entry_count_matches_builtin` 测试锁定）。

分类：`Inert/SafeRead → allow`、`SafeWrite → ask`、未知/解析失败 → `ask`。
这些 `ask` 在 **permissive** 下视为放行，在 **strict** 下视为拒绝。
危险结构（重定向、命令替换、反引号、heredoc、TTY 控制字符）同样按策略模式处理。
P2 增加 `read_only` 标记（默认 false）。

### 8.2 规则文件

`config/command-rules.toml`：

- 维度：`tool` × `program` × `argv_regex` × `host_group` × `caller_group`；
- priority 升序，首个命中即停；
- 动作：`deny` / `allow`（strict 下 `ask` 视为 `deny`）；
- 非法正则、重复 id 加载失败；
- 主机组未知：deny/ask 仍匹配（从严），组限 allow 跳过；
- 规则 `allow` 不能授予 capability，也不能把命令提升为只读。

### 8.3 KB 的定位

KB 是**分类器**，不是安全边界：

- 它减少管理员配置量，提供开箱可用性；
- 准确性上界决定只读模式的便利性，不决定强隔离；
- 未标记/未知一律拒绝（只读模式）或按策略模式处理（Full 模式）；
- 强隔离靠 §13。

---

## 9. 审批

### 9.1 form 弹窗审批（A1，2026-12-28 现行）

`approval.enabled=true`（默认 false）时，`ask` 裁决（命令规则/KB 分类或角色
`require_approval`）不再直接放行/拒绝，而是走 **MCP form elicitation + MRTR**
（2026-07-28 协议，仅 HTTP 传输）：

```text
ask 命中
  → 返回 InputRequiredResult（form 空 schema + 风险 message + requestState）
       message 含：命令原文 / 主机范围 / 触发规则 / 发起人
  → Agent UI 弹框，用户三选一：
       Submit  → 客户端带 inputResponses + requestState 重试 → 验签过门 → 执行
       Decline / Cancel → COMMAND_DENIED
  → 客户端未声明 form 能力 → fail-closed 拒绝 + 指引（换交互式客户端或找管理员）
```

安全设计（`approval.rs`）：

- **requestState**：rmcp `RequestStateCodec`（HMAC-SHA256，`request-state` feature），
  绑定 principal + tool + 调用指纹，TTL 可配（`approval.ttl_secs`，默认 300s）。
  进程级随机签名密钥，重启即全部失效——无跨重启重放。
- **一次性消费**：内存 nonce 集合（TTL×2 清理）。**指纹比对在消费之前**：错配命令
  的重试不烧掉合法批准（防 griefing 与误操作）。
- **fail-closed**：无 form 能力绝不静默放行；permissive 的 ask→allow 折叠仅在
  审批关闭时生效，开启后 ask 必达审批门。
- **审计**：审批决定（accept/decline/cancel/replay/invalid/unsupported）写入既有
  哈希链的 `detail`，不加列、不破坏历史链。

边界：

- **仅 HTTP**：stdio 无 MRTR，`approval.enabled=true` 时打 warn 并保持拒绝。
- **客户端能力差异**：弹窗能否渲染取决于客户端是否声明 form elicitation。
  不支持的客户端（含部分 Agent 的 MCP 客户端）对 ask 一律 fail-closed 拒绝，
  需换交互式客户端或由管理员调整规则/grant。
- **载体由客户端选择，服务端不实现 url**：MCP 协议另有 url（带外）elicitation，
  但 clum 只发 form，不做 url 载体——审批用哪个工具/客户端由用户决定，服务端
  不提供载体开关（form 是唯一实现的载体）。
- **重复审批缓存（`cache_ttl_secs`，默认 0 禁用）**：用户 accept 后，按
  `(principal, fingerprint)` 记入内存缓存；有效期内**同一主体、同一精确命令指纹**
  的调用免弹窗直接放行（审计 `approval=cached`）。粒度是精确指纹（tool+命令原文
  +env/cwd/shell/kill），不是命令模式——批准 `systemctl restart nginx` 只免这条，
  `restart mysql` 仍弹窗。不同主体不共享。上限 86400s，重启清空。只缓存 accept，
  decline/deny 不进缓存。
- `require_approval` 只把 `allow` 收紧为 `ask`，不能放宽 `deny`。

### 9.2 历史：旧 elicitation 与 CLI 兜底（2026-10 移除）

> 2026-10 曾移除审批运行时（`approvals` 模块、`clum-mcp approval` CLI、
> `approval_id`、server-initiated ElicitRequest）。A1 以 form + MRTR 重建，
> 机制与旧版不同：旧版是 server 主动发 ElicitRequest 并持有 pending 表，
> 新版是返回 InputRequiredResult 由客户端驱动重试，无持久 pending。

### 9.3 策略写

- `role grant/bind/unbind` 由 **server 本机人类**执行，信任边界是 shell 访问权；
- CLI 是独立进程，不在 MCP 请求内；策略写不经过命令规则引擎；
- 所有变更写入审计哈希链；
- `admin` 不用于 agent 运行时；API key 不持有策略写能力。

---

## 10. 管理面与审计

### 10.1 CLI

```bash
clum-mcp role list
clum-mcp role grant operator --group dev --actions host:read,command:exec
clum-mcp role grant ci --all --actions command:exec --require-approval
clum-mcp role revoke-grant --id <grant-id>     # 按 id 删 grant（role list 可查 id）
clum-mcp role bind --key agent-dev --role operator
clum-mcp role unbind --key agent-dev --role operator
clum-mcp policy explain --key agent-dev --tool exec --host tf001
```

约束：

- 全局能力必须 `--all`；
- `builtin:*` grant 与 legacy role 不可编辑/删除；
- **grant upsert 按集合匹配**：同一 role+selector 下，actions 集合相同（与传入顺序无关）即命中同一条并更新 require_approval，不会因顺序不同插入重复 grant；
- 策略写为 human channel（agent 不得通过 exec 自行调用）；
- `--db` 与服务端 `--audit-db` 保持一致。

### 10.2 热加载

- CLI 写库 bump `policy_meta.revision`；
- server 在工具调用/relay 连接时探测（≤1s 节流）；
- 快照解析失败保留旧快照；
- 变更写审计 `ConfigReload`。

### 10.3 审计

| 事件 | 内容 |
|---|---|
| 工具调用 | principal、tool、host、结果、duration |
| 授权拒绝 | capability、selector、host |
| 命令裁决 | rule/source、segments、hazards（脱敏摘要） |
| 审批（A1） | 决定（accept/decline/cancel/replay/invalid/unsupported）写入命令事件 `detail`，入哈希链 |
| 策略变更 | 变更命令、操作者（CLI）、时间 |
| relay | purpose、host、agent |

审计写失败**不阻断操作**（授权判定在此之前，不受影响），但**不再静默**：
`AuditDb::log` 返回成败，失败累加 `write_failures`；本次调用引发失败时结果注入
`audit_warning`（`recorded:false` + 原因 + 累计次数），`audit stats` 输出
`AUDIT WRITE FAILURES` 段。**为什么必须显式告知**：缺一条事件不构成断链，
`audit verify` 仍报 OK，只看链校验会误以为审计完好。见 §13。

---

## 11. 数据模型与迁移

```sql
principals(id, kind, name UNIQUE, status, created_at)
roles(id, name UNIQUE, builtin, created_at)
grants(id, role_id, resource_type, selector_json, actions_json, require_approval)
bindings(principal_id, role_id)
policy_meta(key, value)   -- revision
```

- 与审计同库（默认 `~/.clum/audit.db`）；
- 迁移幂等：只为不存在的 principal 建立 legacy 绑定；
- 已 materialise 的 principal 以绑定为准；
- 回滚旧二进制安全（多出的表不影响旧代码）。

---

## 12. 通道边界

| 通道 | 判定 | 已知限制 |
|---|---|---|
| MCP 工具 | 完整 capability + 命令规则 + 审批 | — |
| CLI relay `term/forward/push/pull/list` | 连接建立时按 purpose 判定；`require_approval` fail-closed | 不逐命令裁决 |
| CLI `replay` | HTTPS `/recordings` + Bearer | 走下面的 `/recordings` 判定 |
| HTTP `/recordings` | 首段 host + `recording:read` + selector | 与 MCP 判定一致 |
| stdio / bootstrap loopback | 无认证，等同 superadmin | 仅限本机/初始化 |
| 文件传输 | `file:read` / `file:write` | 大小/路径上限另有限制 |

---

## 13. 安全边界与威胁模型

### 13.1 能防什么

- 主体越权使用工具/主机；
- 跨组访问；
- 无 capability 的命令执行；
- 只读模式下的写命令（白名单内）；
- 审批被重放/跨 agent 盗用；
- 策略被普通 agent 修改（需要 server 本机 shell）。

### 13.2 不能防什么

- 静态命令解析无法覆盖脚本内部行为、交互式程序、编码/混淆；
- `command:read` 不是强隔离；`cat /etc/shadow` 等仍受目标 OS 权限约束；
- 被注入且拿到 server shell 的 admin agent 仍可执行管理 CLI；
- 审计写失败不阻断操作（会带 `audit_warning` 告知，但事件确实丢失）；
- KB 分类误判（方向应为 fail-closed）。

### 13.3 强隔离建议

| 场景 | 建议 |
|---|---|
| 真正只读 agent | 远端只读 OS 账号 + 只读挂载 + 无 sudo |
| 不可信代码执行 | 容器沙箱（bwrap/nsjail）、无网络、只读 rootfs |
| K8s | 只读 RBAC（get/list/watch） |
| Docker | 只读 socket proxy |
| 网络 | egress 策略 |

**不要把命令过滤宣传为强隔离。**

---

## 14. 测试策略

### 14.1 已有

- 68 工具映射守卫；
- legacy 等价性、默认拒绝、unbind 不恢复；
- selector（group/labels/glob/None host/空 selector）；
- 热加载失败保留旧快照；
- `require_approval` 升级（审批关闭时 permissive 放行 / strict 拒绝）；
- A1 审批：重放拒绝、错配不烧批准、无 form 能力 fail-closed、Decline/Cancel 拒绝、审计链 verify（732 测试含 18 个审批用例）；
- CLI relay purpose 映射；
- 策略 CLI 端到端（迁移/授权/拒绝/审计）；
- `command_policy` permissive/strict 转换与破坏性规则拦截；
- HTTP `/recordings` capability（现有 HTTP 测试覆盖鉴权路径）；
- 无 host 工具 role-selector 过滤（legacy 等价测试）；
- `command:read` 白名单、危险 flag、sudo、规则 allow 不提权、只读闸门。

### 14.2 待补

| 测试 | 归属 |
|---|---|
| ~~elicitation 交互式 Accept/Decline~~ | A1 已以 form + MRTR 实现并 E2E 实测（omp 交互 TUI） |
| 多角色并集/未来 deny grant | 开放 |
| 审计写失败行为 | 不阻断 + 显式告警（2026-12-27） |
| ~~URL 模式审批 + 旧审批系统对接~~ | **不做（A4 撤销）**：审批载体由客户端选择，服务端只发 form；用户自选支持的工具 |

---

## 15. 路线图

| 阶段 | 内容 | 验收 | 状态 |
|---|---|---|---|
| **P0** | 四表、legacy、68 映射、role/policy CLI、快照热加载、relay purpose | 旧 key 零变化；映射守卫通过 | ✅ 2026-10-19 |
| **P1** | elicitation（旧版，2026-10 移除）；HTTP `/recordings` capability；无 host 工具按 role selector 过滤 | `/recordings` 与 MCP 判定一致 | ✅ 2026-10-20 |
| **P2** | `command:read` 只读执行（白名单、默认拒绝、sudo 非只读） | 只读矩阵通过；Full 行为不变 | ✅ 2026-10-20 |
| **A1** | form 弹窗审批（MRTR）：ask → Agent 弹框，Submit 才执行；默认关闭 | 三动作 E2E 通过；无 form 能力 fail-closed；审计链 verify | ✅ 2026-12-28 |
| **P3** | 强隔离落地建议、deny grant/策略版本、审计 fail-closed | 视部署需求 | 提案 |
| ~~**A4**~~ | ~~URL 模式审批 + 旧审批系统对接~~ | — | **不做**：载体由客户端决定，服务端不实现 url，用户自选工具 |
| **A5** | tree-sitter-bash AST 危险结构检测（替换手写词法） | fd 复制/here-string 不误伤；引号/路径绕过被识破；ERROR fail-closed | ✅ 2026-12-28 |

P2 子计划：`clum-docs/superpowers/plans/2026-10-20-command-read-capability.md`。

---

## 16. 开放问题

| 问题 | 当前决策 | 重审时机 |
|---|---|---|
| 多角色取并集还是最严 | 并集（allow-only） | 需要跨角色 deny 时 |
| 无 host 工具如何按 role selector 过滤 | 已按 role selector 并集过滤 | 出现跨角色 deny 时 |
| 规则层是否允许 `read_only = true` | 暂不允许 | 白名单维护成本过高时 |
| `sudo` 是否永远非只读 | 是（v1） | 有明确受控 sudo 策略时 |
| 策略写如何获得人类确认 | server 本机 shell + 审计 | CLI 接入 MCP 会话时 |
| 审计写失败是否阻断 | 否；失败已可见（`audit_warning` + `audit stats` 计数） | 合规要求提升时评估 fail-closed |
| 策略版本/回滚 | 不做（保留审计） | 多管理员并发编辑时 |

---

## 17. 已确认决策（沿用）

1. form elicitation（A1）是 agent 侧唯一审批通道；无 server CLI 兜底审批，策略写由 server 本机 shell 访问权约束。
2. 不需要 server TTY 二次确认；审批决定权在客户端用户（Submit/Decline），Agent 不得替用户决定或伪造重试凭证。
3. 策略与审计同库（`audit.db`）。
4. CLI relay 按 purpose 纳入 capability；relay 内不逐命令裁决。
