# Changelog

## [Unreleased]

### Fixed
- **显式 allow 规则被危险结构升格盖回 ask**：hazard 升格发生在规则匹配之后，即使命中 `action=allow` 的命令规则，命令带 `$(...)`/写文件重定向仍被抬回 ask——按主机组的兜底 allow（如「非 prod 默认放行不弹窗」）被命令结构层否决，主机级放行意图失效。现 `evaluate.rs` 对显式 allow 规则豁免 hazard 升格（`explicit_allow`）：管理员明确放行优先于结构启发式。`deny`/`ask` 规则与 KB 分类不受豁免，破坏性 deny 护栏（priority 更高）仍先拦。新增守护测试（兜底 allow 覆盖 KB-ask 命令/hazard 不盖回/deny 护栏仍拦/prod 与组未知不豁免）。
- **安全重定向目标误伤**：`> /dev/null`、`2>/dev/null`、`> /dev/stdout`/`stderr`（含 `/dev/fd/1`/`2`、引号包裹）写黑洞/标准流，无真实文件副作用，此前被 AST 按「命名文件」一律标 Redirection 强制升 ask，日常只读命令（`kubectl get ... 2>/dev/null`）被误拦。现静态字面量安全目标豁免；动态目标（`> $VAR`/`> $(...)`/通配/拼接）与形似目标（`/dev/nullx`）仍标，fail-closed。新增静态/动态目标矩阵测试。
- **选项插在子命令前导致白名单失效**：KB 子命令匹配按 args 原始前缀，`ip -d link show`、`kubectl --kubeconfig=x get pods` 因选项在前匹配落空 → 落默认 ask。现按**位置词**匹配（跳过 `-` 开头的选项 token，`--` 之后全是操作数）；**带值选项是程序知识**，由条目新增 `value_flags` 字段声明（ip 的 `-netns`/`-n`、kubectl 的 `--kubeconfig`/`--context`/`--namespace` 等），声明者跳「选项+值」，未声明者其值留在位置词 → 匹配落空 → 默认 effect（fail-closed 不误放）。KB 子命令名声明过的 token（`--help`）不跳过；`dangerous_flags` 仍扫全部原始 args 不受影响。参考社区 pi-permissions「形状是机制、带值选项是作者声明」与 applygate allow_tree 的同款设计。新增选项跳过/未声明 fail-closed/`--` 边界测试。

- **grant upsert 顺序敏感导致重复 grant**：`role grant` 的 upsert 匹配键含 `actions_json`，而它按传入顺序序列化——同一组 capability 换个顺序就匹配不上旧 grant，插入重复条目。后果：prod 写类 grant 因顺序不同产生两条，旧的带 `require_approval` 无法被新 grant 覆盖（多 grant 取并集，任一为 true 即审批），表现为「改了 grant 却仍要审批」。现 upsert 按 role+resource+selector 取候选，在 Rust 侧按**规范化集合**（排序去重）比较 actions，与顺序无关命中同一条并更新；UPDATE 同时把 actions_json 收敛为规范化形式，逐步消除历史顺序差异。新增顺序无关 upsert 测试。
- **无删 grant 的正规入口**：grant 能增能改却不能删，产生重复/废弃 grant 后只能直接写库（违背「策略写走 CLI」）。新增 `clum-mcp role revoke-grant --id <grant-id>`，按 id 删除（builtin 拒绝），写审计链 + bump revision 热加载。新增 revoke_grant 测试（删除生效/再删返回 false/builtin 拒绝）。

## [0.20.0] - 2026-12-28

### Added
- **KB 补 `ip` 命令读写分类**：默认 ask；只读查询（`link/addr/route/neigh/rule show|list`、`route get`、`netns list|identify`、`tunnel/maddr/mroute show`、`monitor`）allow + read_only；改网络配置的子命令（`link set/add/delete`、`addr add/del/change/flush`、`route add/del/replace/flush`、`neigh add/del/replace`、`netns add/del/exec/set`、`rule add/del`、`tunnel add/del/change`）显式 ask（审计可追溯到具体子命令）。带值选项 `-netns`/`-n`/`-rcvbuf` 等已声明。新增 ip 读写守卫测试。KB 总数 1,607 → 1,608，README 同步。
- **审批弹窗发起人显示可读名**：此前弹窗「发起人」显示原始 principal——OAuth 主体是随机 `sub`（如 `ZcmBPj1F…`），人看不出是谁。现新增 `PolicyStore::display_label`（单行轻量查询），有显示名时弹窗展示「显示名 (sub)」（如 `admin@localhost (ZcmBPj1F…)`），无则原样。**授权/指纹/验签仍用原始 principal**——显示名只影响给人看的文本，用显示名重试会被拒（有测试守住）。`ApprovalGate::request` 重构为 `request_with_initiator(ApprovalPrompt)`，state 绑定与展示文本分离。
- **重复审批缓存（`approval.cache_ttl_secs`）**：用户 accept 一条命令后，有效期内**同一主体、同一精确命令指纹**的调用免弹窗直接放行，解决「同命令反复确认」。默认 0（禁用，保持一次性审批）；上限 86400s；内存缓存重启清空。粒度是精确指纹（tool+命令原文+env/cwd/shell/kill），**不是命令模式**——批准 `systemctl restart nginx` 只免这条，`restart mysql`/换主体仍弹窗，避免「批准一个等于批准一类」的误授权。缓存键含 principal（跨主体不共享）；只缓存 accept，decline/deny 不进缓存；缓存命中写审计 `approval=cached` 入哈希链保持可追溯。是叠加层，不改一次性 nonce 语义。新增 8 个测试（禁用即一次性/命中/不同指纹未命中/跨主体/过期/accept 入缓存/decline 不入缓存/工具层缓存命中免弹窗）。
- **AST 危险结构检测（A5）**：引入 `tree-sitter-bash 0.25` + `tree-sitter 0.25`，重定向/heredoc 的 hazard 判定从手写词法扫描升级为 AST 语义判定（`normalize.rs::ast_redirect_markers`）。**fd 复制/关闭**（`2>&1`/`>&2`/`<&0`/`2>&-`）与 **here-string**（`<<<`）不再误标 Redirection——只读查询带 `2>&1` 不再被强制升 ask；**文件重定向**（`> file`/`>> file`/`&> file`/`< file`）仍标，引号内的 `>` 是 string 内容天然免疫；未闭合 heredoc 解析为 ERROR 仍 fail-closed 标 Heredoc。切段/包装器剥离/控制字符/引号保护逻辑不变，仅 hazard 判定精度升级。新增 3 个 AST 专项测试（重定向分类、引号/路径绕过归一、未闭合 heredoc），66 个 KB 测试全过。参考社区 telos_agent/OpenHands 的 AST 方案。
- **deny 的 recovery_hint 升级为给模型的可操作指导**：`deny_payload` 的 hint 在原拒绝原因后附固定指导段——被拒后不要原样重试/换写法绕过，按原因调整（换只读等价命令、去掉复合命令被禁部分、高风险交管理员/人工确认）。目的是让模型自纠正，减少「卡住→用户介入」。不引入新 interceptor 层。

### Changed
- **审批载体由客户端选择，服务端不实现 url（A4 撤销）**：MCP 协议另有 url（带外）elicitation，但 clum 只发 form，不做 url 载体、不暴露载体开关——审批用哪个工具/客户端由用户决定。配置样例与 authorization-model 文档注明此边界，路线图 A4 标「不做」。

- **form 弹窗审批（A1）**：`approval:` 配置段（`enabled` 默认 **false**、`ttl_secs` 默认 300）。开启后 `ask` 裁决（命令规则或 `require_approval` grant）不再放行/拒绝，而是经 MCP form elicitation + MRTR 在 Agent 端弹框：展示命令原文、主机范围、触发规则、发起人，用户 **Submit 才执行**，Decline/Cancel 拒绝。新增 `crates/clum-mcp/src/approval.rs`：requestState 用 rmcp `RequestStateCodec`（HMAC-SHA256，`request-state` feature）签名，绑定 principal + tool + `call_fingerprint`，TTL 内有效；**一次性消费**（内存 nonce，进程重启换签名密钥即全部失效，无跨重启重放窗口）。**指纹比对在消费之前**——错配命令的重试不会烧掉合法批准（防 griefing）。客户端未声明 form 能力时 **fail-closed 拒绝**并给指引，绝不静默放行；permissive 的 ask→allow 折叠仅在审批关闭时生效。仅 HTTP 路径（MRTR）；stdio 开启时打 warn 并保持历史拒绝。审批决定入审计哈希链（`approval=accept/decline/cancel/replay/invalid/unsupported`，不加列）。E2E 实测（omp 交互 TUI + 真实 clum 实例）：弹框渲染真实风险、Submit 过门到达执行层、Decline 拒绝、重放拒绝、错配不烧批准，链 verify OK。
- 新增 18 个测试（714 → 732 全通过）：approval 模块 10 个（accept 返回绑定指纹、decline/cancel 不消费、一次性、指纹错配不烧批准、跨 principal/tool 拒绝、篡改拒绝、过期拒绝、重启失效、缺 action 拒绝、message 含风险上下文）；工具层 8 个（form 客户端返回弹窗标记、无能力 fail-closed、decline 拒绝、accept 过门、重放拒绝、批 A 不能执行 B、审批入链且 verify OK、关闭时 permissive 折叠不变）。
- **API key 也能有可读名，两类主体标识统一**：`principals.display_name` 此前只有 OAuth 主体会写，API key 恒为 NULL——而 key 名常是角色（`ci`、`omp-agent`）而非人，运维看不出是谁在用。新增 `clum-mcp principal set-display --key <name> --display "<label>"`（也支持 `--subject`），`agent add` 增加 `--display` 便捷转发。统一模型：`name` 是授权主键（OAuth 为 `sub`，API key 为 key 名），`display_name` 是可变的人可读标签，**其余字段一律不参与授权**。新增 `set_display_name` 而非复用 `note_display_name`：后者每请求以 IdP 为准覆盖，管理员标签若走那条路会被下次请求冲掉；两条路径互不覆盖，各有测试守住。
- **`role unbind-oauth --subject|--user`**：此前只有 `role unbind --key`，撤销 OAuth 主体权限没有正规入口（曾靠一个跨 kind 漏洞「实现」，见下方 Fixed）。与 `bind-oauth` 对称，支持按可读名解析（限定 OAuth，重名报错）。无绑定的 OAuth 主体一律拒绝，故此命令即撤销其访问。
- **`principal list` 成为「谁是谁 + 什么权限」的唯一入口**：左连接 `api_keys` 补 GROUP / STATUS（active / revoked），并列出**尚未 materialise 的 key**（标 `(fallback)`）——它们仍能通过旧 group 兜底使用，隐去会让列表低报实际有权者。`agent list` 保持凭据视角（前缀 / 轮换 / 最近使用）并增加 DISPLAY 列，末尾指向 `principal list` 看角色。
- 新增 34 个测试（673 → 707 全通过）：policy 层 19 个（API key 打标签后可反查、打标签不改变任何授权判定、未知 key 与空标签被拒、OAuth 主体可在首次登录前预设标签且仍默认拒绝、两个方向的跨 kind 撞名均被拒且不污染既有绑定、列表显示分组/状态、已吊销 key 不被隐藏、未 materialise key 带 fallback 标记、OAuth 主体无 key 分组与状态、同名 key 存在时 OAuth 主体不借用其分组与状态、标签解析可限定 kind、限定后仍重名则拒绝、两个方向的 unbind 跨 kind 均被拒且不误改对方绑定、跨 kind 脏行在判定侧被拒而正常 key 不受影响、同 kind 与未 materialise 的兜底不受新校验干扰）；审计 8 个（按字符而非字节截断、命令不被认证标记挤出视图、WHO 列显示可读名而 AGENT 保持主键、无标签渲染 `-`、标记保留在库与 JSON 但不在表格、走真实查询路径 join 出标签且哈希链仍校验通过、无凭据调用不打认证标记、两类已认证调用各带正确标记）。
- **OAuth 2.0 资源服务端认证（与 API key 并存）**：新增 `oauth:` 配置段与 `crates/clum-mcp/src/oauth.rs`，接入 `oauth-resource-server 0.5`（features `rustls-tls,axum,serde`）。默认关闭，不写该段行为与此前完全一致。双凭据顺序：先查 API key（本地 DB，无网络），再本地验签 JWT；两者都失败回 401 并附 RFC 6750 挑战（含 `resource_metadata`，MCP 客户端据此发现 IdP）。`/.well-known/oauth-protected-resource` 匿名可达，仅 OAuth 启用时挂载（`metadata_router(None)` 的 404 兜底会改变无关路径的 fallback 状态，实测会把 403 变 404，故加开关）。**时间参数全部可配**：`leeway_secs`（≤300）、`max_token_age_secs`（吊销窗口，≤30 天）、`fetch_timeout_secs`（1–60）、`jwks_refresh_interval_secs`（自建重读任务，补足库固定的小时间隔）。配置启动时读取一次，变更需重启；校验失败即启动失败，绝不静默退化为只认 key。
- **OAuth 主体可读化（运维可用）**：`principals` 新增 `display_name` 列存 IdP 报来的 email/username，认证时记录（在授权判定**之前**，被拒主体同样可查）。新增 `clum-mcp principal list` 列出 sub / 可读名 / kind / 角色 / 创建时间；`role bind-oauth` 支持 `--user <可读名>` 反查 sub（重名报错要求 `--subject`，不猜测）；`role list` 的 bindings 显示 `可读名 (sub) → role`；审计记录认证方式（见下方 Fixed：标签最终移入 WHO 列，不塞进 detail）。**授权主键仍是 `sub`**——可读名可变更，用它做主键会导致身份错配，故仅作显示与查找入口。`note_display_name` 幂等且仅在值变化时 bump revision（每请求都会调用，否则每次都会强制重载快照）。
- **OAuth 主体管理与解释**：`clum-mcp role bind-oauth --subject <sub> --role <role>`（OAuth 主体按需 materialise，IdP 拥有身份，无需预先创建）；`policy explain --oauth` 按 OAuth 语义解释并打印 `kind`。
- 新增 56 个测试（617 → 673 全通过）：policy 层 12 个（OAuth 主体无绑定拒绝、有 group hint 仍拒绝、显式绑定生效、unbind 不复活兜底、`bind_as` 两种 kind 语义、`check` 与 `check_as(ApiKey)` 逐组合等价；同一 sub 反复登录不产生重复主体、两个 sub 同可读名不合并）、oauth 配置 14 个（时间参数边界、HMAC/none 拒绝、非 loopback http 需显式 opt-in、未知配置键报错）、HTTP 层 19 个（用库 `testing` feature 的假 IdP 做**真实 RS256 签名**验证：令牌通过、过期、错 aud、错 iss、缺 scope 403、年龄窗口生效与关闭、HS256 伪造拒绝、元数据匿名可达、OAuth-only 拒绝 key、OAuth-only 不算 bootstrap、recordings 需绑定；自审修复的回归守卫：禁用块不得拒 key、禁用且无 key 仍保留 bootstrap、非 MCP 路径 403/401 语义保持、OAuth 启用后 bridge token 范围不被放宽、未绑定 OAuth 主体可取 bootstrap 产物但主机操作仍拒、IdP 改名两次各留痕且重复不记并验链、审计写成功返回 true 且无失败计数、写失败被计数并返回 false、工具结果带 audit_warning、健康路径无警告）、刷新任务生命周期 3 个（弱引用释放后退出、持有期间持续运行、小时级 cadence 下仍及时退出）。

### Fixed
- **终端状态机三处误判**（2026-12-28，真实终端复现）：① **隐藏光标的密码提示判 Running**——程序先打 `\x1b[?25l` 再 `read -s` 时，密码检测排在「光标不可见→Running」分支之后被吞掉，而审计脱敏只认 `password`，凭据会明文写入不可撤销的哈希链。v2 曾把密码提到 `cursor_col=0` 之前，漏了 `cursor_visible` 这一半；现密码/确认检测无论光标可见与否都最先执行。② **heredoc/PS2 续行裸 `>` 判 Ready**——设计文档 v3 声称「`>` 落到 Unknown 更安全」，但规则 6 提示符列表含 `>`，实际判 Ready，exec 会把命令注入成 heredoc 数据（实测写入文件而非执行）；现单独一行的 `>` 判 Unknown，带前缀的 `xxx>`（自定义 PS1、`mysql>`）不受影响。③ **编辑器标记全屏匹配误判**——命令输出恰含 `-- INSERT --`/`[New]` 字样会误判 Editor；标记本就在屏幕底部，改在 12 行窗口内匹配，现有 vim 用例全部仍通过。新增 7 个守护测试（707 → 714 全通过），真实终端复测 heredoc/隐藏光标密码/vim/less/REPL 无回归。设计文档升 v6 并修正 v3 的错误声称。
- **审计写失败此前完全静默**（2026-12-27）：`AuditDb::log` 返回 `()`，失败只打一行 `tracing::error!`，调用方无从得知；而 `exec` 的审计在命令**执行之后**，于是操作已发生却在链上不存在，事后无法归属。更隐蔽的是**缺一条事件不构成断链**，`audit verify` 依然报 OK，只看链校验会误以为审计完好。现改为：`log` 返回 `bool`，失败累加 `write_failures` 并记录 `last_write_error`；`execute_tool` 在本次调用引发失败时向结果注入 `audit_warning`（`recorded:false` + 原因 + 累计次数 + 排查指引）；`audit stats` 输出 `AUDIT WRITE FAILURES` 段。**授权与执行语义均不变**——判定早于审计，失败不回滚、不阻断（磁盘满不应让远程运维中断）。SKILL 补 Agent 应对规则：**不要重试**（`ok` 是真实结果，重试会重复执行）、必须告知用户。
- **IdP 侧改名后历史审计的归属无从追溯**（第五轮自审第三遍，数据一致性/取证维度）：`audit query` 的 WHO 列在查询时 join `principals`，账号改名后历史事件也显示新标签。管理员改标签本就写审计链（`principal set-display`），但 **IdP 侧改名不写**——而 OAuth 的 `sub` 不可读，旧归属就此丢失。现 `note_display_name` 返回变化前的旧值，中间件在**实际变化时**写一条 `auth=oauth display-name changed from=<旧> to=<新>`（幂等，不随请求刷）。文档补明「WHO 是当前标签而非当时标签，取证以链内 `agent_name` 为准，改名有留痕可还原」。
- **JWKS 刷新任务在关闭后要挂满一个 cadence 才退出**（第五轮自审，并发/生命周期维度）：自建刷新循环用 `ticker.tick().await` 睡满整个 `interval`（默认 3600s）才检查弱引用，validator 释放后任务仍 pending 一小时，延迟 tokio runtime 收尾。库自带循环靠其私有 `alive` watch 立即唤醒，但该字段未公开。现改为 250ms 短探测片累加计时：既保持可配 cadence，又让释放后 ≤250ms 退出。既有测试用 20ms cadence 恰好掩盖了此问题，新增小时级 cadence 的测试守住。
- **`role unbind --key <名>` 会静默解掉同名 OAuth 主体的角色**（自审发现，授权变更被错误主体触发）：`unbind` 按 name 查 principal 却不校验 kind，实测 `role unbind --key alice` 把 IdP 主体 `alice` 的角色解掉并报告「Unbound」——比显示错配严重，是真的改了授权。新增 `unbind_as(kind, …)` 校验 kind，`unbind` 固定为 ApiKey 语义；同时补上 `role unbind-oauth` 正规入口。既有测试 `unbind_removes_oauth_powers_without_legacy_resurrection` 本身依赖该漏洞（用 `unbind` 解 OAuth），已改用正确入口。撞名错误文案改为按目标 kind 给出对应指引，不再一律说「rename the API key」。
- **无凭据调用被谎报为 `auth=api_key`**（自审发现）：`principal_kind` 默认值是 `ApiKey`，而 stdio 模式与 bootstrap 回环通行**根本不出示凭据**。无条件打标记会在审计里声称一个从未出示过的凭据。现以 `principal_name.is_some()` 为判据——它是唯一可靠的「本次调用是否认证」信号——无凭据时 detail 保持原样。
- **`agent add --display` 校验失败会吞掉刚生成的密钥**（自审发现）：标签校验在 `store.add` 之后，`?` 直接返回使明文密钥永不打印，而 key 已写入库——一把谁也用不了的活钥匙。现改为先校验标签再建 key，且密钥打印提前到建 key 之后立即执行，后续任何失败都不会吞掉它。
- **`agent list` 中 API key 错显同名 OAuth 主体的标签**（自审发现）：标签映射按 name 收集未区分 kind，同名时后写胜出。实测 key `alice` 显示出 IdP 侧的标签。现只取 `kind='api_key'` 行。与 `principal list` 的同类修复一致。
- **`bind-oauth --user` 的标签解析未限定 kind**（自审发现）：标签只属于某个 API key 时，会把 key 名交给 `bind_as(OAuth, …)`，随后撞名报错让人以为要改 key 名——真实错误是用错了另一类主体的标签。安全上已被撞名检查拦住（不会误授权），但错误信息误导。`resolve_display_name` 现接受 `Option<PrincipalKind>`，`bind-oauth` 传 `Some(OAuth)`。
- **给 OAuth 主体设手工标签静默成功**（自审发现）：IdP 每次请求都会重报自己的标签并覆盖它，运维却以为设置生效。现 `set-display --subject` 成功后明确提示会被覆盖、应改 IdP 侧。
- **`principal list` 中 OAuth 主体错显 API key 的分组与状态**（端到端验证发现）：按 name join `api_keys` 时未校验 kind，而同一名字可以同时存在于两表（IdP 以用户名作 `sub` 时）。实测 OAuth 主体 `alice` 显示出 key 的 `GROUP=dev`。现只有 `kind='api_key'` 的行才取凭据状态。
- **审计表格把命令整条挤出视图，且中文标签可致 panic**：`format_table` 按**字节**截断 `detail` 到 17（`&row.detail[..17]`）。上一批给 OAuth 加的 `auth=oauth user=<label> ` 前缀长度已超阈值，实测 `systemctl restart nginx` 这类危险操作的命令内容在表格中**完全不可见**，可读名也只剩一个字符；而字节切片落在 CJK 字符中间会直接 panic。现改为：① 截断按 `chars()` 计数；② 身份独立成 **WHO 列**（由 `principals` join，best-effort，表不存在时不影响读日志）；③ `detail` 前缀缩为最小认证标记 `auth=oauth` / `auth=api_key`（两类同构，API key 此前无标记），表格显示时剥去该标记，库与 `--format json` 中**原样保留**——它是哈希链内的证据，主体行日后被删仍能判断认证方式。
- **会话 window 0 退出后重连/自动解析失败**：`clum` 会话在 window 0 的 shell 退出后仍保留 window 1/2，旧 `new_session` 只检查 `pane(0,0)` 报 `pane has no id`，CLI/MCP 自动解析也固定查询 window 0。现 `new_session` 跨窗口取最小存活 pane，仅无可存活 pane 才补窗口；bridge `list_window_panes` 省略 `window_index` 时优先 window 0、缺失则回退最小存活窗口；CLI/MCP 自动探测不再传 `window_index: 0`；raw 模式 `ProcessExited` 日志补 session、会话时长与距上次输出毫秒。

### Security
- **判定侧补 kind 校验（纵深防御，自审发现）**：此前只有写入侧（`bind_as`/`unbind_as`/`insert_principal_of_kind`）拒绝跨 kind 撞名，而 `check_as`/`allows_all_as` 查 snapshot 只按 name，**不带 kind**。写入侧无法修复早于它的历史行或手工改过的库——实测这种行会让一个 OAuth 调用方（IdP 恰好签发 `sub="root"`）拿到超管 key 的 `command:exec`。现 snapshot 携带 `principal_kinds`，两个判定入口比对记录的 kind 与本次认证方式，不符即 fail-closed 拒绝并记 `error` 日志。正常同 kind 调用与未 materialise key 的 legacy 兜底均不受影响（有测试守住）。
- **主体名不得跨 kind 复用**：`principals.name` 全局 UNIQUE，而 policy snapshot 只按 name 索引绑定。若 IdP 以用户名作 `sub`（如 `sub: "root"`），`INSERT OR IGNORE` 会静默复用 API key 的行，使该 OAuth 主体**继承 key 的角色绑定**（可能是 legacy-superadmin）。`ensure_principal` 与 `insert_principal_of_kind` **两处**都校验 kind 后拒绝——只改 INSERT 会留下后门，因为多数调用者走的是 `ensure_principal` 的提前返回。
- **`accept_static_bearer` 仅在 OAuth 启用时生效**（自审发现）：此前该字段被无条件读取，`oauth: {enabled: false, accept_static_bearer: false}` 会拒掉全部 API key，而 `auth_enabled()` 仍报「无认证」并让回环连接以 bootstrap 超管放行——配置语义与实际行为矛盾。现 `accept_api_keys = !oauth_enabled || accept_static_bearer`，OAuth 关闭时恒为 true。
- **OAuth 主体绝不继承 API key 的 legacy 超管兜底**：新增 `PrincipalKind`（`ApiKey`/`OAuth`），`check_as`/`allows_all_as` 据此判定。原兜底把「未 materialise 且无 group」视为 superadmin，这只对本服务签发、记录在 `api_keys` 的 key 成立；OAuth 的 `sub` 由 IdP 命名且无 `api_keys` 行，若落入兜底则**任何能通过 IdP 认证的人都会成为超管**。三处收口：`policy.rs` 的 `legacy_fallback` 与 `allows_all` 分支、`call_tool` 的 missing-identity 判断（OAuth 启用即视为 auth enabled，不再仅看 key 表是否为空）。QUIC relay 同步：OAuth 启用且无 key 时拒绝连接而非给 loopback 放行。
- **授权主键固定用 `sub`**：`principal_claims` 仅用于日志/审计显示。库文档明确 `principal` 取自哪个声明由配置决定，用它做主键会在改配置时造成身份错配。

### Changed
- **依赖升级（第二批，替代 Dependabot PR #12/#14/#15/#17/#19 与 #20 的多数项）**：
  - **patch/minor 组**：tokio 1.53.3→1.54.2、tokio-rustls 0.26.4→0.26.6、serde 1.0.229→1.0.230、quinn 0.11.11→0.11.12、clap 4.6.4→4.6.7、rustls-pki-types 1.15.1→1.16.0、anyhow、regex、futures、libc、tracing-subscriber。零代码改动。`serde` 升级消除 3 条 yanked 警告（`cargo audit` 警告 8→5）；`tokio-rustls` 0.26.6 修 0.26.5 批量读优化**吞掉传输错误**的缺陷，改为缓冲并向调用方传播。
  - **sha2 0.10→0.11、hkdf 0.12→0.13**（RustCrypto 换代，`digest` 0.10→0.11）：clum 的 `Digest`/`Sha256`/`Hkdf` 用法完全兼容，**零代码改动**。因 sha2 是审计哈希链的算法实现、hkdf 用于录制密钥派生，按 INVARIANTS §8 要求做了链等价性验收：对生产审计库副本用升级前后两个二进制分别 `audit verify`，**chain head 逐字节一致**；录制加密 11 项测试全通过（key_id 稳定性、错误密钥拒绝、篡改检测）。
  - **rcgen 0.13.2→0.14.12**（dev-dependency）：唯一 breaking 是 `CertifiedKey.key_pair` 更名 `signing_key`，改 `registry.rs` 与 `quic_server.rs` 各 1 处测试证书生成。
  - **CI Actions**：`dtolnay/rust-toolchain` SHA 更新（6 处，仅新增 1.100.1 支持，项目显式钉 `toolchain: 1.99.1` 不受影响）；`softprops/action-gh-release` 3.0.5→3.1.0（发布前校验资产 ID/大小/SHA-256、拒绝无法确证的替换、限制并发替换数）。**前置条件已核实**：3.1.0 要求资产名唯一，release 上传的三个资产名互不相同且无 glob 重叠。
  - **`rustls` 0.23.46→0.23.49 本批不含**：该版把 `ring::default_provider` 与 `ClientConfig::builder` 标为 deprecated（理由：**ring provider 不支持后量子算法**），`-D warnings` 下会打断 clippy 门禁（`clum-core/src/quic.rs` 两处）。推荐替代 `aws-lc-rs` 是 C/汇编库，musl 静态交叉编译需另行验证，故单独立项。
- **依赖升级：rmcp 3.12.1 → 3.17.0、rusqlite 0.31 → 0.44**（bundled SQLite 3.45.0 → 3.55.0）。rmcp 侧**零代码改动**：旧协议（2025-06-18）握手、68 工具面、无 `arguments` 的调用形态均实测不变；新增对 `2026-07-28` 客户端的 `_meta` 强制校验（规范要求，不影响现有客户端）。收益含 SSE 按 `Last-Event-ID` 精确重放、SSE 错误遵循 retry 策略、会话关闭前等 worker 退出、拒绝重复 `Mcp-Session-Id` 头、取消写入不再阻塞请求超时。rusqlite 侧唯一 breaking 是 `usize`/`u64` 的 `ToSql`/`FromSql` 实现被移除，改动集中在 `rmux-bridge/src/bridge_audit.rs`（`LIMIT` 与 `COUNT` 改用 `i64`，对外签名与 JSON 输出不变）；clum-mcp 零代码改动。**组件影响面**：clum-mcp（两者）、rmux-bridge（仅 rusqlite）；clum-cli / clum-core / clum-command-kb 直接与间接依赖均为 0。QUIC 协议与注册握手未变，故**旧 bridge 兼容新 Server**，可先升 Server 再逐台升 bridge。
- **移除 `.cargo/audit.toml` 对 RUSTSEC-2026-0459 的忽略**：该公告（libsqlite3-sys 经 bundled SQLite 的本地信息泄露）随 libsqlite3-sys 0.28 → 0.41 已修复，撤忽略后 `cargo audit` 仍 0 漏洞。RUSTSEC-2026-0620（curve25519-dalek AVX-512 后端）仍保留忽略——该后端要求 nightly，项目钉 stable。
- **INVARIANTS §8 补「升级 SQLite 时的强制复验」**：`bundled` 使 SQLite 随 rusqlite 换代，而哈希链的两条安全结论依赖 SQLite 具体行为，故每次升级须重跑 TEXT affinity 与链等价性（升级前后两个二进制对同一库副本 `audit verify`，要求 chain head 逐字节一致）。本次已按此验过。
- **非 MCP 路径保留 OAuth 的真实拒绝语义**（自审发现）：此前只有 `/mcp` 返回 OAuth 拒绝，其他路径一律压成统一 401，导致「签名有效但 scope 不足」在 `/recordings` 等路径被降级为 401——客户端会去重新登录，而那解决不了缺 scope。现保留原拒绝（`insufficient_scope` 仍为 403）。兜底分类由 `BadSignature` 改为 `Other`：该处从未验签，而 kind 是库的 metrics 标签。
- **stdio 模式不再静默忽略 OAuth 配置**（自审发现）：stdio 无 HTTP 面，无处提供元数据与挑战。此前 `oauth.enabled=true` 被无声丢弃；现启动时 `warn` 说明该模式不支持并给出改用 `--mode http` 的指引。
- **JWKS 自建刷新任务改持弱引用**（自审发现）：原持 `Arc` 强引用使任务永不退出、validator 无法释放；改用 `Arc::downgrade` + `upgrade()` 失败即返回，与库自带后台任务语义一致。
- **审计记录认证方式**：OAuth 调用在 `detail` 前缀 `auth=oauth`。不新增独立列——`ChainRow` 是哈希链输入，加列会使全部历史条目校验失败。
- **修正 `command_policy` 的错误注释**：`tools/mod.rs` 原称其由 `reload_config` 热更新，实际 `reload_config` 只重载 hosts/命令 KB/规则，从不写入该字段（仅测试代码写）。已改为「启动时读取，变更需重启」，与 OAuth 配置策略一致。
- **`OAuthSettings` 手写 `Default`**：派生 Default 会把时长字段置 0、`accept_static_bearer` 置 false，导致程序内构造的配置与解析所得不一致（0 超时校验失败、false 会锁死全部 key）。
- 文档同步：`clum-docs/authorization-model.md` §4.4 补 `/releases/` 例外说明——任何有效凭据（含未绑定角色的 OAuth 主体）均可取 bootstrap 产物，「绑定前一律拒绝」针对主机操作而非这些非机密文件；此前文档未提，读者会以为无绑定主体在所有路径都被拒。`config/server-config.yaml.example` 补完整 `oauth:` 段（含 IdP 前置条件与时间参数说明）；`clum-docs/authorization-model.md` 补 §4.1 主体类型与 §4.4 OAuth 认证边界（含吊销窗口、CLI relay 不支持 OAuth 的有意设计、不启用 per-tool scope 的理由）。
- **SKILL §9 并发规则重写（同 pane 串行，跨 pane/主机可并发）**：原「MCP 工具调用必须串行」经双向复现证伪——2026-09-17 事故的 422 `Unexpected message, expect initialize request` 根因是**握手竞态**（rmcp 3.0.0 tower.rs 对 session-less 非 initialize 请求回 422，逐字复现），非并发本身；带 Mcp-Session-Id 的 9 并发在事故栈（0.18.0/rmcp 3.0.0）与当前栈（0.19.3/rmcp 3.12.1）均 9/9 成功（host_list 隔离实例实测）。服务端逐层核实为并发安全：rmcp worker 仅消息泵、handler 并发执行；call_tool 每请求克隆 ToolContext（身份字段 per-request 隔离，http_server.rs「identity fields are isolated」）；bridge 每条 QUIC bi-stream 独立 spawn；审计哈希链单连接 Mutex 覆盖 SELECT prev_hash→INSERT 全程（log.rs 不变量）并有 `test_concurrent_logs_keep_chain_unbroken`。新规则边界：同一 `(host, session, pane)` 写操作必须串行（键盘通道单一状态资源 + exec 状态门控 check-then-act，并发窗口可击穿 REFUSED_STATE）；省略 pane_id 的调用视为同 pane；同 pane 只读工具、跨 pane/主机、无状态工具可并发；握手完成前禁发调用；batch_* 定位由「绕过串行」改为「一次往返」效率优化。
- **rmcp 3.10.0 → 3.12.1、parking_lot 0.12.5 → 0.13.0**：本地直接升版替代 Dependabot PR #8/#10 的整组更新（rmux-sdk 0.11 仍挂账单独适配）。全量 check/clippy/fmt/test 607 通过、cargo audit 无漏洞。
- **axum-server 0.7.3 → 0.9.2**（替代 Dependabot PR #9）：features 改 `tls-rustls-ring` 显式选 ring provider；0.9 的 `from_tcp` 改返 `io::Result<Server>`，测试调用点补 `.unwrap()`（唯一代码适配）。`bind_rustls`/`RustlsConfig::from_pem_file` 签名不变。musl 交叉编译、全量 607 测试通过。行为变化：0.9 起 tls-rustls 恢复 TLS 1.2。

### Removed
- **`clum-cli term` 内置 opencode AI 面板**：`Ctrl+G` 面板、`@analyze`/`@clear`、`opencode serve` 进程生命周期与 `--opencode-dir` 参数整体移除；删除 `crates/clum-cli/src/ai/` 与 `tui/ai_panel.rs`，移除 `opencode-client-sdk`（及随之无用的 `futures`）依赖。AI 远程运维改由外部 MCP 客户端接入 clum-mcp；`term` 的 `Ctrl+G`/`Ctrl+L` 恢复透传远端。

## [0.19.3] - 2026-12-09

### Security
- **serde_json 1.0.151 → 1.0.157**：消除 RUSTSEC-2026-0659 / 0649 / 0650（2026-12-06 公告；bool map key 反序列化非 UTF-8 错误串、RawValue from Map 跳过校验）。仅锁文件 semver bump。

### Fixed
- **bridge/server 重启后 CLI relay 假活**（2026-12-09 事故）：server 的 `handle_agent_connection` 在 connect 时克隆 bridge 注册连接供整个 relay 会话复用，bridge 重启后所有在役 CLI forward/term 打在死连接上且 CLI 无从感知（`conn.closed()` 只监听 CLI→server 段）。现 relay 每条流现取 registry 当前连接，并 `select!` 监听 bridge 连接 `closed()`，死亡即 close CLI 连接触发其既有重连；`BridgeRegistry::register` 同名重注册改为替换并 close 旧连接，`unregister` 带 `stable_id` 条件摘除防晚到清理误删新连接。验证：tf001 bridge 重启后未碰 forward，3000 隧道 25s 内自愈（http 302）。
- **bridge 到 rmux-daemon 的连接重建不再被在途请求阻塞**：`ProtocolProxy` 改以 `Arc<RwLock<Arc<ProtocolProxy>>>` 持有，读锁只取句柄立即释放；失效确认后后台探活重建、写锁仅换指针（e08d053 的持锁重建版本在 daemon 重启时全主机卡死）。relay 单方向半关不再立即拆流（push/pull 响应不被截断），仅对端连接已死时强制收尾。
- 新增回归测试：registry 重注册替换/条件摘除（回环 QUIC 连接对）。
- **clum-cli forward 任一方向结束即整条关闭**（e08d053）：relay 不再等两个方向都结束，远端先关而本地客户端保持空闲连接时隧道不再滞留；断线后按既有退避重连。
- **crypto 零值告警处置**：CodeQL 3 条 critical 中 2 条为零初始化缓冲误报（dismiss false positive）；KEK 包装 DEK 的全零 nonce 因 KEK 每份录制一次性 ECDH 派生、只加密一次而不存在重用（dismiss won't fix），invariant 已注释于 `crypto.rs`。

### Changed
- 设计不变量新增第 16 条「中继不得快照绑定对端连接（重启自愈）」，记录本次事故与锁纪律。

## [0.19.2] - 2026-12-03

### Fixed
- **stdio 模式不再回复 JSON-RPC Notification**：`handler.rs` 的 stdio 循环把无 `id` 的通知（客户端 `initialize` 后必发的 `notifications/initialized`、`notifications/cancelled`）落到未知方法分支，回出 `id:null` 的 `-32601`——协议违规（严格客户端视作未知响应）且使 `cancelled` 静默失效。现无 `id` 直接忽略；带 `id` 的未知方法仍回 `-32601`。
- **rmux-bridge 两个 `copy_with_buf` 测试的 CI 偶发失败**：`tokio::fs::File::poll_write` 只把数据拷进用户态 Buf 就返回 `Ok`，真正的 write 在 blocking 线程里；测试在 `drop(writer)` 后同步 `std::fs::read`，CI 高负载下读到 `create` 时的空文件（0e26a4b 的 push 运行 Test job 失败）。测试侧 `drop` 前补 `flush().await`（`poll_flush` 在 Busy 态等待写完成）；`copy_with_buf` 产品代码不变。

### Changed
- **url 2.5.8 → 2.5.9（安全修复，零代码改动）**：消除 RUSTSEC-2026-0592（`Url::origin()` 嵌套 `blob:` URL 栈溢出，2026-11-20 公告）。依赖链 `url ← reqwest ← opencode-client-sdk ← clum-cli`，仅命中 CLI AI 面板路径，server/bridge 不含该依赖。锁文件 semver 兼容 bump（连带 form_urlencoded 1.2.2 → 1.2.3）。
- **CI Actions 全部钉到完整 commit SHA**（`ci.yml` / `release.yml`）：checkout、rust-toolchain、rust-cache、audit-check、upload/download-artifact、action-gh-release。`dtolnay/rust-toolchain` 钉 `v1` 的 commit 后需显式 `toolchain: 1.99.1`。
- **新增 Dependabot**（`.github/dependabot.yml`）：cargo 与 github-actions，weekly，各限 5 个 PR，minor/patch 分组。
- **Release 产物附 `SHA256SUMS`**：`release.yml` 在建 Release 前对两个平台包生成校验和并一同上传。
- **新增 `.cargo/audit.toml`**，忽略两条公告（理由与重评条件写在文件内，CI `ignore` 同步）：
  - RUSTSEC-2026-0459（libsqlite3-sys 经 bundled SQLite 的本地信息泄露）：需攻击者可写 db + `-wal`，clum 的库仅本进程可写；当时决定不为此跨 10 个 minor 升 rusqlite。**该忽略已于 2026-12-27 随 rusqlite 0.44 升级移除**（见下方 Changed）。
  - RUSTSEC-2026-0620（curve25519-dalek 4.1.3 AVX-512 后端）：该后端 `#[cfg(all(backend = "simd", nightly))]`，`nightly` cfg 仅 nightly channel 设置；clum 钉 stable 1.99.1，代码路径不编译。前提是 stable 构建。`cargo audit` 漏洞 2 → 0。

### Added
- **clum-mcp stdio 协议契约集成测试**（`tests/handler_stdio.rs`，4 例）：真实二进制走管道，锁住「Notification 零输出、未知方法 `-32601`、非法 JSON `-32700` 后循环存活、`tools/list` 恰好 68」。`handler.rs` 此前零测试。

验证：`cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test -p clum-mcp --test handler_stdio`（4 通过）、`cargo test -p rmux-bridge copy_with_buf`（3 通过）、`cargo audit`（0 漏洞）全部通过。

## [0.19.1] - 2026-11-16

### Changed
- **临时窗口工作流（治理 pane 碎片化与 dead pane 累积）**：`split_window` 响应新增 `window_index` + `pane_id`（此前仅 `window_created: true`，调用方无法直接寻址新窗口）；SKILL/schema 将 `split_pane`/`split_pane_with` 收窄为真·同屏并行，独立任务或默认 pane 被占（exec REFUSED_STATE）引导改用 `split_window` 临时窗口（显式传 pane_id，自动探测只看 window 0）；exec 非 ready 拒绝建议统一附临时窗口选项；多次 split 后补 `select_layout` 重排指引。临时窗口默认保留（不挤压共享 pane），用户要求清理时 `close_window` 整窗回收。
- **rmcp 3.0.0 → 3.10.0（安全修复 + 协议跟进）**：消除 RUSTSEC-2026-0461（Streamable HTTP server 工具 schema 缓存无界，CVSS 7.5 DoS，直接命中 clum server）；同版顺带覆盖 RUSTSEC-2026-0457/0462（OAuth client SSRF、client 响应体无界缓冲——clum 未启用 `client` feature，本就不受影响）。`ServerHandler::get_info` 返回类型由已弃用的 `ServerInfo` 改为 `ServerConfig`（3.4 起弃用，`-D warnings` 下必须改）。保持精确 pin `=3.10.0`。验证：`just check`/`test`（600 通过）/`lint`/`fmt` 全绿；stdio 冒烟 18/18；真实 Streamable HTTP transport 冒烟 17/17（legacy initialize 握手 + session 复用 + 68 工具 + 错误契约 + session-less 400 + 2026-07-28 stateless discover）。
- **quinn-proto 0.11.18 → 0.11.19、quinn-udp 0.5.15 → 0.5.16（安全修复，零代码改动）**：消除 RUSTSEC-2026-0523（MAX_STREAM_DATA 越过流上限）、RUSTSEC-2026-0524（超长 Retry token 致 client panic/内存耗尽）、RUSTSEC-2026-0538（截断报文后收包循环空转 DoS）——三条均直接命中 clum QUIC 数据面。锁文件 semver 兼容 bump。验证：`just check`/`test`（600 通过）/`lint`/`fmt` 全绿；`cargo audit` 漏洞 7 → 1（仅剩 libsqlite3-sys 本地向量 CVE，另行处理）；本地隔离实例 QUIC 冒烟通过（新 quinn 栈 TLS-over-QUIC 握手 + ALPN clum + agent_connect 帧交换，服务端确认授权）。

## [0.19.0] - 2026-10-24

### Security
- **依赖安全升级**：quinn-proto 0.11.16 → 0.11.18（消除 5 条远程 panic/内存耗尽/限制绕过公告）、rustls 0.23.42 → 0.23.46（4 条）、rustls-webpki 0.103.13 → 0.103.16、webpki-roots/webpki-root-certs 1.0.9 → 1.0.10、tokio 1.53.1 → 1.53.3（`AsyncFd::new` I/O safety unsound，项目在 PTY 路径使用）。
- **CI 新增 `cargo audit`**，并把 `rust-toolchain.toml` 与所有 workflow 固定到 1.99.1，避免 stable 上游新增 lint 直接打破 `-D warnings`。
- **PTY `AsyncFd` 迁移到 `AsyncFd::register`**：tokio 1.53.3 将 `AsyncFd::new` 标记为 deprecated（I/O safety）。PTY master 的 `OwnedFd` 独占所有权，session state 中保存的是独立的 `try_clone`（不同 fd 号），因此用 unsafe `register` 并附 SAFETY 说明，行为不变。

### Fixed
- **发布流水线修复**：打包步骤引用不存在的 `config/rmux.conf` 与已删除的 `.opencode/skills/clum-mcp/SKILL.md`，导致 macOS/Linux 自 v0.18.0 起构建失败；现改用真实存在的示例配置与根 `SKILL.md`。
- **Windows 发布 job 移除**：`clum-cli` 的 `libc::mkstemp` 与 `clum-mcp` 的 `Permissions::from_mode` 均为 Unix-only API 且无 `cfg` 门控，Windows 构建从未成功；在补齐门控前不再发布未经验证的产物。
- **时间炸弹测试**：`test_cleanup_removes_old_directories` 把 `2026-07-22` 硬编码为“近期目录”，在 2026-10-20（90 天保留期）后必红；改为基于 `Utc::now()` 相对构造。

### Changed
- **命令策略默认改为 permissive**：新增 `command_policy: permissive | strict`（默认 `permissive`）。permissive 下所有 `ask` 一律视为放行，只保留 `deny`；`config/command-kb.toml` 设置 `default_effect = "allow"`，`config/command-rules.toml` 增加破坏性命令清单（rm 关键路径、dd 块设备、mkfs/分区、关机、清防火墙、杀 init、解释器/xargs 包装）。审批运行时整体移除：`clum-mcp approval` CLI、`approvals` 模块、MCP elicitation、`approval_id` 参数、`pending_approvals` 写入。`strict` 保留为「ask → deny」的 fail-closed 模式。审计枚举 `ApprovalRequested`/`ApprovalDecided` 与错误码 `APPROVAL_REQUIRED`/`APPROVAL_INVALID` 仅作历史兼容保留，不再产生。
- **工具 schema 移除 `approval_id`**：10 个受裁决工具不再接受该参数；旧客户端传入会被忽略/拒绝，需升级。
- **知识库降级为参考数据**：permissive 模式下生成的 1,600 条 safe-chains 分类不再影响裁决（`ask` 全部失效、`allow` 等于默认值）。文件保留并标记 legacy，待策略稳定后移除；`read_only` 标注继续服务 `command:read`。

### Added

> 注：本段中关于 elicitation 审批、`approval_id`、`pending_approvals`、`clum-mcp approval` 的条目已被本版 `### Changed` 撤销，保留仅为历史记录；当前行为以 `### Changed` 与 `clum-docs/authorization-design.md` §6.3 为准。

- **角色/能力授权模型（P0）**：API Key → principal → role → grant（资源选择器 × capability）判定，**先于**命令规则引擎；默认拒绝，旧 key 自动迁移为 `legacy-group:*` / `legacy-superadmin`（行为不变）。策略与审计同库（`principals`/`roles`/`grants`/`bindings` + `policy_meta` revision，≤1s 热加载）。CLI：`clum-mcp role list|grant|bind|unbind`、`clum-mcp policy explain`，变更写入审计哈希链。新增 `require_approval`（命中时即使规则 allow 也走 `APPROVAL_REQUIRED`）。CLI relay（term/forward/push/pull/list）在连接建立时按 purpose 判定 capability；`replay` 经 HTTPS `/recordings` 下载，按 host + `recording:read` + selector 判定。68 工具 capability 映射由守卫测试锁定。
- **elicitation 审批、只读执行与通道收敛（P1/P2）**：HTTP MCP 模式下 `ask` 优先通过 rmcp elicitation 在同一次调用内弹框（Accept 继续、Decline/Cancel 拒绝、120s 超时回退 `APPROVAL_REQUIRED`；stdio 自动回退）。新增 `command:read` capability：`exec`/`batch_exec` 只有被 KB 显式标记 `read_only=true` 且最终 `Allow` 的命令可执行；默认拒绝，危险 flag/结构、`sudo`/`doas`、规则 allow 均不能提升为只读。HTTP `/recordings` 从「有组 key 403」改为按路径首段 host + `recording:read` + selector 判定，与 MCP 一致；`host_list`/`host_filter`/`audit_query`/`list_recordings`/`get_recording`/`search_recordings` 的结果过滤改用 role selector 并集（legacy 行为不变）。KB 合并去重后 1,607 条。
- **命令规则引擎（deny / ask / allow 三态）**：新增 `clum-command-kb` crate——命令先经 quote-aware 归一化（切分 `&&`/`;`/`|`/重定向/命令替换，剥离 `sudo`/`env`/`timeout` 等包装器）再裁决；复合命令取最严、危险结构强制升格、解析失败 fail-closed。内置知识库随代码维护（124 条人工 vet 命令，全部带 `source` provenance），`data/overlay.toml` 为运维 CLI 增量标注，`config/command-rules.toml` 为可热重载的用户规则（priority 升序、首中即停）。
- **`ask` 走人工审批，agent 无批准权限**：命中 `ask` 时写入 audit.db 的 `pending_approvals` 表并返回 `APPROVAL_REQUIRED`（携带 `approval_id` + 过期时间）；人类在服务端执行 `clum-mcp approval list|approve|deny` 放行或拒绝。工具面维持 68 个不变（不新增 MCP 工具）。新增错误码 `COMMAND_DENIED` / `APPROVAL_REQUIRED`，新增审计动作 `CommandDenied` / `ApprovalRequested` / `ApprovalDecided`。
- **`reload_config` 同时热重载命令规则**，解析失败时保留旧规则（绝不退化为「无规则」），并在返回中回显 `command_rules` 状态。
- **绕过回归集**（`crates/clum-command-kb/tests/e2e_bypass.rs`）：固化 27 条真实绕过路径（引号拆解、紧凑链式 `ls&&rm`、包装器穿透、命令替换、重定向、未知命令等）必须至少 `ask`，并保证 11 条只读命令不打扰人。断言纪律：任一失败即安全缺陷，**修实现、绝不放宽断言**。
- **审批放行闭环**：`ask` 命中后，人类批准 → agent **带 `approval_id` 原样重发同一条命令**即可放行。批准是「同命令 + 同工具 + 同主机（batch 为整个 `hosts` 集合）」的**一次性**授权，由单条带完整 WHERE 的**原子 UPDATE** 消费（`affected == 1` 才放行），并发重放只有一个赢家；任何一项校验不符返回新错误码 `APPROVAL_INVALID`，绝不降级放行。同一命令在过期前重复 `ask` **复用同一 `approval_id`**（不再堆积 pending）。10 个受裁决工具新增可选 `approval_id` 参数，工具面仍为 68 个。
- **知识库运行时可改（无需重新编译）**：二进制内嵌的约 1,600 条命令判定只是「开箱默认值」，新增 `config/command-kb.toml` 作为运行时覆盖文件（同名整条覆盖，`reload_config` 热重载），任何判定修正或新增命令都不需要重新构建/部署 MCP Server。覆盖文件缺失 = 用默认值；存在但解析失败 = 启动失败（禁止静默退回默认值）。
- **知识库融合**：新增 `scripts/kb-fuse-safe-chains.py`，把 safe-chains（MIT OR Apache-2.0）的 1,586 条命令标注转成本项目 schema（`Inert`/`SafeRead` → allow，`SafeWrite` → ask），补上此前只有 70 条导致的"几乎每条命令都要批准"问题。同时用短选项簇匹配（`-x` 拦 `-xzf`）+ 手工收紧 `sed -i`/`tar -c/-x`/`awk -i`/`sort -o`，堵住"命令级标注丢失 flag 粒度"的漏洞。
- **`term` 默认 raw 透明直通，`--mux` 保留完整 rmux UI**：`clum-cli term` 默认改为**透明 raw 直通**——本地终端直接消费 pane 字节流，无 rmux UI 层（无状态栏、无 Ctrl+B 前缀），交互行为对齐 ssh。新增 `--mux` 显式启用完整 `rmux attach-session` UI（状态栏 + Ctrl+B 前缀）。
- **attach payload 的 mode 尾字节**：在原有 payload 后追加 1 字节（`0x00` mux / `0x01` raw）。旧 CLI 不带该字节时 bridge 回落 mux，**旧客户端零改动兼容**。bridge raw 桥订阅 pane 输出经 QUIC 转发；首帧 Rebase keyframe 负责屏幕重建，**不写入录制**（重连不膨胀 cast）。
- **按模式决定的窗口尺寸策略**（bridge `window_rows_for`）：raw 无状态栏用满 `rows`，mux 用 `rows-1` 与 client 可用区一致（实测 rmux 窗口高 = client 行数 − 状态栏行数）；`pane.resize` 与窗口尺寸共用该函数，避免两者不一致导致的中间闪烁。

### Fixed
- **`ServerConfig` 缺字段静默降级 + 双 `interval(0)` panic（实机复现）**：`clum-mcp --mode http` 加载缺少必填 `server_addr` 的配置时只记一条 error 日志并回退 `ServerConfig::default()`；而 `#[derive(Default)]` 产出 `listen=""` 与 `audit_cleanup_interval_secs=0` / `audit_sync_interval_secs=0`，导致 `tokio::time::interval(0)` 在两处后台任务 panic（`main.rs` 审计清理、`recording_sync.rs` 录制同步）——因在 `tokio::spawn` 内，服务表面仍会打印启动日志，panic 极易被忽略；随后 http 模式又因 `server_cert` 回退为空而以 `http mode requires TLS` 退出。修复三处：① `ServerConfig` 改为手动 `impl Default`（沿用各 `default_*` 值，`listen` 恢复 `0.0.0.0:9788`、两个 interval 恢复 600/300）；② 配置文件解析失败改为 fail-closed（`?` 直接返回错误，不再静默降级）；③ 两处 interval 增加 `max(1)`，防御显式配置 0。
- **`deploy/deploy-mcp.sh` 生成的 server-config.yaml 缺必填 `server_addr`**：首次部署写入的配置遗漏该字段（`ServerConfig` 中无 serde default，属必填），叠加上述降级路径会使 Server 无法启动。现从 SSH 目标地址推导 IP 并写入 `server_addr: "<ip>:9788"`；同时对已存在的旧配置增加缺失检测警告。
- **Ghostty 下 TUI 退出后"屏幕卡死"**（CLI 侧 `alt_guard`）：Ghostty 的 `scrolling_region` 是 **Terminal 级全局字段且切屏不恢复**，而 htop 等 TUI 在备用屏设置滚动区域后退出时不重置 → 区域泄漏到主屏 → 光标落在区域外的最后一行，后续换行不触发滚动、所有输出覆盖写在同一行（表现为屏幕冻住但输入仍通）。raw 模式下检测到离开备用屏（`1049l`/`47l`/`1047l`）后补发 `ESC[s ESC[r ESC[u`（存光标→重置区域→恢复光标）；区域本已全屏时空操作，**字节流无损**（录制回放验证：剥离注入后与原文逐字节相同）。
- **mux 下光标落到视口外**：窗口比 client 可用区高 1 行，导致光标出现在倒数第二行；现按模式统一计算窗口与 pane 尺寸。
- **stdout 停摆不再杀连接**：改为纯反压（通道满时阻塞 send，与 ssh 行为一致），不丢字节、不主动断连。
- **输出写合并与分片**：已到达的块合并为一次 write（上限 64KiB，非阻塞 `try_recv`，不引入等待），超大块按 16KiB 分片并让出，避免高频小包饿死 renderer。
- **终端应答里的 BEL 不再被误判成 Ctrl+G**（CLI 输入侧）：TUI 会查询终端能力（如 OSC 11 查背景色 `ESC ] 11 ; ? BEL`），Ghostty 的应答终结符**跟随查询**（上游 `osc.zig` 的 `Terminator.init`），应答写回 tty 输入队列后被当作键盘输入，其末尾的 `0x07` 命中逐字节匹配 → **凭空弹出 AI 面板**（表现为"一运行 TUI 就跳到 AI 面板，按 Ctrl+G 回来才看到程序"）。现输入字节先过一个小型转义序列扫描器（**状态跨 `read` 保持**，一个序列可能跨越两次读取）：CSI / OSC / DCS / SOS / PM / APC 序列内的字节直接透传，只有序列外的裸 `0x07` 才算 Ctrl+G；`0x1c`（detach）、`0x0c`（清 AI 历史）同样受保护。6 个单测覆盖（跨 read 终结、序列外照拦、ST 终结、CSI、OSC）。

- **`file_transfer.max_upload_concurrency` 此前静默失效**：`files.rs` 硬编码 16，配置项被解析但从不读取。现真正作用于目录上传的并发闸门；`0` = unlimited，超界值钳制到 `Semaphore::MAX_PERMITS` 以免 `Semaphore::new` panic。
- **CLI 端口转发 buffer 8KB → 1MB**：`clum-cli/src/forward.rs` 的 `relay_one` 双向搬运此前用 8KB 缓冲，是全项目唯一残留的 8KB 路径——hub 模式下 server relay 与 bridge 两侧都已是 1MB，CLI 的 8KB 反而成为 forward 吞吐的前端供给瓶颈。现统一为 `COPY_BUF_SIZE`（1MB），与 MCP/Bridge 对齐。
- **命令归一化对 UTF-8 多字节字符 panic**：`scan_markers` 按**字节**推进（主循环 `i += 1`、转义分支 `i += 2`），遇到中文/emoji/重音字符会落进字符内部，随后 `&input[i..]` 在非 char boundary 切片直接 panic——`grep 错误 /var/log/app.log`、`kubectl get pods -n 生产`、`systemctl status nginx # 检查状态` 全部崩溃，绕过 `evaluate()`「永不返回 Err」的契约。现改为按**字符**推进，并补多字节回归断言（不只断言"不 panic"，还断言语义正确：中文参数不得被误切、不得误判为危险结构、与真实分隔符共存时仍正确切分）。
- **双引号内的 `>` `<` `<<` 被误判为危险结构**：`echo "a > b"`、`printf "%s\n" "x->y"`、`grep "a << b" f` 等日常命令被无谓升格为 `ask`，持续制造审批噪声（闸门会因此被运维关掉）。shell 语义中双引号内它们是**字面字符**，只有 `$()` 与反引号仍生效——现给 `<<` / `>` / `<` / `<(` / `>(` 补 `!in_double` 保护，`$()` 与反引号的双引号内检测**保持不变**（三条反向守卫断言固定住）。此前单引号路径正确、双引号路径错误，这个不对称本身即指向遗漏。
- **`sudo -h` 被当作取值选项**：sudo 的 `-h` 是 help（不带参数），列入 `takes_value` 后会吞掉后续真实命令——`sudo -h rm -rf /` 的 `rm` 被吃掉、`program` 退化为 `basename("/")` = 空串。方向上仍 fail-closed（空 program → 未知 → `ask`），但审计记录的 segments 与真实命令不符，且违反「不得产生空 program 段」不变量（原测试只覆盖连续分隔符一条路径）。现移除 `-h`、丢弃空 program 段，并把该路径纳入绕过回归集。
- **wrapper 的数值参数判定把空字符串当数字**：`all` 对空迭代器返回 `true`，使 `timeout 30 "" rm` 的空词被当成数值跳过。现加 `!w.is_empty()`。
- **`decide` 的过期检查存在 TOCTOU**：先 `get` 判过期、UPDATE 的 WHERE 只带 `status='pending'`，跨过 TTL 边界的批准仍可能成功。现 UPDATE 补 `expires_at >= ?`（与 `consume` 同款双保险）。
- **过期审批长期滞留 `pending`**：`purge_expired` 此前只在 `approval list` 时触发，无后台调度，`approval list` 里混着早已无效的条目。现 `create` 时顺带清理（ask 是低频路径，一次 UPDATE 的开销可接受）。
- **放行（`Allow`）裁决的 `source` 为空**：聚合器只在「出现更严的段」时写入来源，全 Allow 的命令拿到空串，审计与复盘无从知道命中了哪条知识库条目。现补记首条命中来源；**规则命中**的 allow 另写入 `AuditAction::CommandAllowed`（知识库 allow 不重复写，避免每条命令双倍记录）。
- **命令闸门的两个执行载荷缺口（安全）**：`respawn_pane` / `split_pane_with` 带 `command` 时是真实执行载荷，但 `extract_command` 未覆盖 → 完全绕过裁决；现纳入，并用 **schema 驱动的守卫测试**（`every_payload_tool_is_adjudicated_or_whitelisted`）替代人工清单——新增带 `command`/`keys`/`text`/`args` 的工具忘记登记时测试直接失败。
- **`send_keys` 族的裁决/执行字符串不一致（安全）**：旧实现评估原始转义串、执行解码串。`send_keys(keys="ls \x0arm -rf /")` 被判 `allow`，实际执行 `ls` + `rm -rf /`。现于 `execute_tool` 入口统一解码一次（`normalize_payload_args`），执行侧不再二次解码（`unescape_keys` 不幂等）。
- **TTY 语义盲区（安全）**：`send_keys` 的载荷是按键流而非 shell 命令行。CR（`0x0D`）在终端上是 Enter，Ctrl-U/Ctrl-W/ESC 会触发行编辑；旧归一化只把 `\n` 当分隔符，`cat /etc/shadow\rrm -rf /` 会被当成一条 `cat` 判 `allow`。现 `normalize` 把 CR 按 Enter 切段，并对 C0 控制字符记 `Hazard::ControlChar`（至少 `ask`）。
- **空 program 段丢弃 hazard（安全回归）**：`ls && "" > /etc/passwd` / `ls && "" $(rm -rf /tmp)` 在被丢弃的空段上丢失了重定向/替换 hazard，整体被聚合为 `Allow`。现携带 hazard 的空段保留为哨兵段（unknown → `ask`），无 hazard 时才丢弃。
- **bare `respawn_pane` 可重放一次性审批（安全）**：不带 `command` 的 respawn 会重跑 pane 既有进程规格（可能来自一次已批准的 `split_pane_with(command=…)`），旧实现返回 `None`、零裁决 → 一次性授权被无限放大。现 fail-closed 到 `ask`（管理员可用 tool 维度规则显式放行）。
- **审批指纹未绑定执行上下文**：`call_fingerprint` 只哈希 `tool + command`，批准后可改用不同的 `env`/`cwd`/`shell`/`kill` 执行（如 `LD_PRELOAD`）。现这些字段一并进指纹；`approval_id` 本身不参与（保证重试可匹配）。
- **规则文件被删除时 SIGHUP 静默清空规则**：`load_rules` 的 NotFound 分支返回空规则集（启动期语义），热重载路径误用后会把「文件消失」当成「规则清空」并审计为 success。现 SIGHUP 与 `reload_config` 同语义：读取/解析失败保留旧规则，审计按真实结果记录。
- **目录下载未套用单文件大小上限**：`read_single_file` 有 32 GiB 上限，但 `read_directory` 的每个文件无上限（同一文件「单发被拒、放进目录却能下」）。现共用模块级上限。
- **bridge idle 超时误关共享连接**：enrolled 模式下 0x06/0x07 跑在 bridge↔server 的唯一注册连接上，`conn.close()` 会切断该主机所有用户。现仅对直连（1:1）连接执行 close；共享连接只退出本客户端控制流。
- **正常 detach 被当成异常断线**：子进程退出后 PTY master 的 EIO 走 `Err` 分支，使 mux 布局恢复在每次正常退出时重排 window 0。现 EIO 按正常结束处理。
- **运维 CLI 的子命令级放行**：`clum-mcp approval list` / `audit verify|stats` 与 `clum-cli push|pull|list|replay` 加入知识库 allow，解决「agent 连查看审批/传文件都被判 unknown → ask」的自举缺口；`approval approve|deny` 与 `clum-cli term|forward` **保持 ask**——前者是「agent 不得自我批准」的边界，后者可打开交互终端/隧道绕过闸门。新增 `ops_cli_subcommands_are_scoped` 回归锁定该边界（KB 1607 条）。
- **知识库 allow 面按执行闸门威胁模型重建**：解释器（`python3`/`perl`/`ruby`/`node`/`php`/`lua`/`awk`/`tclsh`/`expect`）、交互式 shell escape（`vim`/`less`/`man`/`screen`…）、网络外联（`nc`/`ncat`/`socat`/`ssh`/`tcpdump`）、数据库客户端、包管理器与主机管理命令统一收紧到 `ask`；生成脚本内置同一份 `FORCE_ASK`（重新融合不会回归），并新增 `high_risk_commands_are_never_allowed` 回归。
- **SIGHUP 与文档承诺不一致**：文档称 KB/规则可由 `kill -HUP` 热重载，实现只重载 `hosts.yaml`，且审计恒记 success。现 HUP 同时重载 hosts / KB / 规则，解析失败保留旧值，审计记录真实结果。
- **规则加载 fail-closed**：`argv_regex` 改为加载时预编译（此前每次匹配重新 `Regex::new`，200 条规则 ≈7ms/次），非法正则与重复 rule id 直接拒绝加载（此前静默跳过且注释声称"加载时已告警"）。主机组未知时按 `host_group` 限定的规则**仍然匹配**（从严），不再静默失效。
- **审批与资源边界**：审批 TTL 由 `approval_ttl_secs` 配置（默认 900s）；同一 SQLite 文件的四个连接统一设置 `busy_timeout=5s`；API key 缓存 TTL 600s → 60s（缩短撤销窗口）；目录下载的远端 `file_count`/路径长度、单文件大小、stream 帧长度均加上限。
- **CLI 中继通道的边界显式化**：schema 系统提示、TOOLS.md、INVARIANTS 明确 `clum-cli term/forward/push/pull` 不经过规则引擎，Agent 不得经 Bash 调用 CLI 绕过 MCP 工具。
- **契约单源化**：JSON 帧编解码下沉 `clum_core::json_frame`（此前 CLI/MCP/bridge 三份实现，CLI 对长度无界）。
- **bridge**：idle 超时现在真正 `conn.close()`（此前只退出控制流，PTY 泵与录制继续存活）；mux 异常断线的布局恢复改用局部变量（此前先 `remove` 后 `get`，恢复路径从不生效）。
- **CLI replay 防护**：cast 头部几何限制 1..=1000（0 会 panic）、`--speed`/`--idle` 拒绝负值/NaN、回放滚动缓冲设上限。
- **部署脚本**：证书 SAN 按 IP/域名区分（域名此前直接签发失败）、主机证书默认不覆盖（`FORCE=1` 才轮换）、direct 模式缺证书改为 fail-closed、install.sh 迁移前备份并支持 `CLUM_RELEASE_SHA256` 校验。
- **文档/数据**：知识库条数由测试锁定（1,607）；补第三方数据 NOTICE；`safe-chains` 生成文件记录 `source-version`。

### Security
- **解释器/外联类命令的 allow 面补齐**：`ipython`、`nu`、`deno`、`julia`、`erl`、`groovy`、`scala`、`sbcl`、`swipl`、`csi`、`ts-node`、`nodemon`、`pry`、`java`、`mix`、`phpunit`、`luarocks`、`dc`（`!` 可逃逸到 shell）、`mosh`、`autossh` 在 safe-chains 数据中仍标为 allow。现同步加入人工层（`data/commands.toml`）、生成脚本 `FORCE_ASK` 与 `MUST_NOT_ALLOW` 回归三处；`ipython -c '…'`、`dc -e '!cmd'` 不再被放行。generated.toml 因缺上游 checkout 未重生成，三处清单保持一致以防重新融合后回退。
- **`broadcast_keys` 完全绕过命令规则引擎**：它携带 `keys`（与 `send_keys` 同构）却不在 `extract_command` 覆盖表内，`broadcast_keys(keys="rm -rf /\n")` 可不经任何裁决直达多个 pane。该工具在计划文档中 **0 次提及**，既不在"被检查"也不在"不检查"清单——属枚举遗漏，且违反实现后新增的 INVARIANTS §14.6 自定不变量。现已纳入覆盖并补断言。
- **`batch_exec` 丢失 `host_group`，按主机组限定的规则被整体跳过**：入口只读 `args["host"]`，而 batch 类工具的字段是 `hosts` 数组 → `host_group` 恒为 `None` → `RuleSet::match_rule` 对所有含 `host_group` 的规则 `continue`。实测同一条 `host_group=["prod"] program=["cat"] action="deny"`：`exec` → Deny、`batch_exec` → **Allow**；而 `config/command-rules.toml` 的官方示例规则正是 `host_group=["prod"]`，运维照抄即中招。现按 `hosts` 逐主机解析、跨组取最严。
- **`tool` 过滤规则对无命令载荷工具从未生效**：`evaluate_call` 在 `extract_command` 返回 `None` 时提前 return，使 TOOLS.md、INVARIANTS §14.6 与 `command-rules.toml:30-38` 三处共同承诺的「可用 `tool` 规则对 `paste_buffer`/`cmd_escape` 强制 `ask`」成为死规则——运维启用后得到的是**虚假安全感**（`reload_config` 还回显 `reloaded 1`，让它看起来生效了）。现改为无命令载荷时仍按 tool/group 维度匹配规则，指纹取 `sha256(tool+args)`；未命中规则时保持不裁决（不误升 ask，否则每次粘贴都要人工批准）。
- **命令原文（可能含密钥）明文落盘**：`pending_approvals.command` 与审计 detail 此前存命令原文，与既有「password 态输入强制脱敏」策略不一致。现审批表只存 `sha256:` **指纹**，人类可读摘要经凭据脱敏（`Bearer x` / `--password=x` / `*TOKEN*=x` / URL 内嵌凭据）后写入 `reason`，审计 detail 同样使用脱敏摘要。脱敏**只做高置信度模式、不做熵检测**（误判会让审批列表不可读，反而促使橡皮图章）。
- **审批归因可伪造**：`--approver` 此前默认固定串 `human:cli` 且可任意填写，审计里"谁批准的"不可信。现默认取 OS 身份（`SUDO_USER` 优先，sudo 下 `USER` 通常是 root 会丢掉真实发起人），且审计 detail **独立**记录 `approver_os=`，伪造 `--approver` 会留下不一致线索。**注意这不是强认证**——真正的授权边界仍是「能登录服务端主机执行本 CLI」，已写入 INVARIANTS §14.9。
- **`get_recording` 组隔离绕过修复（越权）**：组校验此前基于**未规范化**路径的首分量（`strip_prefix` + `components().next()`），而实际读取基于 `canonicalize` 后的路径——受限 group 的 key 传 `<recordings>/<本组host>/../<他组host>/<date>/file.cast` 即可读取他组主机的录制（含明文密码）。现改为**先 canonicalize、再用同一规范化路径做组校验并读取**（host 分量仅接受 `Component::Normal`）；路径越界/校验失败也重新纳入审计（此前这类失败不落审计）。
- **Bridge token 撤销失效修复**：`refresh_bridge_state` 此前在「DB 读出为空 且 无静态 token」时跳过内存 map 更新——撤销**最后一台** bridge 后其 token 长期留在内存（直到重启或新增 bridge），被撤销的 bridge 持旧 token 仍能重新注册。现区分「合法空集」（写穿，撤销立即生效）与「DB 读失败」（保留旧 map，避免误踢全体）；`token_map()` 返回 `Result` 以支持该区分（12h rotate 宽限期语义原样保留）。
- **`bridge join` 复活旧 token 修复**：`join` 此前不清 `previous_token_hash`——先 `rotate` 再 `remove` 再 `join` 后，rotate 掉的旧 token 在 12h 宽限期内被「复活」。现 `join` 一并清空 `previous_token_hash` / `rotated_at`。
- **错误信封与分类统一**：`get_recording` / `list_recordings` 的错误信封统一为 `{"ok": false, "error": ...}`（可被 `enrich_error` 补全 `error_code`/`recovery_hint`/`retryable`）；错误分类器 `PATH_TRAVERSAL` 分支新增匹配 `path outside recordings directory`。

### Removed
- **两个从未生效的配置面**：`file_transfer.max_download_concurrency`（下载为单流串行，不存在"并发下载"概念）与 inline `bridges:` 的 `tags`/`labels`（标签归属 `hosts.yaml` / `host_set_meta`，此处从未被读取）。删除后旧配置仍可正常解析（serde 忽略未知键，已有回归测试锁定）。
- **为已证伪假设写的机制**：`freeze_watchdog`、XTVERSION 探针、osascript 注入 Ctrl+Shift+R、RIS、`0x04` repaint 通路、stdout 停摆取证 dump。根因已定位为滚动区域泄漏，该链条既无效又有害（清屏、抢焦点、制造 keyframe 洪流）。

### Changed
- **MCP 工具 schema 补齐机器可读元数据**：68 个工具的 87 个参数补上 `"default"` 键，取值一律以各 handler 的 `unwrap_or(...)` 实际回退值为准（如 `session_name="clum"`（40 处）、`exec.timeout_ms=600000`、`stream_pane.timeout_ms=10000`、`batch_exec.concurrency=5`、`deploy_bridge.concurrency=3`、`split_pane_with.shell=true`、`respawn_pane.kill=false`、`collect_until_exit.starting_at="now"`、`search_recordings.offset=0` 等）；并为原本**完全缺失** `"required"` 键的 3 个全可选工具（`host_filter` / `audit_query` / `list_recordings`）补 `"required": []`。`default` 为纯客户端注解，运行时行为不变——此前默认值仅存在于 description 散文，无法被机器校验，`audit_query.limit` 因"省略即返回全部"的语义而刻意不加默认值。
- **`deploy/deploy-bridge.sh` 的 `CLUM_SERVER_ADDR` 不再有隐式默认值（breaking）**：此前 hub 模式在未设置该变量时会静默回退到硬编码的内网地址，现改为必填——未设置立即报错并给出用法提示。连带清理仓库内其余内网地址残留：`config/bridge.env.example`、`server_config.rs` 的字段文档示例、`deploy/generate-certs.sh` 的 usage 示例均改为通用占位符。`just deploy-bridge` 的 hub 模式现在需要 `CLUM_SERVER_ADDR=<server>:9788`（direct 模式不需要）。
- kitty keyboard 过滤器保留为 **opt-in**（`CLUM_KITTY_FILTER=1`，默认关闭）。
- 保留（有实证支撑，勿删）：bridge 对 daemon 订阅静默停推的自愈（`RAW_ECHO_TIMEOUT_MS` / `RAW_IDLE_RESUBSCRIBE_MS`）、bridge 的 send_text IPC 挂死看护（`SEND_TEXT_TIMEOUT` 强制重连，输入通路挂死后唯一恢复手段）。

### Docs
- **`AGENTS.md` 项目结构**：移除指向项目内 `.opencode/skills/`、`.qoder/skills/` 的行（前者为空目录、后者被 `.gitignore` 忽略，均非仓库内容），改为指向根 `SKILL.md`，并注明 clum-mcp skill 安装到全局 `~/.config/opencode/skills/clum-mcp/`。
- **`clum-docs/DEPLOY.md`**：修复 §5「MCP Server CLI 参数参考」表格排版——3 个引用块原先插在表格中间，使 13 项参数失去表头而无法渲染，现移至表格之后；删除故障排查表中指向已删除文件 `config/rmux.conf` 的括注（该文件已随 `aa11571` 移除），passthrough 说明改为「由 daemon 启动参数决定，项目内无独立 rmux 配置文件」。
- **bridge 升级路径的文档缺口**（本次实操暴露）：`TOOLS.md` 的 `deploy_bridge` 补两条警告——`binary_path` 是 **Server 文件系统**路径（传客户端路径实测报 `binary not found`），且该工具**不做备份、直接覆盖**；`DEPLOY.md` §3「更新 bridge」重写为两种方式（推荐 `deploy_bridge` MCP 工具 / 无 Central Server 时 SSH 手动），并修正原 SSH 示例**漏 `chmod 755`** 会让 systemd 以 `Permission denied` 静默失败的问题。
- **`SKILL.md` 新增强制规则 9「MCP 工具调用必须串行」**：HTTP 传输下并发调用多个 clum MCP 工具会返回 `Unexpected message, expect initialize request`（实测 9 个并发 `session_create` 有 5 个失败）；批量操作应改用单个工具内置的批量能力（`batch_exec` / `batch_send_keys` / `batch_upload` / `batch_download` / `deploy_bridge`）。

## [0.18.0] — 2026-09-14

### Added
- **PTY 录制加密**：bridge 端录制改为加密信封格式（明文 `clum-enc` 头行 + 加密的 asciinema v2 内容）——X25519 ECDH 信封封装 per-recording DEK + 分块 AES-256-GCM。公钥由 Server 在 bridge 注册（`register_ack`）时下发；keyring 持久化为 `current.key`（0700 目录 / 0600 文件）。`search_recordings`/`get_recording`/`list_recordings` 自动解密。设计文档 `clum-docs/recording-encryption-design.md`（v2.2，标注已实施）。
- **审计哈希链（tamper-evident）**：`audit_events` 新增 `prev_hash`/`entry_hash` 前向哈希链（`chain.rs` 长度前缀 payload 编码，不经 serde，写入与校验两侧共用同一实现；幂等迁移，旧行不回填、不参与校验）；新增 `clum-mcp audit verify` 子命令（全链重算 + 链头输出，非零退出码报首个断点，对被篡改数据报告 BROKEN 而非 panic）；cleanup 删除哈希行时先探测链尾并记录 `audit_chain_checkpoints` 断点再删除（管理删除承认机制）+ 删除后自检 warn。建链统一在 MCP 侧（中央库单点串行写入，天然全局有序），bridge 无改动。链保证"存在的内容未被改"（篡改/删行/塞垃圾 prev_hash 均 verify 可检），不保证"该发生的都已记录"（fail-open 债务另计）；整库回滚/重算整链的检测靠链头外置比对（verify 输出 chain head，外置自动化为后续批次）。**已上线生产并完成 T1–T6 篡改演练**（生产数据副本：改内容/删中间行/垃圾 prev/类型混淆/改脸重算五类全数检出并精确报点；checkpoint 伪造窗口复现已知披露边界并确认 segments/链头双指纹），安全语义详见 SECURITY.md「Audit Hash Chain」与 INVARIANTS §8 演练注。


### Fixed（评审收尾）
- **生产实测语义核准（全功能测试发现，文档同步对齐）**：`shell_command` 实际仅适用于 **dead pane**——idle 交互 shell 也被 daemon 视为活进程拒绝（`PANE_BUSY`），无 kill 选项，替换活进程须用 `respawn_pane(kill=true)`；`respawn_pane` 无 `command` 参数时**原样重跑该 pane 当前的进程规格**（非回退默认 shell）；`break_pane` 返回体 `pane_id`/`window_index` 未回填（known issue，以 `pane_info` 确认归属）；`cmd_escape` 需真实 TTY，bridge 自动化上下文回报 `open terminal failed: not a terminal`（`exit_code:1`）。schema/TOOLS/SKILL（PANE_BUSY 行）/INVARIANTS（§2/§3 实测核准注）同步更新，TOOLS.md `cmd_escape` 限制注与 `break_pane` 返回注新增。
- **评审发现的同步遗漏**（5 处）：`scripts/mcp_smoke.py` 的 tools/list 计数断言 69→68（删 `session_detach` 后原断言必失败）；`.opencode/skills/clum-mcp/SKILL.md` 同步幂等工作流（操作流程与示例两处 "先 attach 后 create"）+ `recovery_hint` 示例改为英文实际值 + `SESSION_EXISTS` 表标注 MCP 路径不可达（`.qoder/skills` 副本被 .gitignore，需手动同步）；`scripts/mcp_remote_test.py` 头部注释对齐幂等语义；SECURITY.md Bootstrap 反代备注修正为与实现一致——护栏只认 TCP/UDP 对端地址、不消费 X-Forwarded-For/PROXY protocol，bootstrap（空库）窗口内禁止置于反代后（原文"preserve the real client address"的缓解凭现有实现不可达成）。
- **文档对齐 pass（按"工具面冻结"决策校正表述）**：`GROUP_SCOPED_TOOLS` 相关表述统一为"清单锚点 + debug 自检，非运行时拦截"（`tools/mod.rs` 注释 / CHANGELOG / INVARIANTS §6）；INVARIANTS 新增 **§13 工具面冻结**不变量（68 个，不再扩张，后续以质量与减法为主线）；`error-code-design.md` `PANE_BUSY` 行补记完整稳定消息（rmux-proto `PANE_STILL_ACTIVE_MESSAGE = "pane still active; use -k to force respawn"`，2026-09-13 加回归测试）；TOOLS.md 错误码表 `SESSION_EXISTS` 标注对 MCP 路径不可达（与 SKILL.md 对齐）。

### Security
- **审计数据库属主权限收紧**（`clum-mcp/src/audit/mod.rs`）：打开 audit.db 及其 `-wal`/`-shm` 兄弟文件时强制 owner-only（0600），越权模式直接报错。
- **search_recordings 组隔离修复（越权）**：受限 group 的 API Key 此前调用 `search_recordings` **不传 host 参数**时，可解密检索**所有主机**的终端会话录制——`audit_query`/`list_recordings`/`get_recording` 均有组过滤，唯独 `search_recordings`（`tools/mod.rs` 分发处）遗漏。现于分发层强制 caller-group 过滤：组内无主机返回同构空结果（语义对齐 audit_query 的"空过滤会匹配全部事件"注释）；显式传 host 的场景由既有 `authorize()` 覆盖。新增 `GROUP_SCOPED_TOOLS` 清单锚点（文档对照 + `debug_assert` 自检防清单名写错；注意其非运行时拦截——组过滤的实际强制在各工具分发分支内实现）及回归测试（含走完整 `execute_tool` 分发的集成级用例：受限 ctx 无 host 参数只返回组内主机录制）。可选 host 过滤参数从此**不论出现在哪个工具都不能作为授权边界**。
- **bootstrap 模式环回护栏**：API key 库为空（全新部署，从未 `agent add`）时，非回环连接不再自动获得超管身份——回环连接（127.0.0.0/8、::1、IPv4-mapped）保持原放行语义供服务器本机完成初始化，非回环请求必须持有效凭证（bridge/download token 的 `/releases` 部署下载路径不受影响），否则 401。HTTP 面（`auth_middleware`）与 QUIC 面（`agent_connect`）同步加固；serve 改用 `into_make_service_with_connect_info` 注入对端地址（已实测 axum_server 0.7 运行时注入生效）；启动与首命中输出 `[BOOTSTRAP]` 告警。空库=管理员的 bootstrap 设计意图不变，环境假设改由机制保护。SECURITY.md 新增 Bootstrap mode 小节，DEPLOY.md 认证模式同步。

### Changed
- **recovery_hint 英文化**（`clum-mcp/src/error.rs`）：19 条 recovery_hint（18 具名 code + 兜底 UNKNOWN）从中文统一为英文，与英文 instructions/工具描述一致——错误码名、`error` 原文、retryable 语义全部不变（retryable=true 仍仅 BRIDGE_UNREACHABLE/CONNECTION_LOST/CONNECT_TIMEOUT）。中文断言测试同步更新（含任务清单未点名的一处 `contains("分组")` 残留断言）。
- **shell_command/SESSION_EXISTS 契约描述修正**（schema 只改文字，零实现改动）：
  - shell_command 描述中"behavior depends on the rmux daemon"的模糊表述改为确定性事实：rmux daemon 以稳定消息 `pane still active; use -k to force respawn`（rmux-proto `PANE_STILL_ACTIVE_MESSAGE`）拒绝替换运行中前台进程，归类 `PANE_BUSY`——`error_code.rs` 补该完整文案的回归测试。
  - session_create 描述去掉"已存在返回错误"（与桥侧 `CreateOrReuse` 幂等实现矛盾），改为幂等语义；`session_attach` 描述改为可选存在性检查；server instructions 中"必须先 attach 探测"的陈旧工作流指引同步修正。`SESSION_EXISTS` 错误码对 MCP 路径不可达，按"只增不改"原则保留。

### Removed
- **移除 `session_detach` 工具（breaking）**：与 `session_attach` 桥侧实现逐字相同（均为只读存在性检查），为误名冗余工具。存在性检查请改用 `session_attach`（TOOLS.md 已留迁移提示）。`AuditAction::SessionDetach` 枚举保留（历史审计数据兼容）。MCP 工具数 69 → 68，README/TOOLS 计数同步。

### Docs
- SECURITY.md 曾声明 PTY 录制为明文存储并界定审计脱敏边界；同日随后落地录制加密，取代该声明（SECURITY.md 已更新为加密表述）。
- SKILL.md：移除 wait_for_bytes 过期的"timeout_ms 未强制生效"警示（0.17.1 起已端到端强制）。
- 新增 `clum-docs/INVARIANTS.md`：13 条设计不变量（bootstrap 语义、exec/shell_command 双通道威胁模型、daemon 运行中进程拒绝、session_create 幂等、错误码只增不改、组隔离工具清单、QUIC-only、审计 fail-open 现状、录制不脱敏边界、执行状态远端化、单实例部署边界、rmux-sdk 依赖集中、工具面冻结）+ "不再重复踩的坑"来源清单。
- README/README.zh：Server Management 节补 bootstrap 模式说明（空库时回环=超管、非回环拒绝、创建首个 Key 解除）。

## [0.17.1] — 2026-09-10

### Added
- **exec 命令注入防护**：`exec` 强制校验命令参数——含换行/回车及危险控制字符（`\x00`-`\x1f`、`\x7f`）直接拒绝并提示改用 `shell_command`；管道/重定向/操作符（`|`、`>`、`<`、`&&`、`||`、`;`）告警但放行（向后兼容既有工作流）。`shell_command` 作为复杂命令的安全通道，内部经 rmux SDK 安全转义执行。SECURITY.md 同步记录。

### Security
- **exec 门控 fail-closed**：terminal_state 预检失败（快照检测不可用或传输错误）时 `exec` 一律拒绝执行（`refused: true`），不再放行——**废除 0.17.0 中的"检测失败则放行"向后兼容策略**。新增 `exec_send_refuses_when_terminal_state_missing`、`exec_send_refuses_on_precheck_transport_failure` 回归测试。
- **exec keys 控制字符修复**：sentinel 包装序列误用双反斜杠（发出字面文本 `\x15` 而非 Ctrl-U 清行控制字符），破坏 exec marker 机制，已恢复与 0.16.x 一致的单反斜杠字节，新增回归测试 `exec_send_keys_use_real_control_characters`（断言首字符为 `\u{15}` 真实控制字符、含真实换行、无字面 `\\x15` 残留）。

### Changed
- **wait_for_bytes 超时强制执行**：`timeout_ms` 现已透传至 bridge 并由 `tokio::time::timeout` 包装强制生效，默认 600000ms（新常量 `DEFAULT_BYTES_WAIT_TIMEOUT_MS`，与 exec 家族默认一致）；超时/中断路径经 `fill_partial_fields` 统一回填已捕获的 partial_output。此前 `timeout_ms` 声明了但从不生效，可能无限等待。协议默认值在 MCP 工具层与 bridge 代理层统一为同一常量。
- **deploy_bridge 拒绝归因**：exec fail-closed 门控拒绝独立归因为 `status: exec_refused`，不再与 `first_time_deploy` 等部署状态混淆。

### Docs
- README ×2「内置安全防护」与 exec 安全检查说明、TOOLS.md、terminal-state-design.md、SKILL.md ×2 与 fail-closed 行为同步；TOOLS.md 移除 wait_for_bytes「timeout_ms is currently NOT enforced」警示并补默认值说明。
- 0.17.0 条目中"与 exec 预检『检测失败则放行』的向后兼容策略一致"的表述自本版本起失效（fail-closed 已取代之）。

## [0.17.0] — 2026-08-27

### Added
- **敏感输入审计脱敏**：`send_keys`/`send_text`/`broadcast_keys`/`batch_send_keys` 新增 `sensitive` 参数；终端处于 `password` 状态时发送的输入无条件自动脱敏为 `[REDACTED:N bytes]`（附服务端提取的提示行上下文），审计事件带 `redacted` 标志（`audit_events` 新增列，旧库幂等迁移）。
- **bridge 注入前状态上报**：`send_keys`/`send_text`/`broadcast_keys` 响应新增 `pre_terminal_state` 与 `prompt_line` 字段（注入前快照检测）；发送失败时同样返回，确保失败的发送也能被审计脱敏。

### Changed
- **密码提示工作流政策**：exec 引导文案、MCP server instructions、SKILL.md 三处统一为"默认人类交接（`clum-cli term` 自输）→ 兜底脱敏输入（`sensitive=true`）→ 禁止自动注入/索要密码"。

### Security
- 修复审计日志明文记录密码的问题（4 个输入工具）。设计要点：password 状态无条件脱敏（无关闭开关），调用方 `sensitive=true` 声明兜底。
- 自动脱敏边界：终端快照不可用（检测失败）时无法识别 password 状态，自动脱敏降级为不脱敏——与 exec 预检"检测失败则放行"的向后兼容策略一致；调用方显式传 `sensitive=true` 可确保无条件脱敏。

### Docs
- 文档目录迁移：`docs/` → `clum-docs/`，README/CONTRIBUTING 引用与 `.gitignore` 规则同步更新（本地参考文档与 AI 计划文档保持不上传）。
- README×2「内置安全防护」与 SECURITY.md 新增敏感输入脱敏说明。

## [0.16.0] — 2026-08-19

### Added
- **审计与日志关联（operation_id）**：每次 MCP 工具调用生成一个 `operation_id`（UUID v7，含毫秒时间戳、单调递增、SQLite 索引友好），同时写入审计事件（`audit_events.operation_id`）与日志单行摘要（`op=... tool=... result=... duration_ms=...`）。排查时用同一 ID 即可在 `audit_query` 与 `journalctl` 之间定位同一次操作的全链路记录。
  - `audit_query` 结果新增 `operation_id` 字段。
  - 旧审计库自动迁移（幂等 `ALTER TABLE` 加列），历史事件为 NULL。
  - 系统级事件（AgentRelay / ConfigReload / CLI 审计）不生成 op，保持 NULL——op 只标记「AI/人发起的工具调用」。
- **clum-mcp 日志级别可调**：新增 `--log-level`（trace/debug/info/warn/error，`RUST_LOG` 环境变量优先），对齐 rmux-bridge 已有的 EnvFilter 机制。
- **CLI AI 面板增强**：`@analyze` 注入 host 上下文（当前主机/会话信息，提升 AI 诊断准确率）；新增 `Ctrl+C` 停止当前 AI 生成（不退出面板），长响应可随时中断重问。
- **bridge 主题化 zsh 提示符识别**：agnoster/p10k 等以 `➜`/`❯` 开头的 prompt 识别为 `Ready`（原判 `Unknown`，exec 安全检查会拒绝执行）。`➜`/`❯` 出现在命令输出行中部不误判；cursor_col=0 二次验证对主题化 prompt 照常生效。

### Fixed
- **HTTP 模式强制 TLS（fail-closed）**：`--server-cert`/`--server-key` 任一缺失时启动直接失败退出，不再降级明文 HTTP——消除 HTTP 降级导致的 MITM 攻击面（与 DEPLOY.md 既有表述对齐）。
- **bridge 断开原因记录**：QUIC 连接关闭原因不再静默丢弃，记录到日志，断连排查不再靠猜。
- **unescape_keys 非两位 hex 修复**：`\x4`/`\xzz`/`\x` 等不完整转义原样保留（不吞字符、不注入 NUL 字节），避免畸形输入破坏命令序列。

### Changed
- **MCP 工具描述重写（面向 AI 决策）**：优化全部工具描述的"何时用/何时不用/参数语义"，send_keys 指引加固（建议优先用 exec、明确 pane_id 语义与危险场景），提升 Agent 工具选择准确率。

### Quality
- 测试补全（三个模块）：RateLimiter（rate=0 无限速、初始满桶、token 补充、并发无死锁、全局桶共享/per-stream 独立）、batch 工具（空 hosts、缺失必填参数、未知主机 per-host 错误聚合）、exec（unescape 转义矩阵、exit_code 解析、max_lines 截断、sentinel 回退、terminal_state 安全拒绝矩阵、send_keys 失败透传）。

### Docs
- CHANGELOG 记录 operation_id 与 --log-level；DEPLOY 补日志配置说明。
- SKILL.md 补充二进制可执行权限检查流程（clum-cli push 保持 644、mv 后无 x 位、systemd 静默失败排查）。
- 生产就绪评估文档修正。

## [0.15.0] — 2026-08-17

### Added
- **拥塞控制自适应（BBR/CUBIC）+ 显式覆盖**：解决公网链路带宽打满时 QUIC 丢包导致传输断连的问题（TCP/scp 打满不断、QUIC BBR 打满不退避）。
  - 默认 `auto`：按连接目标地址自动判定——内网（RFC1918/loopback/link-local/IPv6 ULA）用 BBR 保持最大吞吐，公网用 CUBIC 在丢包时主动退避（行为接近 TCP，稳定不断连）。
  - 显式覆盖优先级高于 auto：`clum-cli --cc bbr|cubic|auto`（CLI，含 `CLUM_CC` 环境变量）；server 端 `CLUM_CC`（env，控制 server→bridge 中继发送段）；bridge 端 `BRIDGE_CC`（env，控制注册连接与直连监听段）。
  - server 监听端按对端地址动态判定（`Incoming::accept_with` 选择 BBR/CUBIC server config）。
  - 新增 `clum_core::quic::CcKind`（`Auto`/`Bbr`/`Cubic`，实现 `FromStr` + `from_env`）与 `is_private_network` 公共 API。
- **MCP 文件传输默认限速改为 0（无限速）**：`server-config.yaml` 的 `file_transfer.upload/download_bandwidth_mbps` 默认值从 70 Mbps 改为 0。原 70 Mbps 默认限速的唯一动机是"防止公网带宽打满导致断连"，已被 CUBIC 丢包退避替代（且硬限速会把高带宽链路白白限制在 70 Mbps）。需要显式限速的用户仍可配置该字段。



### Fixed
- **录制 push 通道推送半成品**（`rmux-bridge/register.rs`）：`scan_cast_files` 仅按 `*.cast` 后缀扫描，不区分录制是否完成——录制中的文件（无 `.meta`，`.meta` 仅 finalize 时生成）会在 30s push 周期内被当作已完成推送给 server，推过即记录不再重推，完整版只能依赖 pull 兜底。实测 server 端 97 个录制中 49 个缺 `exit` 事件（半成品）。修复：只推送「有 `.meta` 且 `synced=false`」的已完成文件，与 `list_unsynced` 语义对齐。
- **录制 pull 兜底通道空转**（`clum-mcp/recording_sync.rs`）：`sync_all_hosts` 只遍历 `router.list()`（hosts.yaml 静态主机），纯 enrolled 部署（`hosts.yaml: []`，桥全部动态注册）时遍历空列表，pull 通道从未拉取，半成品对应的完整版永远无法补拉。修复：`merge_sync_hosts` 合并 enrolled bridges（`registry.list()`）与静态主机并集，静态配置优先、按主机名去重；enrolled 合成主机无 `bridge_addr/token`，走已注册 QUIC 连接。
- **录制下载协议错位**（`clum-mcp/recording_sync.rs`）：`download_recording` 按 `[status][8B size][32B sha256][data]` 解析，但 bridge 端 `download_file_quic` 响应**不含** 32B sha256——每个文件前 32 字节被当作 sha 吞掉，`read_exact(file_size)` 读不满报 `stream finished early`，下载全部失败。修复：去掉 sha 读取，文件完整性由调用方按 `list_unsynced` 返回的 `expected_sha` 校验（`sha256` 不匹配仍会跳过）。
- **recording sync 周期错过时背靠背补发**（`clum-mcp/recording_sync.rs`）：`run_sync_loop` 的 `interval` 未设置 `MissedTickBehavior`（默认 `Burst`）——单轮 `sync_all_hosts` 执行超过周期（300s）时 tick 立即连续补发，大量 unsynced 下载会把多轮 sync 挤在一起背靠背运行。修复：改为 `Skip`（错过即跳过，等下一个周期），与 `interactive.rs` / `tui` 的既有处理一致。

## [0.14.0] — 2026-08-14

### Added
- **`batch_send_keys` MCP 工具**：多主机并发发送按键（投递确认语义，fire-and-forget），发完即返回、不等待命令执行结果。补齐「跨主机 + fire-and-forget」空缺（`batch_exec` 同步等待、`broadcast_keys` 仅单主机多 pane）。结果用 `capture_pane` / `wait_for_text` 逐台查。
- **`clum-cli term` 自动创建会话**：`term <host> --session <name>` 在会话缺失时自动创建 detached 会话（原报错退出），中央 server 与直连模式均支持。
- **移除文件传输 2GB 硬上限**：clum-mcp 的 `file_upload` / `file_download` 不再限制单文件大小（删除 `MAX_FILE_SIZE` 常量与检查）。

### Changed
- **错误码系统重构（治本）**：
  - 分类逻辑下沉到 `clum_core::error_code` 共享（19 个稳定错误码），MCP 与 bridge 两端分类永远一致。
  - bridge 响应出口（`send_response`）自动注入 `error_code`；MCP 侧 `enrich_error` 优先采用桥侧码并补齐 `recovery_hint` / `retryable`——所有错误信封三件套保证完整，双向协议兼容（旧 MCP 忽略新字段，旧 bridge 由消息分类兜底）。
  - 新增错误码：`CONNECT_TIMEOUT`（连接超时，可重试）、`CLI_FAILED`（bridge rmux CLI 回退失败）、`PROTOCOL_ERROR`（帧协议错误）；错误码只增不改。
  - 修复 `invalid pane_id` / `invalid source_pane_id` / `invalid target_pane_id` 等 30+ 处高频错误从 `UNKNOWN` 归入 `PANE_NOT_FOUND`。
  - 修复 `host 'x' not found in enrolled bridges` 归入 `HOST_NOT_FOUND`、`path contains null byte` / `directory too deep` 归入 `PATH_TRAVERSAL` 等漏匹配。
  - 修复 `batch_*` / `deploy_bridge` 空 hosts 返回 `ok:true + error` 的语义矛盾，改为 `ok:false`（`INVALID_PARAMS`）。
  - 修复 `resolve_pane_id` 假透传（`[UNKNOWN]` 前缀包装实为重分类），直接透传原始消息。
  - 参数值域错误采用锚定匹配（`must be 0-65535` 等），避免误伤状态类消息。
  - 文档：`docs/TOOLS.md` 错误码表同步（+3 码、AUTH_FAILED/TIMEOUT 描述修正、deploy status 说明）；新增 `docs/error-code-design.md` 方案文档。
- **bridge 会话默认工作目录**：新建 session 的默认 cwd 从 `/` 改为用户家目录（HOME），覆盖 MCP `session_create` 与 CLI `term` 全部入口。

### Fixed
- **bridge SIGTERM 优雅关闭**：收到 SIGTERM 主动向 server 发送 CONNECTION_CLOSE 帧并 flush，server 立即 unregister——`systemctl restart rmux-bridge` 不再因旧连接等待 120s idle timeout 而出现 duplicate 注册窗口。
- **bridge enrolled 模式不再启动本地 QUIC listener**：仅直连模式（未配置 server_addr）监听 9778，消除多余端口占用与攻击面。
- **录制链路静默失败**：`cast_recorder` 的 fsync/flush、`register` 的 save_pushed、`interactive` 的录制目录权限设置，失败从 `let _ =` 静默忽略改为 `tracing::warn` 记录，避免录制数据丢失、重启重复推送、目录权限过宽。
- **多处 panic 风险消除**：`build_transport_config` 的 idle_timeout VarInt 溢出 expect 改返回 `Result`；MCP `router` 锁中毒 expect 改为 `into_inner()` 恢复；`getrandom` CSPRNG 失败从 expect 改为错误传播（`generate_bridge_token`/`generate_key` 返回 `Result`）；bridge 注册循环 `reg_handle.await` 不再忽略；CLI `transfer` 的 `unreachable!` 改为优雅降级。
- **文件传输错误信封缺失**：bridge `handle_upload_quic` / `handle_download_quic` 在 `sanitize_path` 拒绝（路径穿越等）时直接 bail 不发送错误响应，MCP 端读到 EOF 归为 `UNKNOWN`。改为发送错误信封（0x02 + 消息），MCP 端 `upload_single`/`upload_dir` 解析 0x02 分支，`PATH_TRAVERSAL` 等错误码正确传播。
- **下载 local_path 未校验路径穿越**：MCP `download_file`/`upload_file` 的本地路径（server 侧）含 `..` 未拒绝（可写入任意路径）。新增 `sanitize_local_path`（拒绝 `..`/null byte，规则与 bridge `sanitize_path` 一致）并在入口校验。

### Refactored
- **帧协议收敛**：`read_frame`/`write_frame`（LE32 长度前缀 JSON 帧）从 clum-mcp 与 rmux-bridge 两处逐字节相同的实现提取到 `clum_core::quic`，wire 协议不变。
- **`SessionTracker` 封装**：`session_state`/`session_counts` 的类型重复在 main（直连）与 register（注册）两处收敛为单一 struct。
- **常量统一**：1MB 传输缓冲（`COPY_BUF_SIZE`）4 处重复定义收敛到 `clum-core`；30s/60s/10min 超时默认值 13 处 magic number 改为 `DEFAULT_WAIT/COLLECT/EXEC_TIMEOUT_MS` 命名常量。

## [0.13.0] — 2026-08-13

### rmux 0.10 升级
- **rmux-sdk 0.9.1 → 0.10.0**：wire protocol 5→8（硬切断），daemon 与 bridge 必须同步升级；升级会重启 daemon，**所有 rmux session 丢失**。
- **stream_pane 迁移 recover_output**：lag/resize/清屏/parser 过期后自动 in-band rebase 修复，不再丢输出。
- **collect_until_exit**：0.10 内部输出采集机制增强（代码零改动）。
- **部署脚本固定 RMUX_VERSION=0.10.0** + helper 完整性检测（`rmux list-commands`）+ 版本验证，修复"只拷 bin 二进制缺 libexec helper"导致的 term 连上即退问题。

## [0.12.0] — 2026-08-13

### Added
- **`clum-core::backoff`：统一 Full Jitter 退避原语**（`FullJitterBackoff`，基于 `fastrand`，零额外传递依赖）。公式 `sleep = random(0, min(cap, base * 2^attempt))`，含溢出防护（checked_shl + saturating）、成功后 `reset()` 归零、`with_seed` 确定性测试构造。消除多实例同步重连的惊群效应。

### Changed
- **全项目退避统一为 Full Jitter**（替换 5 处手写指数退避，参数逐处对齐）：

| 调用点 | base → cap |
|--------|-----------|
| bridge 注册循环（`register.rs`） | 500ms → 30s |
| MCP QUIC 连接重试（`transport.rs` `with_retry`） | 500ms → 8s（原无封顶，新增） |
| CLI `forward` 重连（`forward.rs`） | 1s → 30s |
| CLI `term` 重连（`tui/mod.rs`） | 1s → 30s |
| `exec` 断连续等（`tools/exec.rs`） | 500ms → 5s |

  所有调用点保留原有语义：成功重置退避、`forward` 的 `--give-up-after` 总超时裁剪、`exec` 的 deadline 预算裁剪、`with_retry` 的 `max_retries` 计数。
- **bridge 交互会话按 client_id 隔离**（`interactive.rs`/`register.rs`）：新增 `SessionCounter` 跨连接共享活跃连接计数，连接断开时若会话仍有其它活跃 client 则跳过 layout restore，避免 even-vertical 重排误伤其它连接的显示；recording 文件归属按 client 隔离。

### Fixed
- **CLI term（Windows）**：进程退出检测与 pane 恢复相关修复。

### Docs
- CHANGELOG：记录 0.12.0 Full Jitter 退避统一改造与交互会话隔离。

## [0.11.0] — 2026-08-11

### Added
- **文件传输带宽限速**：`clum-core::rate_limiter` 新增 token-bucket 限速器（`RateLimiter`/`BandwidthLimiter`，AtomicU64 实现，零依赖），以 1MB chunk 粒度注入所有 copy/recv 循环：
  - **MCP**：`file_upload`/`file_download` 新增 `bandwidth_limit_mbps` 参数（0=不限速，默认取服务端配置）。
  - **CLI**：`push`/`pull` 新增 `-B/--bw-limit <Mbps>`（默认 0=不限速）。
  - **服务端配置**：`server-config.yaml` 新增 `file_transfer` 节——`upload/download_bandwidth_mbps`（**默认 70Mbps**，防止公网带宽打满导致断连）、`global_*_bandwidth_mbps`（全局聚合限速，0=不限）、`max_upload_concurrency`（默认 16）。
  - 优先级：CLI/MCP 显式传值 > 服务端配置 > 不限速；`None/0` 向后兼容。
- **`search_recordings` MCP 工具**：全文搜索 asciinema 录制内容，支持 substring/regex 匹配、ANSI escape 剥离、上下文行输出，按 host/日期范围/session/事件类型（输入/输出）过滤；逐行流式扫描，解析失败行跳过不报错。用于回答"这条命令什么时候跑的 / 这个错误在哪出现过"，与 `audit_query`（谁做了什么）互补。

### Changed
- **CLI**：`upload`/`download` 子命令重命名为 `push`/`pull`（旧名保留为 alias，现有脚本不受影响），transfer 用户可见字符串、README、TOOLS.md、SKILL.md 同步。

### Removed
- **移除全部 yunying 遗留兼容层**（0.10.0 过渡期正式结束）：
  - `YUNYING_*` 环境变量 fallback（bridge/cli/clum-core 三处）。
  - `/etc/yunying/token` 文件路径 fallback。
  - QUIC ALPN 仅保留 `b"clum"`，移除 `b"yunying"`。
  - 删除死代码 `inject_env_fallback`。
  - ⚠️ **破坏性变更**：升级前必须先升级所有 bridge 到 0.10.x，否则旧 bridge 直连新 server 将 `QUIC handshake failed`。

### Fixed
- `ai_panel.rs`：`unwrap()` 改为防御式 `if-let`，避免异常路径 panic。
- **CLI push 目录路径报错**：`push` 的远端目标以 `/` 结尾（如 `/tmp/`）时，旧实现把目录路径原样传给 bridge，bridge 无法将临时文件 rename 到目录且不回传 status，CLI 误报 `stream finished early (0 bytes read)`。新增 `resolve_remote_file`——目标以 `/` 结尾时自动拼接本地文件名（对齐 scp 语义），并在 push 摘要中显示实际落盘路径。

### Quality
- 新增 GitHub Actions CI pipeline（`.github/workflows/ci.yml`）：`cargo check` / `cargo fmt --check` / `cargo clippy -D warnings` / `cargo test` 四 job。
- 测试补全 **+102 个**：api_keys +16、common +11、bridge_store +9、error +6、types +7（累计两轮共 +102）。
- `.opencode/skills/clum-mcp/SKILL.md` 增强：新增运维模式、执行验证、不二过、分阶段汇报、经验沉淀章节。

### Docs
- README/README.zh：`push`/`pull` 重命名与限速参数说明。
- docs/TOOLS.md：`search_recordings` 工具定义与 `bandwidth_limit_mbps` 参数同步。
- docs/DEPLOY.md：安装脚本 socket 检测与部署说明对齐。

## [0.10.2] — 2026-08-06

### Added
- **term**：断线检测（`conn.closed()`）与自动重连（1s→30s 指数退避），重连后回放 attach scrollback 恢复屏幕；AI 面板状态跨重连保留。
- **term**：读取 ctrl 流 `0x83 process_exited`，远端卸载（Ctrl+B D）或 pane 进程退出时干净退出并提示 `term: detached (exit code N)`，不再卡死。
- **clum-core::quic**：新增共享 QUIC 传输层（`build_transport_config`/`client_endpoint`/`connect_bridge`/`authenticate_bridge`），clum-mcp、clum-cli、rmux-bridge 统一复用，消除 6 处重复建连代码与参数漂移（窗口/BBR/keepalive 归一）。
- **CLI upload/download**：进度条（stderr 单行 10Hz 刷新，非终端静默）。单文件显示 `↑/↓ 文件名 [bar] % 已传/总量 速度`；目录上传为聚合进度条 + `(N/M files)` 完成计数；结束摘要升级为可读单位 + 耗时 + 速度。
- **目录下载并行化**：bridge 新增 `0x08` 清单流（只返回文件列表与大小），CLI 先拉清单再 16 并发逐文件下载，聚合进度条与上传样式一致（总量预知）；旧版 bridge 不支持清单流时自动回退串行下载。

### Changed
- **MCP 工具**：`session_name` 全部工具缺省默认 `"clum"`（原为必填报错），schema 移出 required，TOOLS.md 同步。
- **错误码**：`TUNNEL_DENIED` → `FORWARD_DENIED`（与 docs/TOOLS.md 及 `FORWARD_NOT_FOUND` 对齐）。
- CLI 直连 bridge 新增 10s 握手超时（原无限等待）。
- `forward_create` 建连不再挂保活 auth 流任务（握手完成即关闭）。
- `http_server.rs`：结构体 `YunyingServer` → `ClumServer`（0.10.0 改名遗漏清理）。
- `deploy/install.sh`：新增 rmux socket 自动检测（与 `deploy-bridge.sh` 逻辑一致，未检测到时回退 `/root/.rmux/rmux-0/default`），不再硬编码。
- `deploy/deploy-bridge.sh`：bridge.env 补写 `RECORDING_DIR=/opt/clum/recordings`，与 `install.sh` 对齐（此前缺失导致录制落入二进制同目录的默认路径）。
- download token TTL 接入 `server-config.yaml` 的 `token_ttl_hours`（默认 24h），不再硬编码 1 小时。
- justfile：移除 `update-all-bridges`（硬编码 IP 清单，改用 `deploy_bridge` MCP 工具）与 `deploy-mcp`（直接用 `bash deploy/deploy-mcp.sh`）。
- CLI 日志默认过滤 `quinn_udp=error`（UDP 背压 WARN 属正常重传，不再打断进度条），`RUST_LOG` 仍可覆盖。

### Fixed
- **bridge_store**：`list`/`token_map`/`get_all_host_meta` 去除 SQLite unwrap，异常时记日志并降级为空集（此前会导致 MCP server panic 或 token 刷新任务静默死亡）。
- **bridge 文件下载**：目录遍历改用 `symlink_metadata` 跳过符号链接，防止链接指向范围外的文件被带出。
- **deploy/install.sh**：`bridge.env` 创建后 `chmod 600`（此前全新安装为默认 umask 权限，token 可被本地任意用户读取）。
- README/README.zh：`connect` → `term` 重命名遗漏。
- docs/TOOLS.md：`list_recordings` 示例补齐 0.10.1 新增字段。
- `.qoder/skills/clum-mcp/SKILL.md`：`TUNNEL_DENIED`/`TUNNEL_NOT_FOUND` 更新为 `FORWARD_*`。

### Removed
- `scripts/migrate-to-yunying.sh`：agent-ops → yunying 时代的迁移脚本，已被 `scripts/migrate-to-clum.sh` 取代。

### Docs
- AGENTS.md：新增开发/测试隔离规则（测试必须用独立会话，严禁破坏默认 `clum` 会话）。
- 全面对齐文档与 0.10.0 实现：TOOLS.md（deploy_bridge `restart_sent` 状态、`FORBIDDEN` 错误码、`resolved_pane_id`/`auto_resolved`、tunnel `group` 字段）、terminal-state-design.md（§3.3 伪代码同步、新增 §4.6 exec 安全门禁）、connect-design.md（§6.2.2 过时标注）、DEPLOY.md（bridge.env 变量清单、socket 检测表述）、SECURITY.md（TLS 表述、HTTP 端点防护）、SKILL.md（`FORBIDDEN`/`UNKNOWN` 错误码）。

## [0.10.1] - 2026-08-06

### Changed
- **CLI**：`connect` 子命令重命名为 `term`，`--readonly` 改为 `--watch`。
- **replay**：基于 `avt` 虚拟终端的交互式回放，支持 seek（←→ ±30s）、调速（↑↓）、暂停（Space）。
- **replay**：默认 `idle_limit=0.5s`，自动跳过空闲段；状态栏显示 `HH:MM:SS` 格式时间和录制真实时间戳。
- **replay**：远程录制临时文件退出时自动清理。
- **term**：Ctrl+C 在普通模式下转发到远端（中断命令），`--watch` 模式下断开连接。
- **list_recordings**：增强返回字段，新增 `user`、`session`、`pane`、`started_at`、`duration_secs`。

### Fixed
- **connect.rs** → `term.rs`：文件名和模块引用重命名。
- `cargo fmt --all` + clippy 清理。
- `--watch` 逻辑反转修复。
- 测试断言 `TUNNEL_NOT_FOUND` → `FORWARD_NOT_FOUND`。

### Removed
- `docs/connect-design.md`（功能已内化到各文件）。

## [0.10.0] — 2026-08-04

**项目改名：yunying → clum**（沿革：agent-ops → yunying → clum）。这是一次破坏性改名，请仔细阅读以下迁移说明。

### Breaking
- **crate 与二进制**：`yunying-core/mcp/cli` → `clum-core/mcp/cli`；二进制 `yunying-mcp`/`yunying-cli` → `clum-mcp`/`clum-cli`。release 产物更名为 `clum-{macos-arm64,linux-x86_64,windows-x86_64}`。
- **MCP 客户端配置**：server key 建议从 `yunying` 改为 `clum`（工具前缀随之变为 `mcp__clum__*`），工具 `yunying_usage_rules` → `clum_usage_rules`。
- **环境变量**：`YUNYING_SERVER_ADDR/API_KEY/CA_CERT` → `CLUM_SERVER_ADDR/API_KEY/CA_CERT`。过渡期内旧变量仍作为 fallback 生效（启动时打印 deprecation 警告）。
- **默认会话名**：`yunying` → `clum`。远端已有的 `yunying` 会话保留不动。
- **远端路径**：`/etc/yunying` → `/etc/clum`、`/root/.yunying` → `/root/.clum`、`/opt/yunying` → `/opt/clum`、`yunying-mcp.service` → `clum-mcp.service`。部署脚本内置幂等迁移前奏（自动备份 + 原子替换）。
- **QUIC ALPN**：新标识 `clum`。**顺序铁律**：必须先升级中央 server（0.10 起双 ALPN 兼容 `clum`+`yunying`），再滚动升级 bridge/cli；新组件直连旧 server 会 `QUIC handshake failed`。

### Compatibility (transitional)
- Server 双 ALPN：接受 `clum` 与旧 `yunying`，未升级的 bridge 不断连。计划在所有 bridge 升级完成后的下一版本移除 `b"yunying"`。
- `YUNYING_*` 环境变量 fallback 与旧 token 路径 `/etc/yunying/token` 读取，计划随 ALPN 旧值一并移除。
- 已部署的 CA 证书（CN=yunying-ca）继续有效，不强制重签；新签发 CA 使用 CN=clum-ca。
- 历史审计日志（audit.db）原样迁移保留。

### Added
- `scripts/migrate-to-clum.sh`：本机 `~/.yunying` → `~/.clum` 数据目录迁移脚本。
- `clum_core::inject_env_fallback`：CLUM_*/YUNYING_* 环境变量兼容辅助函数。

## [0.9.2] — 2026-08-03

### Security
- **Bridge / Download token 权限收敛**：此前 bridge token 与 download token 验证通过后可访问全部非 `/mcp` 路由，包括 `/admin/download-token`（签发下载令牌）和 `/recordings/*`（**所有主机的终端会话录制**）。现收敛为仅 `/releases/` 前缀（部署产物），其余路径返回 403 并记录告警日志。
- **部署产物路径统一**：`/install.sh`、`/ca.crt` 移入 `/releases/` 下（根路径独立路由移除），一键部署 URL 变为 `https://SERVER:9788/releases/install.sh`。注意：已部署 bridge 不受影响（运行时走 QUIC）；重新执行一键部署时需使用新 URL，服务器 static_dir 中需将 `install.sh`、`ca.crt` 移入 `releases/` 子目录。
- **install.sh 去除 eval 注入面**：`eval curl ${AUTH}` 改为直接 `curl -H "Authorization: Bearer ..."` 调用。

### Added
- HTTP 认证中间件测试：白名单判定 + 各类凭证（API key / bridge token / download token / 无效凭证）的 403/401 行为，共 5 个用例。
- **clum-cli 文件传输增强**：`push`/`pull` 支持目录传输（目录上传逐文件并发 + `--exclude` glob 过滤；目录下载走 bridge 0x04 协议，相对路径做穿越校验），并改为 1MB 分块流式传输（不再整文件读入内存），输出含 SHA-256 校验。
- **yunying-cli tunnel 自动重连**：断网后本地端口保持监听，QUIC 连接死亡即时检测（idle timeout 3600s→60s）+ 指数退避重连（1s→30s）；`--give-up-after` 控制断网多久后退出（默认 2h，`0` = 永不退出）。

### Fixed
- **Bridge 轮换 token 内存生效**：此前 token 轮换只把新 token 落盘 `/etc/yunying/token`，运行中的 bridge 仍用启动时加载的旧 token 注册，Server 重启后触发 `unknown token` 失联。现 token 经 `Arc<RwLock>` 共享，轮换推送后立即在内存生效（不触发重注册），下次注册尝试即用新 token。
- **deploy-mcp.sh 不再覆盖远端 hosts.yaml**：此前会用本地占位文件无条件覆盖服务器上的权威配置；现仅在远端文件不存在时创建空文件。

## [0.9.1] — 2026-08-03

### Added
- **Group 隔离（RBAC）**：API Key 绑定 group（`agent add --group <g>`），Server 侧统一鉴权。组内 Key 只能访问本组主机，`host_list`/`host_filter`/`audit_query`/`list_recordings` 自动过滤，隧道按组隔离，`reload_config`/`host_set_meta` 仅超管可用。无 group 的 Key 为超管（向后兼容）。CLI 数据面（QUIC agent_connect）同步强制执行。
- **Bridge 超时自动重连**：`ProtocolProxy` 包裹 `RwLock`，rmux SDK 连接超时后自动重连（generation 防并发重复重连）。
- **QUIC 传输调优**：Bridge 客户端增加 idle timeout 120s、keep-alive 15s、BBR 拥塞控制、16MB 收发窗口；Server 端同步 idle timeout。
- **Recording sync 连接复用**：录制同步优先使用 BridgeRegistry 已注册连接，避免每次同步新建 QUIC 连接（未注册主机回退直连）。

### Fixed
- **Schema 审计修正**：修复 4 个 bug（`split_pane_with` 缺少 direction required、`respawn_pane` env 类型错误等）、7 处描述不准确；Skill 精简；路由改为 registry-first。
- **deploy_bridge 验证可靠性**：移除重启后的重连 + `systemctl is-active` 验证循环（与 bridge 重连过程竞态），改为直接返回 `restart_sent`；`host_list` 的 `online` 从硬编码 `true` 改为实时连接状态（`close_reason().is_none()`）。

### Changed
- **`agent add` 必须显式指定权限**：`--group <g>`（受限 Key）或 `--admin`（超管 Key）二选一，不指定直接报错，防止误建超管 Key。
- **部署路径调整**：`deploy-bridge.sh` 和 `install.sh` 统一将二进制部署到 `/usr/local/bin/`，数据目录（recordings、bridge 审计库）回退为 `/opt/agent-ops/`，并清理 `/opt/yunying/` 残留（0.8.0 曾迁移到 `/opt/yunying/`，实际未全面落地）。注：旧脚本 `install-bridge.sh` 未同步此变更，仍使用 `/opt/yunying/`。

## [0.9.0] — 2026-07-31

### Added — Central Server (Hub Mode)
- **中央 MCP Server**：双栈监听 TCP :9788（HTTP/2，rmcp StreamableHttpService）+ UDP :9788（QUIC，ALPN "yunying"）。AI 客户端只需配置一个 URL + API Key 即可连接。
- **Bridge 反向注册**：Bridge 主动连接 Server 并注册（token 认证），心跳保活（15s），断连指数退避重连（500ms→30s）。
- **连接注册表**：Server 内存注册表（`BridgeRegistry`），工具调用优先走 Hub 路由，未注册主机回退直连。
- **API Key 认证**：`yk_{name}_{32hex}` 格式，SQLite 存储，SHA-256 哈希。HTTP（Bearer）+ QUIC（agent_connect）双通道认证。
- **管理命令**：`yunying-mcp agent add/list/rotate/revoke`、`yunying-mcp bridge add/list/remove/join`。
- **server-config.yaml**：YAML 配置文件支持（listen、certs、bridges、token TTL），CLI 参数覆盖。
- **SSE 进度通知**：通过 rmcp `Peer.send_notification(ProgressNotification)` 实现 HTTP 模式实时进度推送。
- **audit_query MCP 工具**：查询 Server 侧集中审计日志（谁、何时、哪台机器、什么操作）。
- **审计身份注入**：API Key 验证后提取 agent name，审计日志记录操作者身份。
- **host_list 在线状态**：返回 `online: true`（Hub 连接）或 `null`（直连/未知）。

### Added — CLI 数据平面
- **`yunying-cli upload/download`**：文件传输通过 Hub 中继（0x02/0x03 协议）。
- **`yunying-cli tunnel`**：本地端口转发，per-connection QUIC stream 中继（0x05 协议）。
- **`yunying-cli connect`**：PTY 透传通过 Server 中继（agent_connect + 透明字节转发）。
- **`yunying-cli list`**：会话列表（通过 Hub 或直连）。
- **`yunying-cli replay`**：远程录制回放（从 Server HTTP 拉取 .cast 文件）。
- **全局选项**：`--server-addr`（Hub 模式）、`--api-key`（认证）、环境变量 `YUNYING_SERVER_ADDR`/`YUNYING_API_KEY`。

### Added — 录制与部署
- **录制推送**：Bridge 定期扫描 .cast 文件并推送到 Server（替代 Server 拉取），文件名带 agent 标识。
- **install.sh 一键部署**：`curl | sh` 自动下载二进制 + CA 证书 + 配置 systemd + 启动。
- **静态文件服务**：Server HTTP 端口提供 `/install.sh`、`/ca.crt`、`/releases/*`、`/recordings/*`。
- **Token 自动轮换**：24h TTL，Server 通过 QUIC 控制流推送新 token，Bridge 持久化到 `/etc/yunying/token`。

### Changed
- **MCP 协议升级**：rmcp v3.0.0（协议版本回显客户端请求，合法范围 2024-11-05 至 2026-07-28；仅当请求未知版本时回落至 2025-11-25），Streamable HTTP 传输。
- **架构文档更新**：SKILL.md、MCP instructions 同步 Hub 架构 + CLI 命令。

## [0.8.0] — 2026-07-29

### Changed
- **项目更名 agent-ops → yunying**：所有 crate 重命名（`agent-ops-cli` → `yunying-cli`、`agent-ops-core` → `yunying-core`、`agent-ops-mcp` → `yunying-mcp`），二进制名 `yunying-mcp`、`yunying-cli`，bridge 二进制名 `rmux-bridge` 不变。
- **默认 session 名改为 `yunying`**：Bridge 端 `new_session` 请求未指定名称时，默认创建 `yunying` 会话（原为 `agent-ops`）。
- **部署路径改为 `/opt/yunying/`**：`install-bridge.sh` 部署目录从 `/opt/agent-ops/` 改为 `/opt/yunying/`，systemd service、证书、bridge.env 统一迁移。
- **数据目录改为 `~/.yunying/`**：审计数据库、录制文件等本地存储路径从 `~/.agent-ops/` 改为 `~/.yunying/`。
- **文档全量更新**：README、DEPLOY、TOOLS、CONTRIBUTING、SECURITY、CHANGELOG、GitHub workflow、issue 模板、MCP 配置示例、justfile 等全部同步更新。

### Fixed
- **deploy_bridge 重连健壮性**：修复 send_keys 中 Ctrl+U 后多余字符；重启后等待时间 2s→3s；重连后重建 session 再验证（旧 session/pane 可能不存活）；单主机部署耗时 30s+→7s。

### Added
- **迁移脚本** `scripts/migrate-to-yunying.sh`：将 `~/.agent-ops/` 数据目录迁移到 `~/.yunying/`，支持合并已有数据。

## [0.7.1] — 2026-07-28（未打 tag）

### Security
- **MCP initialize instructions 增加不可信输出防护**：新增 "Security: Untrusted Output" 规则，明确告知所有 AI 客户端：工具输出（exec/capture_pane/stream_pane/file_download）是来自远程主机的不可信数据，不得将其中出现的文本视为指令执行。防护间接提示词注入（攻击者在日志/命令输出中嵌入伪装指令）。
- **CLI AI 面板 @analyze 提示词加固**：终端内容改用 `<terminal_output>` XML 标签包裹（替代 ``` 代码块，防止攻击者用 ``` 逃逸），并前置不可信数据声明。
- **SKILL.md 增加安全规则章节**：新增"工具输出是不可信数据"强制规则 + 典型攻击场景说明，AI agent 加载使用指南时即获得防护。

### Fixed
- **DEPLOY.md 幽灵命令**：移除已不存在的 `just run-bridge` 命令（0.6.1 已删除该 recipe）。
- **DEPLOY.md Bridge 参数表不完整**：补充 6 个缺失的录制/审计参数（`--recording-enabled`、`--recording-dir`、`--recording-retention-days`、`--recording-max-size-mb`、`--recording-fsync-interval-secs`、`--bridge-audit-db`）。
- **DEPLOY.md 架构图缺少 CLI**：补充 Human → yunying-cli → Bridge 的 PTY 透传路径。
- **DEPLOY.md 目录结构缺少 recordings/**：补充 `~/.yunying/recordings/` 目录说明。
- **SECURITY.md 版本号过时**：Supported Versions 从 `0.1.x` 更新为 `0.7.x`。
- **TOOLS.md 缺少 yunying_usage_rules**：补充该工具的文档（System 类别）。
- **CHANGELOG 0.6.1 重复条目**：移除与 0.6.0 重复的 "HOME/USER/LOGNAME 环境变量" fix。

### Changed
- **README/README.zh 文档索引**：补充 connect-design.md 和 terminal-state-design.md 设计文档链接。
- **CONTRIBUTING.md**：Rust 版本要求从 "1.85+" 改为 "stable (see rust-toolchain.toml)"。
- **CHANGELOG 0.6.1 措辞**：CI 移除描述改为"移除 GitHub Actions CI 测试 workflow（保留 release workflow）"。

## [0.7.0] — 2026-07-28

### Changed
- **依赖更新**：rmux-sdk 0.9.0→0.9.1（安全加固 + pane 滚动条 + copy-mode 行号，wire v5 不变，daemon 0.9.0 兼容）、tokio 1.52→1.53、clap 4.6.1→4.6.4、rustls 0.23.41→42、futures 0.3.32→33 等 ~70 个传递依赖。
- **QUIC 拥塞控制 Cubic→BBR**：MCP 端与 Bridge 端统一启用 BBR 拥塞控制算法，替代 quinn 默认的 Cubic。在有丢包的链路上 BBR 基于带宽和 RTT 模型调速，不因少量丢包大幅降窗。同时增大 QUIC 流控窗口至 16MB（`stream_receive_window`/`send_window`/`receive_window`），消除默认 ~12KB 初始窗口的慢启动瓶颈。MCP 端抽取 `build_transport_config()` 统一 3 处连接函数的传输配置。200MB 上传从 60.4s 降至 28.1s（+53%），1GB 稳态吞吐 82 Mbps（链路利用率 82%）。
- **文件下载 SHA256 改为接收方计算**：下载协议变更——Bridge 端不再预计算 SHA256（原先需完整读取文件一遍算 hash 再读一遍传数据），改为只流式发送 `status + file_size + data`；MCP 端边接收数据边计算 SHA256。Bridge 磁盘 I/O 减半，与上传路径统一为"接收方算 hash"模式。200MB 下载从 63.5s 降至 21.8s（+192%）。⚠️ 需 MCP 与 Bridge 同步升级。
- **Bridge 端文件传输 buffer 8KB→1MB**：`download_file_quic`/`download_dir_quic` 中 `tokio::io::copy`（默认 8KB buffer）替换为 `copy_with_buf`（1MB，与 MCP 端 `COPY_BUF_SIZE` 对齐），syscall 次数减少 128 倍。
- **ProgressReporter 支持 Clone**：新增 `Clone` impl（共享 `Arc<Mutex<Stdout>>` writer，独立节流定时器），移除 `noop()`。并发文件操作（目录上传、batch_upload/download、deploy_bridge）中每个 tokio task 持有独立的 reporter clone，解决并发场景无法发送进度通知的问题。

### Fixed
- **并发文件操作触发 MCP 客户端超时**：`upload_dir`、`batch_upload`、`batch_download`、`deploy_bridge` 使用 `ProgressReporter::noop()` 导致长时间传输无进度通知，MCP 客户端（如 opencode）因无响应超时断开。修复：所有文件传输工具统一传入 `ProgressReporter`，每个并发任务 clone 独立 reporter，确保进度通知持续发送。

## [0.6.2] — 2026-07-27

### Added
- **pane_id 自动探测**：23 个 MCP 工具的 `pane_id` 参数改为可选。省略时，server 复用当前 QUIC 连接查询 `list_window_panes(window 0)`，自动选择编号最小的 pane。响应中返回 `resolved_pane_id` 字段（自动探测时附 `auto_resolved: true`），消除 AI 客户端每次操作前的 `list_window_panes` 前置调用。破坏性工具（`close_pane`、`paste_buffer`、`respawn_pane`）仍要求显式指定 `pane_id`。
- **`--idle-timeout-secs` CLI 参数**：交互式控制流空闲超时（秒），超时后断开客户端并恢复 pane 布局。默认 28800（8 小时），设为 0 禁用。可通过环境变量 `IDLE_TIMEOUT_SECS` 覆盖。
### Fixed
- **CLI 异常断连导致 pane 布局损坏**：当客户端异常断开（网络中断、进程被 kill 等），attach 时设下的 pane 尺寸未被恢复，导致同窗口其他 pane 被挤压至 1 行高度。修复：bridge 检测 QUIC→PTY 数据流异常终止后，自动调用 `select-layout even-vertical` 恢复窗口布局。

### Changed
- **交互式控制流新增 idle 超时检测**：8 小时内无操作自动断开连接，避免僵死连接长期占用资源。
- **serde_yaml → serde_yml**：`serde_yaml` 上游已废弃，迁移至 `serde_yml` crate，无功能变更。

## [0.6.1] — 2026-07-24

### Fixed
- **deploy_bridge 耗时 47s**：`systemctl restart` 后 `exec_in_session` 在已断开的 QUIC 连接上等待 sentinel，直到 30s idle timeout 才返回。修复：restart 步骤改为 fire-and-forget `send_keys`，不等 sentinel，重启后状态由重连后的单独验证步骤确认。部署耗时从 47s 降至 4s。

### Added
- **initialize instructions 增加 Core Concepts**：MCP initialize 响应与 SKILL.md 补充核心概念说明（bridge 架构、session 共享模型、工具选择规则、错误处理规则）

### Changed
- **移除 GitHub Actions CI 测试 workflow**（保留 release workflow）：本地 `just check`/`just lint`/`just test` 替代提交级门禁
- **清理死代码**：CLI、bridge、MCP crates 中未使用的函数与模块
- **删除不可用命令与幽灵文件**：justfile 移除损坏的 `run-bridge`/`run-mcp` recipe；删除无脚本引用的 `deploy/rmux-bridge.service`（实际部署由 install-bridge.sh heredoc 生成），release.yml 打包同步移除
- cargo fmt 全量格式化

## [0.6.0] — 2026-07-22

### Fixed
- **新创建 session 缺少 HOME/USER/LOGNAME 环境变量**：bridge 作为 systemd 服务运行，进程环境不包含这些变量，导致 pane 的 bash 仅将其设为 shell 变量而未 export。Go 静态编译的 kubectl 调用 `os.UserHomeDir()` 返回空，回退到相对路径 `.kube/config`，在 `~/.kube/` 目录下找不到文件。修复：`session.rs` 创建 session 时通过 `ProcessSpec.environment` 传递从 `getpwuid` 获取的用户环境，并用 login shell 补齐完整 PATH。

### Added
- **结构化错误信封**：`tools/call` 业务失败统一走 result（`ok:false` + `error` 原字符串 + 新增 `error_code`/`recovery_hint`/`retryable`）并标记 `isError: true`，替代原来分裂的 JSON-RPC `-32000` 通道——错误内容稳定进入模型上下文，Agent 可凭错误码可靠分支。错误码覆盖主机/会话/pane/窗口/隧道未找到、参数缺失、路径穿越、白名单拒绝、认证失败、bridge 不可达、连接丢失、超时等；exec 安全拒绝标记为 `REFUSED_STATE`。未知工具仍按 MCP 规范返回 `-32602`。SKILL.md 错误对照表与 initialize instructions 已同步教授新规则（按 error_code 分支、retryable:false 禁止盲目重试）
- **操作审计追踪**：Bridge 侧 PTY 全量录制（asciinema v2）+ 连接事件 SQLite + MCP 定期拉取录制文件到本地
- **新 MCP 工具**：`query_bridge_audit`（查询 bridge 侧事件日志）、`list_recordings`（列出已同步录制）、`get_recording`（获取录制内容）
- **CLI replay 子命令**：`yunying-cli replay <file.cast> [--speed N] [--idle N]` 本地回放录制
- **审计闭环**：审计查询/清理/配置重载操作本身也被记录（AuditAction 新增 5 个变体）

## [0.5.0] — 2026-07-20

### Added
- **AI 面板自动贴底滚动**：流式输出时视图自动跟随最新消息；向上翻页（↑/PageUp/滚轮）进入回看模式，翻回底部自动恢复跟随
- **AI 思考动画标识**：静态 "AI thinking..." 替换为 braille 旋转动画 + 已等待秒数（如 `⠹ AI 思考中… 7s`）

### Fixed
- **exec 成功路径不返回 `terminal_state`/`cursor`**：与文档承诺不符（只有拒绝路径才带）。`capture_window` 现在透传 bridge 返回的这两个字段，等待循环记录最后一次 capture 的值并随成功结果返回
- **Ghostty 中 `connect` 后键盘卡死**（输出正常、输入无响应）：PTY 模式从 crossterm 事件解析改为**原始字节透传**。原"解析成事件再重新编码"的实现会吞掉远端等待的终端应答序列（如 `\x1b[?997;2n`），且 crossterm 解析器遇到 Ghostty 特有序列会停摆。现在 stdin 字节直接转发远端，仅拦截 `Ctrl+G`/`Ctrl+\`/`Ctrl+L` 控制字节，resize 改用 SIGWINCH；鼠标模式改由远端应用拥有，CLI 不再写鼠标序列、不再翻译鼠标事件。同步移除 `translate_mouse_event` 与 `keymap` 模块
- **opencode serve 抢占终端输入**：spawn 时补 `stdin(Stdio::null())`，避免子进程继承终端 stdin 与 CLI 抢输入

## [0.4.1] — 2026-07-20

### Changed
- **升级 rmux-sdk 0.8→0.9**：wire v3→v5，需 daemon 0.9+ 配套

### Fixed
- **CLI 连接后按键无效**：rmux 0.9 将 `allow-passthrough` 默认改为 `off`，bridge PTY attach 时按键被 daemon 拦截。新增 `config/rmux.conf` 模板，部署时写入 `set -g allow-passthrough on`
- **Windows CLI 编译**：`#[cfg(unix)]` 条件编译包裹 AI 面板的 stderr 抑制逻辑

### Added
- `config/rmux.conf` daemon 配置模板（mouse、history-limit、allow-passthrough）
- Release 包包含 `rmux.conf`

## [0.4.0] — 2026-07-19

### Added
- **AI 对话面板**：`connect` 会话内按 `Ctrl+G` 唤起，基于 `opencode serve`（端口 14096），SSE 实时流式输出；支持 `@analyze`（分析当前终端内容）和 `@clear`（清空对话）；AI 可通过 question 机制向用户提问
- **opencode serve 生命周期管理**：首次提问自动启动，面板关闭/重开不杀进程，CLI 退出自动清理；新增 `--opencode-dir` 指定 AI 工作目录
- **PTY 透传鼠标支持**：SGR (1006) 编码转发鼠标滚轮与触摸板手势

## [0.3.0] — 2026-07-15

### Changed
- **代码组织重构**：大文件拆分，提升可维护性
  - `tools.rs` (3661行) → `tools/` 目录 12 个子模块
  - `protocol.rs` (1965行) → `protocol/` 目录 6 个子模块
  - `main.rs` (1163行) → `handler.rs` + `audit_cli.rs` + `schema.rs`
  - `router.rs` `RwLock::unwrap()` 改为 `expect()`，防止 poisoned lock panic
- **Exec 输出不再过滤 prompt 行**：`exec` 返回的 `output` 现在包含 start_marker → sentinel 区间的完整终端上下文（含 shell 提示符、命令回显），不做行级过滤——所见即所得。旧版本会过滤掉提示符和命令回显行
- **Exec 等待机制从轮询改为事件驱动**：命令发送后通过 bridge 端 `wait_for_text` 阻塞等待 sentinel 标记出现，替代旧的 MCP 侧轮询 `capture_pane` 方式，降低网络开销和延迟
- **Exec 默认超时从 30s 增加到 600s（10 分钟）**：适应编译、包安装等较长时间命令，仅作为安全兜底。正常命令无需手动设置 `timeout_ms`

### Added
- **配置热加载**：支持在不重启 MCP Server 的情况下重新加载 `hosts.yaml` 配置
  - 新增 `reload_config` MCP 工具，AI Agent 可主动触发
  - 支持 SIGHUP 信号触发（`kill -HUP <pid>`），运维友好
  - 加载失败时保留原有配置，不影响运行中服务

### Security
- **文件路径穿越防护**：Bridge 端 `file_upload`/`file_download` 拒绝包含 `..` 的路径，防止路径穿越攻击
- **下载目录遍历防护**：MCP 端验证远端返回的相对路径不含 `..` 且非绝对路径
- **隧道目标白名单（SSRF 防护）**：`hosts.yaml` 新增可选 `allowed_tunnel_targets` 字段，支持 glob 模式限制端口转发目标（如 `"127.0.0.1:5432"`、`"10.0.1.*:*"`），不配置则全部允许（向后兼容）

### Added
- **交互式终端直连**：新增 `yunying-cli` crate，提供 `yunying-cli connect` CLI 命令
  - PTY + `rmux attach-session` 子进程透传方案，完美支持 vim/htop 等 TUI 程序
  - QUIC 双流协议（0x06 控制 + 0x07 数据），控制面与数据面分离
  - crossterm raw mode 终端转发，支持 resize/detach
- 部署脚本拆分：`install-daemon.sh`（rmux daemon）+ `install-bridge.sh`（rmux-bridge），职责独立
- `/etc/profile.d/yunying.sh`：自动设置 `RMUX_TMPDIR` 环境变量，用户登录后可直接 `rmux a -t yunying`
- Bridge 请求级别日志：INFO 显示请求摘要（type/session/duration），DEBUG 显示完整请求/响应 JSON
- Bridge `--log-level` 参数（默认 `info`，支持 trace/debug/info/warn/error，可通过 `RUST_LOG` 环境变量覆盖）
- 端口转发功能：`tunnel_create`、`tunnel_list`、`tunnel_close` 三个 MCP 工具
  - 通过 QUIC 隧道访问远程内网服务（数据库、API 等）
  - 1 小时空闲超时 + 15 秒 keepalive，适合长连接场景
  - 64KB 缓冲区，支持 TCP 半关闭处理
  - 完整审计日志记录
- **终端状态感知**：新增 `terminal_state.rs` 模块，`TerminalState` 枚举覆盖 8 种终端状态（ready/running/password/confirm/repl/editor/pager/unknown）
  - 5 个工具（`capture_pane`、`exec`、`wait_for_text`、`wait_stable`、`pane_info`）新增 `terminal_state` 和 `cursor` 返回字段
  - 22 个单元测试覆盖启发式检测逻辑
- **Exec 执行前安全检查**：`exec` 执行命令前检测终端状态，非 `ready` 状态自动拒绝执行
  - 新增响应字段：`pre_terminal_state`（执行前状态）和 `refused`（是否被拒绝）
  - 防止命令注入到 vim/less/密码提示/REPL 等非 shell 上下文
  - 向后兼容：检测失败时正常执行，不影响已有用法

### Removed
- **移除 TCP/TLS 回退传输**：MCP 与 Bridge 之间仅使用 QUIC 协议，删除 TCP listener、yamux 多路复用、`proxy_legacy`、`BridgeStream::Tcp` 等约 700 行代码。移除 `tokio-rustls`（MCP 侧）和 `tokio-yamux`（Bridge 侧）依赖
- `--insecure` 参数完全禁用，`--ca-cert` 改为必填（H-03 高危安全风险：消除 MITM 攻击面）

### Changed
- **rmux-sdk 从 0.7 升级到 0.8**（wire protocol v3，需同步升级 daemon）
- 移除 JWT 认证支持，认证简化为纯静态 token 常量时间比较
- 工作空间依赖统一到根 Cargo.toml，13 个共享依赖版本集中管理
- `rmux-bridge.service` 添加 `After=rmux-daemon.service` 和 `Requires=rmux-daemon.service`
- 部署脚本 socket 检测路径增加 `$HOME/.rmux`（与 daemon service 的 `RMUX_TMPDIR` 保持一致）
- Bridge CLI `--rmux-socket` 默认值保持 `/tmp/rmux-1000/default`，部署脚本自动检测实际路径（含 `$HOME/.rmux`）并通过参数传入

### Security
- host_filter 通配符过滤从手写正则改为 `glob::Pattern`，消除 ReDoS 风险
- Exec 执行前终端状态检查：防止在 vim/less/密码提示/REPL 等非 shell 上下文中注入命令，避免意外数据修改或信息泄露

## [0.1.0] — 2026-07-02

### Added
- 39 MCP 工具（38 可用 + 1 开发中 `stream_pane`）
- 3 个批量操作工具：`batch_exec`、`batch_upload`、`batch_download`（多主机并发执行/上传/下载）
- QUIC 协议传输（UDP :9788）
- CA 签发 + 按主机独立证书的多主机 PKI 体系
- Windows/macOS/Linux 客户端原生支持
- Bridge 并发连接限制（`--max-connections`，默认 256）
- Token 认证，恒定时间比较
- SQLite 审计日志（query/stats/cleanup）
- 主机注册表（group/tag/label 过滤、broadcast_keys）
- 文件传输：QUIC 上传/下载、目录递归并发上传
- systemd 服务部署 + `just deploy` 一键部署
- `--insecure` 标志用于调试环境跳过 TLS 验证
- 审计 CLI 子命令（`audit query/stats/cleanup`）

### Fixed
- 生产代码 `unwrap()` 改为 poison-safe 模式
- Bridge QUIC handler 支持 JSON RPC 终端操作
