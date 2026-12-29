# clum 设计不变量（INVARIANTS）

> 目的：把"为什么这样设计"从脑子里挪到纸面上。每条三段式：**约定** → **理由** → **何时需要重新审视**。
> 新增功能时对照本清单；修改任何一条前，先更新这里的理由。
>
> 基准：v0.18.0（含 09-13 评审修复批次 + 09-14 审计哈希链 / PTY 录制加密 + 10-19 角色能力授权 P0）。事实陈述均经代码验证。

---

## 1. 身份与 bootstrap

**约定**：无 group 的 API Key 映射到 `legacy-superadmin`（全部业务能力 + `config:reload` + `host:admin`，**不含** `policy:write`）；有 group 的 key 映射到 `legacy-group:<g>`（同组全工具，排除 `host_set_meta` / `reload_config`）。**API key store 为空（从未 `agent add`）时服务器处于 bootstrap 模式**——回环连接（127.0.0.1 / ::1）视为超管（供服务器本机完成初始化），非回环请求一律拒绝，直到创建首个 key。stdio 本地模式天然等同超管。

自 P0 起，key 先经 `principals/roles/grants/bindings` 判定（见 §15）；上述映射是迁移兼容层。尚未 materialise 的新 key 在运行期走 `legacy_fallback`，行为与旧 group 规则一致。

**理由**：首次部署的鸡蛋问题——必须先连上服务器才能创建第一个 key。设计正确性依赖**部署边界**（端口不暴露给不可信网络），不依赖代码。自 2026-09-13 起由机制强制（非回环不再自动获得超管身份）。

**重审时机**：若未来引入多实例/远程初始化流程（如初始化 token、OAuth bootstrap）。

## 2. exec 与 shell_command 是两条不同的通道

**约定**：`exec` 走**键盘通道**（send_keys 注入 marker+命令+sentinel，在 shell 里交互执行，等待并捕获输出）；`shell_command` 走**进程通道**（`pane.shell()` → `/bin/sh -c`，替换 pane 进程，异步、无输出）——**且只接受 dead pane**（见 §3 实测核准）。

**理由**：两种进程生命周期管理范式（同步请求-响应 vs 异步任务+监控）。两通道的**威胁模型不同**：exec 的控制字符校验与 terminal_state fail-closed 门控防的是"命令经键盘通道被拆行/注入交互程序"；shell_command 不经键盘，无此注入面。**不要给两者套同一套门控。**

**重审时机**：若 shell_command 增加"阻断式"语义（等待/捕获），或键盘通道引入新的注入变体。

## 3. rmux daemon 拒绝替换运行中进程（底层兜底）

**约定**：`shell_command` / 无 `kill=true` 的 respawn 在 pane 有前台进程时，被 rmux daemon 以稳定消息拒绝：`"pane still active; use -k to force respawn"`（rmux-proto `PANE_STILL_ACTIVE_MESSAGE`），分类为 `PANE_BUSY`。**"静默杀掉运行中程序"在 clum 中不可能发生。**

**2026-09-13 生产实测核准（两点精确化）**：
1. **idle 交互 shell 也被视为"运行中进程"**——因此 `shell_command` 的实际适用面是 **dead pane**（`keep_alive_on_exit` 保留的已退出 pane），而**不是**文档早期所说"空闲 shell"；要替换活进程只能 `respawn_pane(kill=true)`。
2. **`respawn_pane` 无 `command` 参数时原样重跑该 pane 当前的进程规格**（`split_pane_with(sleep 300)` 起的 pane 会再跑 `sleep 300`），不会回退到"默认 shell"——要起新内容必须显式传 `command`。

**理由**：SDK 默认 `kill_existing=false`；clum 调用链未传入 kill。schema 描述必须陈述此确定行为，不得写"depends on the rmux daemon"。

**重审时机**：升级 rmux-sdk 0.11+ / wire 9 时验证此语义未变。

## 4. session_create 幂等（CreateOrReuse）

**约定**：`session_create` 对已存在会话幂等——复用并返回首个 pane id，**不报 SESSION_EXISTS**。`SESSION_EXISTS` 错误码对 MCP 路径不可达，仅为错误码"只增不改"契约保留。README/schema 一律按幂等语义表述。

**理由**：幂等对 AI 调用方更优（省一次探测往返）。语义契约以 `rmux-bridge/src/protocol/session.rs` 的 `EnsureSessionPolicy::CreateOrReuse` 为准。

**重审时机**：若引入显式"严格创建"需求（如并发初始化竞态检测），新增参数而非改变默认。

## 5. 错误码契约：只增不改

**约定**：`error_code` 是稳定契约——**只增不改**；`error` 字段保留原始字符串；`recovery_hint` + `retryable` 由 MCP 侧补齐（`enrich_error` 幂等，可重复调用）。retryable=true 白名单仅三个：`BRIDGE_UNREACHABLE` / `CONNECTION_LOST` / `CONNECT_TIMEOUT`；`TIMEOUT`（命令超时）显式不可重试——进程仍在远端跑。分类器（`clum-core/error_code.rs`）为 MCP 与 bridge 双端共用。

**理由**：AI 消费方依赖错误码做重试决策；改码即破坏所有下游。recovery_hint 为英文（与 instructions/工具描述统一，2026-09-13 起）。

**重审时机**：新增错误场景 = 新增码 + 两端测试；任何"重命名/合并错误码"的念头一律停下。

## 6. 审计/录制类工具必须组隔离（GROUP_SCOPED_TOOLS）

**约定**：工具面已冻结（§13），本条的"新增义务"仅在解冻时生效——若未来新增访问审计或录制数据的工具（当前：`audit_query` / `list_recordings` / `get_recording` / `search_recordings`，见 `tools/mod.rs` 的 `GROUP_SCOPED_TOOLS`），必须经 `hosts_in_group` 强制 caller-group 过滤，**且必须覆盖"不传 host 参数"的场景**。注意：`GROUP_SCOPED_TOOLS` 是文档锚点 + debug 自检，**不是运行时拦截**——组过滤的实际强制在四个工具各自的分发分支内。

**理由**：历史教训——search_recordings 曾遗漏，受限 key 不传 host 即可跨组解密检索全部录制（2026-09-13 修复）。自 P0 起 `authorize` 先做 capability + selector 判定（无 host 上下文时仍要求持有该 capability），四工具分支内的 `hosts_in_group` 过滤是**第二道防线**；两层都必须保留。

**重审时机**：解冻新增审计/录制/回放类工具时走这张清单；组语义变化（如多组归属）时全量回归四个工具；capability 映射新增时同步 `GROUP_SCOPED_TOOLS`。

## 7. QUIC-only 传输

**约定**：Server↔Bridge、Server↔CLI 数据面仅 QUIC（UDP），**无 TCP/WebSocket 回退**。

**理由**：多路复用/低延迟/单连接设计收益；已知代价——企业/运营商防火墙封锁 UDP 时不可用，部署前需确认 9788/udp 可达性。这是一个**环境假设**，不是能力缺口；引入回退前先收集真实受阻部署证据。

**重审时机**：出现多个真实"UDP 被封锁"部署案例时，评估 WebSocket 回退通道（代价：新增一条数据面路径与攻击面）。

## 8. 审计写入不阻断操作，但失败必须可见

**约定**：审计写库失败**不阻断、不回滚**操作（`audit/log.rs`）——**审计不是强制门**。防篡改双层：中央审计库为前向哈希链（见下），录制侧 chattr +a。

**术语澄清**：这不是授权层面的 fail-open。授权在 `tools/mod.rs::authorize` 判定，**早于**审计写入，两者独立——审计失败不会放行本该拒绝的调用。真实风险是**操作已执行但未留痕**，事后无法归属。

**2026-12-27 增量（失败可见化）**：`AuditDb::log` 改为返回 `bool`，失败时累加 `write_failures` 计数并记录 `last_write_error`；`execute_tool` 在本次调用引发失败时向结果注入 `audit_warning`（`recorded:false` + 原因 + 累计次数 + 排查指引），`audit stats` 输出 `AUDIT WRITE FAILURES` 段。**为什么必须显式告知**：缺一条事件不构成断链，`audit verify` 依然 OK——链校验通过会给人"审计完好"的错觉，故不能只依赖服务端日志。操作语义与判定结果均不变。

**2026-09 哈希链增量**：每条审计写入携带 `entry_hash = SHA256(prev_hash ‖ payload)`（payload 为 14 值列长度前缀串接，`chain.rs` 单一实现供写入与校验两侧共用）；`clum-mcp audit verify` 全链重算，篡改/删除可检测（对被篡改数据报告 BROKEN 而非 panic）。cleanup 删除哈希行前在 `audit_chain_checkpoints` 记录断点（管理删除承认机制）；自检 warn 为事后检测，不能恢复已删数据。链保证"存在的内容未被改"，不保证"该发生的都已记录"——后者由 `write_failures` 计数与 `audit_warning` 显式暴露（见上），但仍不阻断操作。chain head 打印在 verify 输出中，供外置比对；外置自动化（WORM/objstore）为后续批次。

**2026-09-14 篡改演练注（生产数据副本 T1–T6，全部检出）**：两点实测发现须与上段语义合并理解——① `prev_hash` 列为 TEXT affinity，攻击者写入的非字符串值（如 INTEGER）被 SQLite 自动转为文本再落盘，"类型混淆绕过格式预判"路径**不存在**（恒 BROKEN）；② checkpoint 白名单伪造（§风险披露的 R1 窗口）在本地 verify 看似 OK，但必然留下两个可观测指纹：`Chain segments` 计数跳变（无 cleanup 却多段）与 chain head 偏离外置演化序列——巡检两项即把该窗口的可利用性压到"还需要同时伪造段数与链头史"。风险等级由"中"降为"低（依赖外置对账习惯）"。

**升级 SQLite 时的强制复验（rusqlite 0.31→0.44 / SQLite 3.45→3.55 已按此验过）**：`bundled` feature 使 SQLite 随 rusqlite 一起换代，而上述结论依赖 SQLite 的具体行为，故每次升级须重跑两项——① **TEXT affinity**：向 `prev_hash` 写入非字符串值（如 INTEGER），确认 `typeof()` 仍为 `text`，即"类型混淆绕过格式预判"路径仍不存在；② **链等价性**：对同一审计库副本用升级前后两个二进制分别 `audit verify`，要求 `Chain check`、`Hashed events`、`Chain segments` 与 **chain head 逐字节一致**——据此证明换代未改变链语义。另需确认 `SQLITE_STRICT_SUBTYPE` 未被默认开启（当前为编译期可选）。

**理由**：不阻断是可用性优先的取舍——磁盘满不应让远程运维中断，这与 agent-first 定位一致。残留债务是"丢失仍可能发生"，但已不再静默：调用方当场收到警告，运维可从 `audit stats` 看到累计次数。

**重审时机**：任何合规/企业部署需求出现时，评估 fail-closed 选项（执行前先写"意图"审计）或双写到外部 WORM。注意 fail-closed 会把磁盘故障变成运维中断，需与可用性权衡。

## 9. 敏感输入：审计脱敏 ≠ 录制脱敏

**约定**：redaction 只作用于**审计 DB**（password 态无条件、`sensitive` 强制）；PTY 录制（asciinema）**逐字节记录原始输入**——密码在录制内容中是明文，仅受静态加密保护（X25519 + AES-256-GCM；直接模式无服务器公钥时**明文落盘并告警**，fail-open 路径）。运维指引：生产主机走 NOPASSWD/密钥，不让密码进终端。

**理由**：录制的内容级掩码与终端语义冲突（录制必须忠实时序回放）；边界在 SECURITY.md 如实披露。

**重审时机**：若引入录制内容掩码技术（按 password 态抑制字节），或静态加密 fail-open 路径被判定不可接受。

## 10. 执行状态存于远端（断线存活的根基）

**约定**：exec 的 marker/sentinel 状态写在**远端 pane 屏幕**上，不在服务器/客户端内存。断连重连续等同一命令；bridge 完全无状态。

**理由**：这是"持久会话"承诺的机制保证——任何把执行状态搬进 MCP server 内存的"优化"都会破坏断线存活，一律拒绝。

**重审时机**：几乎不需要。此条是项目根基。

## 11. 单实例部署边界

**约定**：中央服务器设计为**单实例**：BridgeRegistry / 转发表 / stream 状态全内存，无分片与选主。重启后 bridge 自动重连，但进行中的 stream/forward 丢失。

**理由**：当前目标用户（单团队）下单实例足够；多实例会引入一致性层，复杂度不成比例。

**重审时机**：出现 HA/横向扩展需求 → 先做"连接信息落库 + 快速冷启"，再谈多活。

## 12. 外部依赖集中点

**约定**：`rmux-sdk`（0.11，wire 9）仅由 `rmux-bridge` 依赖；MCP 与 CLI 不感知 rmux 细节。SDK 升级历史上发生过硬切断（wire 5→8 会话全丢），升级窗口需整链同步。

**理由**：把外部变更半径限制在单一 crate 内。

**重审时机**：rmux-sdk 任何小版本升级前，先核对 wire 版本与 ensure/session 语义。

## 13. 工具面冻结（68 个，不再扩张）

**约定**：MCP 工具数量冻结在 **68** 个（2026-09-13，移除 session_detach 后的产品决策）。后续演进以质量与减法为主线：打磨现有工具的契约与描述，必要时合并/删除薄特化对（候选：`find_pane_text`/`find_text_all`、`capture_pane`/`capture_region`、`get_pane_title`/`get_pane_by_title`，见 2026-09-13 全面评审 §2.3），而非纵向新增。

**理由**：工具表面积 = schema + 测试 + 文档 + "要记住的点"的持续开销。69→68 的减法已经验证了"删除窗口在关闭"；对单人维护者，每新增一个授权矩阵、组隔离清单、错误分类的对照点都是新的记忆负担。

**重审时机**：出现确有生产缺口的候选工具时，先问能否用现有工具组合表达、能否以"删一换一"净零增长替代；确需净增时必须同步补全：capability 映射（`capability.rs` 守卫测试）、GROUP_SCOPED_TOOLS 对照（§6）、错误码契约、TOOLS.md、README×2、SKILL.md、行为测试。

---

## 14. 命令规则引擎（permissive / strict）

> **2026-10 变更**：旧审批运行时移除（`approvals` 模块、`clum-mcp approval`、`approval_id`）。
> **2026-12-28 重建（A1）**：`approval.enabled=true` 时 `ask` 走 MCP form elicitation 弹窗（MRTR，仅 HTTP 路径）：Agent 展示风险（命令/主机/规则/发起人），Submit 才执行，Decline/Cancel 拒绝；requestState 由 rmcp HMAC 签名（TTL 可配），绑定 principal+tool+调用指纹，一次性消费（内存 nonce，重启即失效）；客户端未声明 form 能力时 fail-closed 拒绝并给指引，绝不静默放行。默认 `enabled=false`：permissive 把 `ask` 视为放行、strict 直接拒绝，与历史行为逐字节一致。stdio 无 MRTR，开启时打 warn 并保持拒绝。命令规则是**防误操作护栏，不是安全边界**。

1. **默认放行（permissive，审批关闭时）**：未知命令、KB 的 `ask`、解析失败全部放行；只有 `config/command-rules.toml` 的显式 `deny` 拦截。`strict` 模式下 `ask` → `deny`（fail-closed）。**审批开启（`approval.enabled=true`）时 `ask` 不再折叠**，必达 form 弹窗门（见 §14 抬头与第 3 条）。`KbFile.default_effect` 是 `Option<Effect>`，运行期 overlay 可以覆盖（`merge_overlay_str`），`config/command-kb.toml` 用 `default_effect = "allow"` 表达 permissive 默认值。
2. **聚合取最严**：复合命令按 `Deny > Ask > Allow` 取最严，由 `clum-command-kb` 的 `Effect` 派生 `Ord` + `max()` 保证，不是调用方约定。**多主机同理**：`batch_exec` 的每个目标主机组各评估一次，跨组取最严，因此"任一主机命中严规则"即整体从严。**主机组未知时**：`deny` / `ask` 规则仍然匹配（从严，避免组信息缺失导致 prod 规则失效）；组限定的 `allow` 规则**跳过**（否则 `host_group=["dev"] allow` 会放行所有组未知主机），回落到知识库（未知 → `ask`）。
3. **审批通道（A1）**：旧 `clum-mcp approval` CLI、`approvals` 表、`approval_id` 已移除；现行审批是 `approval.enabled=true` 时的 form elicitation + MRTR（仅 HTTP）。开启时 `ask` → 弹窗，Submit 才执行、Decline/Cancel 拒绝、无 form 能力 fail-closed；关闭时退回 `strict` 拒绝 / `permissive` 放行。工具面维持 68 个不变。
4. **规则热重载失败保留旧规则**：绝不因配置解析错误退化为「无规则」。
5. **权限优先**：`authorize`（P0 capability + resource selector 判定，见 §15）先于规则裁决执行；规则**不能**授予权限层已拒绝的访问。`require_approval` 只把 `allow` 收紧为 `ask`（审批开启走弹窗；关闭时 permissive 放行、strict 拒绝），不能放宽 `deny`。
6. **覆盖边界是显式的，且由测试守护**：被裁决的工具 = `extract_command` 覆盖的 **10 个**（`exec`/`shell_command`/`batch_exec` 读 `command`，`send_keys`/`batch_send_keys`/`broadcast_keys` 读 `keys`，`send_text` 读 `text`，`respawn_pane`/`split_pane_with` 读 `command`+`args`，`cmd_escape` 读 rmux CLI 参数）。`paste_buffer` 的内容在远端缓冲区、默认不裁决，但按 `tool` 限定的规则对它**确实生效**（指纹为 `sha256(tool+args)`）。**带 `command` 的 `respawn_pane` 与不带 command 的 bare respawn 都 fail-closed 到 `ask`**（后者会重跑既有进程规格，可能重放已批准命令）。**覆盖集由 `every_payload_tool_is_adjudicated_or_whitelisted` 从 schema 自动校验**：新增任何带 `command`/`keys`/`text`/`args` 的工具却忘记登记，测试立即失败——不再依赖人工清单（历史教训：`broadcast_keys`、`split_pane_with`、`respawn_pane` 均曾因此漏网，真正的绕过永远出现在过滤器覆盖不到的地方）。
7. **评估对象必须等于执行对象**：任何在执行前会做解码/展开的参数，必须在**裁决之前**完成一次（`normalize_payload_args`），执行侧不得再次解码。`send_keys` 族的 `\x0a` 曾让 `ls \x0arm -rf /` 被判 allow 却执行两条命令；`unescape_keys` 不幂等，因此「入口解码 + 执行侧不解码」是唯一正确形态。
8. **知识库是运行时可改的，但在 permissive 下仅作参考**：二进制内嵌的约 1,600 条（safe-chains 生成）在 permissive 模式下不影响裁决，标记为 legacy；`config/command-kb.toml` 是运行时覆盖文件（同名命令整条覆盖、可改 `default_effect`，`reload_config` 一起重载）。覆盖文件**缺失 = 用内嵌默认值**（正常）；**存在但解析失败 = 启动失败**（fail-closed）。`read_only` 标注继续服务 `command:read`。`--command-kb` / `command_kb_file` 可改路径。
9. **批准是一次性消费（A1）**：requestState 内含 nonce，验签过门即消费（内存集合，TTL×2 清理，重启即失效）；**指纹比对在消费之前**，错配命令的重试不烧合法批准。无持久 pending 表；审批决定写入命令事件 `detail` 入哈希链。**重复审批缓存（`cache_ttl_secs`，默认 0 禁用）**：accept 后按 `(principal, fingerprint)` 记入内存缓存，有效期内同一主体同一精确指纹的调用免弹窗直接放行（审计 `approval=cached`）；不同命令/不同主体仍弹窗，过期/重启失效。缓存是叠加层，不改一次性 nonce 语义。
10. **审批决定权在用户，不在 Agent（A1）**：Agent 不得替用户 Submit、不得伪造/复用重试凭证、被拒后不得绕过。安全边界仍是「agent key 的 capability 范围 + server 主机隔离 + agent 不以 root 运行」，审批是叠加的风险确认层。
11. **危险结构按 AST 语义判定（A5）**：重定向/heredoc 的 hazard 由 `tree-sitter-bash` AST 判定（`normalize.rs::ast_redirect_markers`），不是词法匹配。**fd 复制/关闭**（`2>&1`/`>&2`/`<&0`/`2>&-`，目标是 fd 编号或 `-`）与 **here-string**（`<<<`）不写盘，**不标** Redirection；**文件重定向**（`> file`/`>> file`/`&> file`/`< file`，目标是 word/string）标 Redirection；引号内的 `>` 是 `string` 内容，天然不标。命令替换（`$()`/反引号/进程替换）与控制字符仍由词法层标。**未闭合 heredoc 解析为 ERROR 仍 fail-closed 标 Heredoc**。切段/包装器剥离/引号保护逻辑不变，仅 hazard 判定精度升级。历史误伤：`role list 2>&1` 曾因 `2>&1` 被词法当 Redirection 强制升 ask。**安全目标豁免**：重定向目标是静态字面量 `/dev/null`、`/dev/stdout`、`/dev/stderr`、`/dev/fd/1`、`/dev/fd/2`（含引号包裹）不标 Redirection——写黑洞/标准流无真实文件副作用；动态目标（`> $VAR`/`> $(...)`/通配/拼接）与形似目标（`/dev/nullx`）仍标，fail-closed。
12. **子命令按位置词匹配（选项跳过）**：KB 子命令匹配前先跳过选项 token（`-` 开头按形状识别，`--` 之后全是操作数），使 `ip -d link show`、`kubectl --kubeconfig=x get pods` 正确归类。**带值选项是程序知识**，由条目 `value_flags` 声明（如 ip 的 `-netns`、kubectl 的 `--kubeconfig`），声明者跳「选项+值」；未声明者其值留在位置词里 → 匹配落空 → 默认 effect（fail-closed，不误放）。KB 子命令名里声明过的 token（如 `--help`）不跳过。`dangerous_flags` 检查仍扫全部原始 args，不受跳过影响。
13. **显式 allow 规则优先于结构启发式**：命中 `action=allow` 的命令规则是管理员的明确放行意图，**不被 hazard 升格盖回 ask**（`evaluate.rs` 的 `explicit_allow` 豁免）。否则按主机组的兜底 allow（如非 prod 默认放行）遇到 `$(...)`/写文件重定向仍会弹窗，主机级放行意图被命令结构层否决。`deny`/`ask` 规则与 KB 分类不受此豁免，hazard 仍可升格；破坏性 `deny` 护栏（priority 更高）始终先于 allow 命中，不被盖过。

## 15. 角色能力授权（P0）

1. **默认拒绝**：已 materialise 的 principal 没有匹配 grant → 拒绝；空绑定同样拒绝。
2. **迁移等价**：已有 key 自动绑定 legacy role；运行期未 materialise 的新 key 走 `legacy_fallback`，复刻旧 group 规则。
3. **绑定权威**：显式 `bind/unbind` 后以 DB 为准；`unbind` 清空绑定不会被重启迁移恢复。
4. **能力先于命令解析**：无 `command:exec` / `command:read` 的 principal 不进入命令规则引擎；`require_approval` 命中时把 `allow` 收紧为 `ask`（审批开启走弹窗；关闭时 permissive 放行、strict 拒绝），不能放宽 `deny`。
5. **映射完备**：68 个工具全部有 capability；新增工具漏映射时 `capability::tests` 失败。
6. **加载失败保留旧快照**：策略解析失败绝不退化为全放行（旧快照继续服务）。
7. **策略写是人类通道**：`clum-mcp role grant/bind/unbind` 只能在 server 本机 shell 执行；CLI 不在 MCP 请求内，无法 elicitation；所有变更写入审计哈希链。
8. **replay 走统一判定**：`clum-cli replay` 走 HTTPS `/recordings`，`http_server` 按首段 host + `recording:read` + selector 判定，与 MCP 一致。
9. **无 host 工具按 role selector 过滤**：`host_list` / `host_filter` / `audit_query` / `list_recordings` / `get_recording` / `search_recordings` 使用 `allowed_host_names` 的 selector 并集；legacy principal 结果与旧 group 规则一致。
10. **全局能力必须用全局 grant**：`config:reload` / `policy:write` 没有目标主机，组/labels/name 作用域的 grant 不能授权它们（判定要求 selector 为 `all`）。
11. **内置 grant 不可编辑**：`builtin:*`（admin 全权、legacy-*）拒绝 CLI 改写；legacy role 整体由迁移维护。
12. **只读执行是白名单，不是强隔离**：`command:read` 只放行 `exec`/`batch_exec` 中被显式标记 `read_only=true` 且最终 `Allow` 的命令；未标记/未知/危险结构/危险 flag/`sudo`/`doas` 一律非只读；规则 `allow` 不能提权；非只读命令直接拒绝，不进入审批。
13. **审批只覆盖 MCP 请求内的 ask（A1）**：`approval.enabled=true` 时 ask 走 form 弹窗（仅 HTTP/MRTR）；CLI relay 是长连接字节流，无法弹窗，`require_approval` 在 relay 连接建立时 fail-closed。审批关闭时 ask 由 `command_policy` 处理。

**重审时机**：`command_policy` 默认值变更、新增 resource_type/selector 维度、或破坏性命令规则出现误判/绕过时。

## 16. 中继不得快照绑定对端连接（重启自愈）

1. **按流现取**：server 的 CLI relay（term/forward/push/pull/list）每条流从 BridgeRegistry 现取当前注册连接；禁止在 `agent_connect` 时克隆连接快照供整个会话复用——bridge 重启后快照即死连接，CLI 侧 `conn.closed()` 只监听 CLI→server 段，永远不触发重连（表现为 forward「连着但访问不了」）。
2. **死亡通知**：relay 循环 `select!` 监听所取 bridge 连接的 `closed()`；连接死亡即 close CLI 连接，把重连交还给 CLI 既有退避路径。direct 模式专属连接除外（其生命周期本就与会话绑定）。
3. **注册表替换语义**：同名 bridge 重注册 = 替换并 close 旧连接；`unregister` 必须带连接身份（`stable_id`）条件摘除，旧连接的清理任务晚到不得误删新连接。
4. **bridge 侧锁纪律**：到 rmux-daemon 的连接以 `Arc<RwLock<Arc<ProtocolProxy>>>` 持有；读锁只取句柄立即释放，请求执行期间不持锁；重建在后台探活确认后换指针，写锁只做一次赋值，不被在途请求阻塞。
5. **半关不拆流**：relay 单方向结束（push/pull 请求写完后的 `finish()`）不得立即拆整条流；等另一方向自然结束，仅在对端连接已死时强制收尾。

**理由**：2026-12-09 事故——bridge 13:48 重启后注册正常、MCP 正常，但所有早于重启建立的 CLI forward 永久假活，只能人工重启 forward。根因即快照绑定 + 无死亡通知。

**重审时机**：引入连接池/多路复用中继、或 registry 改为落库多实例时。

## 不再重复踩的坑（本清单的来历）

- [2026-09-12] `search_recordings` 缺组隔离 → 跨组越权（组过滤必须覆盖可选 host 参数的缺省场景）→ 第 6 条。
- [2026-09-24] `get_recording` 组校验基于**未规范化**路径首分量、读取基于 canonicalize 后路径 → 受限 key 用 `<rec>/<本组host>/../<他组host>/...` 跨组读录制（校验与读取必须用**同一**规范化路径；先 canonicalize 再鉴权）→ 第 6 条。
- [2026-09-12] 把 schema 模糊文案（"depends on the rmux daemon"）当事实，误判 shell_command 会静默杀进程 → 未查 rmux-sdk 实现（`kill_existing=false`）→ 凡"声明 vs 行为"存疑，先读实现（第 3 条）。
- [2026-08] `SESSION_EXISTS` 契约漂移：schema 说"已存在报错"，实现是 CreateOrReuse 幂等 → 第 4 条 + 文案修正。
- [2026-12-09] bridge 重启后 CLI forward 假活（连着但访问不了）→ server relay 快照绑定注册连接且无死亡通知 → 第 16 条。
- [2026-12-09] bridge 到 daemon 的连接重建持写锁等在途请求 → 全主机卡死 → 读锁只取句柄、重建换指针（第 16.4 条）。
