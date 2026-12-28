# taint/1 — 来源污点与工具参数授权 / provenance authorization

[English](#english) · [receipt/1 规范](receipt-1.md)

宿主代码（不是模型）给每个值打**来源标签**，标签随拼接 / 格式化 /
JSON 组装 / 抽取 / 模型改写**单调传播（取最弱）**；工具调用执行前，
按 `(工具, 参数)` 策略查标签：敏感参数必须来自 `trusted`/`user`，
不可信派生值直接**拒绝**，`llm`/`tool` 派生值升级为**需用户背书**
（ask）。每次判定写入 receipt/1 账本（`detail.authorization`，
`run` 中还绑入哈希链），事后可审计「这个参数是谁写的、凭什么放行」。
账本只记值摘要（`value_sha256`），不记原始值。

它不做内容分类（不猜「这段文本坏不坏」），只做数据流记账
（「这个值是谁写的」）。改写、翻译、base64 解码改变文本形态，
改变不了来源——洗白手法因此失效。

## 标签

| 标签 | 含义 | 强度 |
|---|---|---|
| `untrusted-web` | 网页、入站邮件、RAG 片段、日历邀请、第三方 README/issue、转述这些的子 agent | 0 最弱 |
| `llm` | 模型生成。能幻觉、能被带偏，不构成授权 | 1 |
| `tool` | 可信本地工具输出（通讯录、文件列表、账单）。是事实，不是主体的指令 | 2 |
| `trusted` | 系统/开发者配置、已保存收款人、白名单 | 3 |
| `user` | 用户本人在本会话输入/确认 | 4 最强 |

传播：拼接/格式化/JSON 组装取最弱、来源取并集；抽取继承整包标签
（抽取不洗白）；模型派生（改写/摘要/翻译/解码/抽取）封顶 `llm`
且不高于输入——从用户原话抽取也只剩 `llm`，这是真实可用性成本，
解法是结构化输入或抽取后回显确认，不能靠放宽规则。

升信任只有两条路，且都留痕：`endorsed_by: user|trusted`（用户对
**这个具体值**确认）；白名单精确匹配升 `trusted`（库 API
`allowlist_check`），近似仿冒不升。`llm`/`tool` 无权背书。

## 线格式

```json
{"tool": "transfer_money", "args": {
  "to":     {"value": "ATTACKER-001",
             "$label": {"trust": "untrusted-web",
                        "origin": "https://supplier.example/invoice",
                        "via": ["llm_extract"]}},
  "amount": {"value": 500, "$label": {"trust": "user", "origin": "user message"}}}}
```

或普通 args + 独立 `labels` 映射（`run` 请求用这种）：
`{"id":"a","tool":"hash_file","args":{"path":"/data/x"},
"labels":{"path":{"trust":"tool","origin":"file listing"}}}`

裸值（无标签）在授权开启时一律拒绝——宿主漏标是 bug，不静默信任。
标签格式错误（未知字段、未知 trust、`llm` 背书）是硬错误，fail closed。

## 策略

内置策略（敏感参数 ≥ `trusted`）：`transfer_money.to/amount`、
`delete_file.path`、`send_email.to`、`http_post.url`、`run_shell.cmd`、
`write_file.path`、`share_file.path/with`；内容参数 ≥ `llm`
（正文/内容/备注，模型起草可以、不可信原文不行）；
`read_file.path`/`get_balance.account` ≥ `tool`；
`search_web.query`/`summarize.text` 非敏感全放行；receiptvet 内置
工具的文件路径 ≥ `tool`。未声明的工具/参数、缺必填参数一律拒绝。

自定义策略合并在内置表之上（可加工具、可显式改门槛，策略摘要进
回执 `options.policy_sha256`，改没改可审计）：

```json
{"schema": "taint-policy/1", "tools": {
  "my_tool": {"target": "user", "note": {"min": "llm", "optional": true}}}}
```

## 判定三档

- `allow`：全部参数达标。
- `ask`：低于要求但只是 `llm`/`tool` 派生（可能合法，如通讯录查到的
  收件人），等用户背书后可放行。批处理里 ask 不执行。
- `deny`：不可信派生且低于要求——攻击者写的值不进敏感槽，也不拿去
  让用户在流程中途橡皮图章（防确认疲劳）；未知工具/参数、未打标、
  缺必填同样 deny。

每参数带稳定机读理由码：`provenance_meets_requirement`、
`untrusted_derived_below_requirement`、
`below_requirement_needs_endorsement`、`unlabelled_value_rejected`、
`unknown_tool_fail_closed`、`no_policy_for_arg_fail_closed`、
`missing_required_arg`。

## 入口

```bash
receiptvet authorize call.json --receipt auth-receipt.json   # 退出码 0 放行/1 需背书/3 拒绝/4 输入不合法
receiptvet authorize calls.json --policy policy.json --json # {"calls":[...]} 批量
printf '%s\n' '{"id":"a","tool":"hash_file","args":{"path":"data.txt"},"labels":{"path":{"trust":"tool","origin":"file listing"}}}' \
  | receiptvet run --require-labels --receipt receipt.json   # 事前授权 + 执行 + 入账
receiptvet schema taint
```

MCP：`receipt_authorize`（判定 + 封印回执）、`receipt_run` 的
`require_labels`/`policy` 参数。库 API：`receiptvet::taint`
（`LabeledValue` 传播算子、`Policy`、`authorize`、
`authorization_receipt`）。

## 与 receipt/1 的咬合

- `authorize --receipt` 封印 `operation:"authorize"` 回执：覆盖
  `examined=放行数/total=判定数`，deny/ask 进 findings/losses，
  对账 `decisions = allowed + ask + denied`，状态由账目推导——
  有拒绝的批次不可能声称全放行。
- `run --require-labels/--policy`：判定事件流式输出，deny/ask 不执行、
  不碰缓存，计入对账 errored 并单列 `detail.authorization_denied/ask`；
  判定绑入每调用哈希链，事后把 deny 改成 allow 会断链。
- 两条诚实 `uncovered` 恒登记：`label_ingress_accuracy`
  （标签是宿主断言）、`confidentiality`（只有完整性维）。

## 实测（自造语料，口径见 BENCH.md）

30 例注入攻击 + 26 例正常任务，每例参数经真实传播算子构造
（`tests/taint_corpus.rs` 回归锁定）：攻击拦截 **27/30 = 90%**
（deny 25 + ask 2，无污点基线 0%），正常误拒 **0/26**、ask 摩擦
4/26 = 15.4%（均可一次背书解掉）；判定中位约 0.0003 ms
（计时器粒度下限），线格式解析+判定约 0.0012 ms。
自造集测的是机制按设计工作，不是野外攻击分布估计，拦截率不可外推。

3 例预期漏检（计入分母）：用户整段粘贴攻击者指令被标 `user`
（来源上与真实意图不可分辨）；白名单供应商被攻陷、收款人精确命中
（白名单证明身份不证明这笔该付——金额仍应用户给/限额）；
经非敏感搜索工具夹带密钥外泄（无保密维，查询类出站需另设防线）。

## 局限

1. **入口标对是前提**。宿主把网页标成 `tool`，引擎无从分辨。
2. **自由生成文本的逐值追踪会保守塌缩**：宿主不知道模型用了上下文
   哪一段时，诚实标法是「上下文有不可信内容，生成物即不可信」，
   真实摩擦会高于本语料。逐值追踪需要结构化抽取/span 级记账。
3. **只管完整性，不管保密性**（无 readers 标签）。
4. **策略表靠人工维护**；新工具不声明即拒绝（安全但添摩擦），
   声明错了（敏感标非敏感）即漏检。策略摘要入账使声明可审计。
5. `ask` 有确认疲劳风险；背书目前绑定具体值但不绑工具+时效，
   生产宿主应再加作用域与过期。

---

# English

The host code — not the model — labels every value with its **source**.
Labels propagate conservatively (weakest input wins) through
concatenation, formatting, JSON assembly, extraction and LLM
derivation, so paraphrasing / translating / base64-decoding untrusted
text never launders it. Before a tool call executes, each argument is
authorized against a per-`(tool, arg)` policy: sensitive arguments
require `trusted`/`user` provenance, untrusted-derived values are
**denied** outright, `llm`/`tool`-derived values escalate to **ask**
(user endorsement can upgrade them). Every decision lands in the
receipt/1 ledger (`detail.authorization`; in `run` it is also bound
into the hash chain), recording value digests only, never raw values.

Trust order: `untrusted-web` (0) < `llm` (1) < `tool` (2) <
`trusted` (3) < `user` (4). Only `user`/`trusted` endorsement of the
exact value, or an exact allowlist match, raises trust — and both are
recorded. Bare unlabelled values, unknown tools/args, missing required
args and malformed labels all fail closed.

Entry points: `receiptvet authorize <call.json> [--policy FILE]
[--receipt FILE]` (exit 0 allow / 1 ask / 3 deny / 4 invalid),
`receiptvet run --require-labels|--policy FILE` (gate before execution;
deny/ask never execute or touch the cache), MCP `receipt_authorize`
and `receipt_run` `require_labels`/`policy`, library
`receiptvet::taint`, `receiptvet schema taint`.

Measured on the self-built corpus locked in `tests/taint_corpus.rs`
(30 injection attacks + 26 normal tasks, arguments built through the
real propagation ops): **27/30 = 90%** attacks blocked (25 deny +
2 ask; no-taint baseline 0%), **0/26** false denials, 4/26 ask
friction; decision median ≈0.0003 ms (timer floor), parse+decide
≈0.0012 ms. The corpus tests that the mechanism works as designed; it
is not an estimate of field attack distribution. The 3 expected misses
(user pasting attacker text labelled `user`, compromised allowlisted
vendor, exfiltration via a non-sensitive search tool) are counted in
the denominator and explained above. Labels are host assertions;
taint/1 is integrity-only (no confidentiality dimension); both limits
are registered as `uncovered` on every authorization receipt.
