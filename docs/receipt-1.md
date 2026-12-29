# receipt/1 规范 / Specification

回执是结论的边界：回执没覆盖的，任何人（包括 agent）不许声称做过。
A receipt is the boundary of a claim: what it does not cover, nobody —
including an agent — may claim was done.

## 字段 / Fields

`receiptvet schema` 打印机器可读结构。必填：`schema_version`
（恒 `"receipt/1"`）、`producer{name,version}`、`operation`、
`inputs[]`、`options`（实际生效选项）、
`coverage{scope{unit,examined,total},checks_run,checks_skipped}`、
**`uncovered[]`（必填）**、`findings[]`、`losses[]`、`outputs[]`、
`reconciliation[]`；封印后增加 `status`、`claims{allowed,forbidden}`、
`integrity{canonicalization,receipt_digest,prev_receipt_digest}`。

- 输入/输出只记 basename + 字节数 + SHA-256，不记路径与内容样本，
  回执本身不成为泄漏面。
- 挥发字段禁区：时间戳、主机名、用户名、pid、随机 id 不进回执；
  需要时间线时由外层系统把 `receipt_digest` 与时间关联。
- 回执内禁止浮点：比率写整数对（`examined/total`），置信度写枚举。
- 规范化 `json-sorted-keys/1`：键字节序排序、无空白、数字归一化；
  `receipt_digest` = 去掉该字段后的规范形 SHA-256。

## 状态推导 / Status derivation（取最低档）

| status | 触发条件（任一命中即降级） |
|---|---|
| `failed` | 对账方程不成立、blocker 发现 |
| `triaged_only` | 无实质输出，或 examined=total=0 |
| `partial` | examined<total、total 未知、uncovered 含 high/blocker 风险、截断损失、检查因输入不可达跳过 |
| `complete_with_warnings` | warn/high 发现、已登记损失、检查被选项关闭、uncovered 含 warn 风险、检查 warn/fail |
| `complete` | 以上皆无：全覆盖、无损失、无警告 |

退出码：0=complete，1=complete_with_warnings/partial/triaged_only
（先读回执），2=用法/IO，3=failed，4=校验不通过。

## uncovered 理由枚举（只增不改）

`not_implemented` · `out_of_scope` · `input_inaccessible` ·
`truncated_by_limit` · `sampled` · `heuristic_only` ·
`external_unchecked` · `semantic_unverified`

每条必须带 `area`、`risk`（info|warn|high|blocker）、`next_step`。
`uncovered` 为空 ⇔ examined=total 且 checks_skipped 全为
`not_applicable`，校验器强制此自洽性。
agent 产物几乎恒有 `semantic_unverified`：形式跑通 ≠ 内容正确。

## 校验 / Verification（不重跑生产者）

1. 结构合法、必填齐全、身份字段非空；重复键、浮点、挥发字段拒绝。
2. `receipt_digest` 可复算（防改账）。
3. `status` 按上表复算一致（防宣称冒充）。
4. 对账方程逐条成立且 `holds` 与复算一致。
5. `uncovered` 自洽性（见上）。
6. `claims.allowed` 非空且不含账本不支持的全称断言；
   非 complete 时 `claims.forbidden` 必须非空。
7. 可选：`--check-files DIR` 复核输入/输出哈希与字节数（防换货）；
   `--prev FILE` 复核回执链衔接。
能重跑时再加：同输入同选项重跑，输出哈希与链头一致。

## 诚实边界 / Honest limits

回执证明一致性与来源，不证明真理。生产者可以编造自洽假账；
回执把造假成本从「说一句成功」提高到「编一整套能过校验的账」，
并留下可追责的签名物。哈希证明身份不证明正确；覆盖是自声明的，
取决于检查清单（registry）完备性，所以 registry 必须版本化公开。
语义层只能用 `semantic_unverified` 标边界，不能替你验——
标出来本身就是价值：阻止形式成功被误读为内容成功。

## 消费方契约 / Consumer contract

先读回执再读产物；status 非 complete 时禁止声称「已处理完毕」，
汇报必须复述 uncovered 的 high 以上项；对外文本的全称断言必须能在
`claims.allowed` 找到支撑；uncovered 的 high/blocker 项要么补查，
要么由人显式接受并引用 `receipt_digest` 记录，不许默认放行。

## 版本化 / Versioning

receipt/1（及同仓 taint/1）是规范大版本：`schema_version`
恒为 `"receipt/1"`，字段只增不改名，status/uncovered.reason
等枚举只增不删（消费方须容忍未知值），状态推导规则表与
规范化 `json-sorted-keys/1` 不改义。破坏性变更升 receipt/2，
旧回执永远可被新版 `verify` 复查或明确报不兼容，绝不静默
误读。`receiptvet schema` 打印机器可读结构，与本页同步维护。

receipt/1 (with taint/1 in this repo) is the spec major
version: `schema_version` is always `"receipt/1"`, fields are
additive only, enums only grow (consumers must tolerate unknown
values), and the status-derivation table plus
`json-sorted-keys/1` canonicalization never change meaning.
Breaking changes bump to receipt/2; old receipts stay verifiable
or fail loudly as incompatible. `receiptvet schema` prints the
machine-readable structure, kept in sync with this page.

## 规范套件 / The vet spec suite

| 规范 Spec | 管什么 Scope | 链接 |
|---|---|---|
| pipefit skill-lint/1 | 技能包 lint 规则与分数徽章 | https://github.com/xiaoyuzhou21/pipefit/blob/main/docs/skill-lint-rules.md |
| unpackvet archive-check/1 | 解压前体检 finding 编号与退出码 | https://github.com/xiaoyuzhou21/unpackvet/blob/main/docs/archive-check-1.md |
| ctxscrub/1 | 上下文条目 provenance schema 与写入闸门 | https://github.com/xiaoyuzhou21/ctxscrub/blob/main/docs/ctxscrub-1.md |
| receipt/1 + taint/1（本页） | 确定性回执账本与来源授权 | 本页 · [taint-1.md](taint-1.md) |
| guardvet manifest/1 | 统一入口工具清单与路由契约 | https://github.com/xiaoyuzhou21/guardvet/blob/main/docs/guardvet-manifest-1.md |
| 套件总览 Suite index | 全部规范的版本与状态 | https://github.com/xiaoyuzhou21/guardvet/blob/main/docs/specs.md |
