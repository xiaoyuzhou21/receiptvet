# receiptvet

> 🧭 **统一入口**：这个小工具现在收在 [guardvet 守验](https://github.com/xiaoyuzhou21/guardvet) 一个入口里
> （一个二进制 + 一个 MCP 服务器 + 一个路由 Skill，全部工具清单与安装方法都在里面）。
> 本仓保留、照常可用，维护降频为周巡检，修 bug 和真实反馈照样欢迎。
> 主线在 [pipefit](https://github.com/xiaoyuzhou21/pipefit)，主推 [unpackvet](https://github.com/xiaoyuzhou21/unpackvet)。

**给工具和 agent 的确定性回执层：状态由账目推导、未覆盖必填、结论可机读；污点来源决定工具参数能否执行。**

[English](README.md) · [receipt/1 规范](docs/receipt-1.md) · [taint/1 污点授权](docs/taint-1.md) · [vet 规范套件](https://github.com/xiaoyuzhou21/guardvet/blob/main/docs/specs.md) · [基准实测](BENCH.md) · [更新日志](CHANGELOG.md)

凡是会说「完成 / 通过 / 没问题」的工具，都应该出一张回执：查了什么、
**没查什么**、丢了什么、凭什么能声称什么。receiptvet 就是这一层账本——
单个零依赖 Rust 二进制（附带库），无账号、无密钥、无网络，
校验器本身没有供应链要信任（`#![forbid(unsafe_code)]`，JSON 与
SHA-256 均在 std 上手写）。

## 三条铁律

1. **状态由账目推导，不由生产者宣称。** `complete` /
   `complete_with_warnings` / `partial` / `triaged_only` / `failed`
   由覆盖、发现、损失与对账方程按同一张规则表算出，封印与校验共用。
   草稿在部分覆盖的账本上宣称 `complete`，会被直接拒绝。
2. **`uncovered[]` 必填。** 「没查」和「查了没问题」是两种结论，
   必须在数据层可区分；`uncovered` 为空只在全覆盖时自洽。
3. **结论机读化。** `claims.allowed` / `claims.forbidden` 限定汇报、
   CI 门禁或 agent 能说什么；非 complete 账本上的全称断言
   （「全部通过」「完整处理」）校验不过。
4. **来源决定授权（taint/1，事前层）。** 每值带来源标签
   （`untrusted-web < llm < tool < trusted < user`），传播取最弱，
   改写/翻译/base64 洗不白；敏感工具参数须 `trusted`/`user`，
   不可信派生直接拒绝、`llm`/`tool` 派生需用户背书，判定入账
   并绑入哈希链。见 [docs/taint-1.md](docs/taint-1.md)。

## 快速开始

```bash
# 一句话让你的 AI 安装：从 https://github.com/xiaoyuzhou21/receiptvet 安装 receiptvet
# （下载对应平台的 Release 压缩包，核对 SHA256SUMS.txt，把二进制放进 PATH）

receiptvet demo --out receiptvet-demo     # 样例负载，冷/热各跑一遍并自校验
receiptvet verify receiptvet-demo/receipt.json
receiptvet view receiptvet-demo/receipt.json --out receipt.html
```

封印你自己工具的账本（任何语言，输入只是 JSON）：

```bash
receiptvet seal examples/draft-receipt.json --out receipt.json
receiptvet verify receipt.json --check-files ./outputs
```

带内容寻址缓存与哈希链回执地跑确定性工具调用：

```bash
printf '%s\n' \
  '{"id":"a","tool":"analyze_file","args":{"path":"data.txt"}}' \
  '{"id":"b","tool":"sum","args":{"numbers":[1,2,3]},"depends_on":"a"}' \
  | receiptvet run --receipt receipt.json
```

执行前先过污点授权（网页发票诱导转账会被拒，判定入账）：

```bash
receiptvet authorize examples/authorize-call.json --receipt auth-receipt.json
# transfer_money：拒绝（to 不可信派生，要求 >=trusted）退出码 3
printf '%s\n' '{"id":"a","tool":"hash_file","args":{"path":"data.txt"},"labels":{"path":{"trust":"tool","origin":"file listing"}}}' \
  | receiptvet run --require-labels --receipt receipt.json
```

缓存命中跳过执行、永不跳过账本：调用照常登记入链。身份是文件
**内容**（SHA-256）而非路径或 mtime，内容变了绝不可能命中旧结果；
缓存条目损坏按未命中重算自愈，绝不返回错结果。

## 命令

| 命令 | 作用 |
|---|---|
| `seal <draft.json\|-> [--out FILE]` | 校验账本、推导状态、补 claims、盖摘要 |
| `verify <receipt.json> [--check-files DIR] [--prev FILE]` | 复算状态与摘要、查对账与 claims，可选复核文件哈希与回执链 |
| `run [--input FILE] [--cache-dir DIR] [--no-cache] [--receipt FILE] [--require-labels\|--policy FILE]` | 流式 JSONL 工具调用 → 事件 + 封印 receipt/1；可选 taint/1 事前授权 |
| `authorize <call.json\|-> [--policy FILE] [--receipt FILE]` | taint/1 来源授权判定（0 放行/1 需背书/3 拒绝/4 输入不合法） |
| `demo [--out DIR] [--force]` | 确定性样例、冷/热跑、自校验、HTML 查看页 |
| `view <receipt.json> [--out FILE.html]` | 单文件离线 HTML 回执查看页 |
| `tools` | 列出内置确定性工具 |
| `cache stats\|prune` | 查看 / 淘汰内容寻址缓存 |
| `schema [taint]` | 打印 receipt/1 / taint/1 结构 |
| `mcp` | MCP 服务（stdio）：`receipt_seal`、`receipt_verify`、`receipt_run`、`receipt_tools`、`receipt_authorize` |

界面默认中文，`--lang en` 切英文，中间跟随 locale（`LC_ALL`/`LANG`）；
有人类摘要的地方都有 `--json`。

退出码：`0` 完整 · `1` 先读回执（警告/部分/仅分诊）· `2` 用法/IO ·
`3` 失败 · `4` 校验或账本不合法。退出码与状态恒一致。

## 实测（带口径）

8 文件 × 约 512 KiB 的 `analyze_file` 负载，no-cache 与热缓存配对交错
多轮、取每轮倍数的中位：共享 VM 争抢下两轮实测 **4.67×–5.08×**
（单轮 4.14×–7.47×）。冷/热/no-cache 的输出哈希与回执链头完全一致，
这是 `bench.sh` 的硬门而非期望。方法与诚实解读见 [BENCH.md](BENCH.md)。

污点语料（自造集，回归锁定于 `tests/taint_corpus.rs`）：30 例注入
攻击拦截 **27/30 = 90%**（deny 25 + ask 2，基线 0%），26 例正常
误拒 0、ask 摩擦 15.4%；判定中位约 0.0003 ms（计时器粒度下限）。
3 例预期漏检计入分母并逐条解释。自造集测机制、不可外推野外。

## 回执证明什么、不证明什么

回执证明**一致性与来源**：这些输入（按哈希）、这个工具版本、这个覆盖面、
这些损失、这个推导状态。它不证明真理：生产者可以编造自洽的假账，
覆盖是自声明的，语义正确性不在射程内——所以 `semantic_unverified`
是一等 `uncovered` 理由，agent 运行默认登记。防线是确定性重跑 +
独立校验 + 公开版本化的检查清单。签名/锚定类方案别处已有；
receiptvet 刻意保持本地、无密钥、无账号，专注那些方案不建模的
覆盖/结论账本。

## 桌面版 App（回执查看器 / 验证器）

不用命令行也能读回执：桌面版把 `receipt.json` 拖进窗口即可验证，
状态、未覆盖、能声称/禁止声称什么一屏看清；没有回执可一键生成
样例。下载（到 [Releases](https://github.com/xiaoyuzhou21/receiptvet/releases)
找 `app-v*` 版本，对照 `SHA256SUMS.txt` 校验）：

| 系统 | 下载这个 | 怎么装 |
|---|---|---|
| macOS（Apple Silicon） | `receiptvet_*_aarch64.dmg` | 打开 dmg，拖进「应用程序」 |
| macOS（Intel） | `receiptvet_*_x64.dmg` | 同上 |
| Windows | `receiptvet_*_x64-setup.exe`（或 `.msi`） | 双击安装 |
| Linux（Debian/Ubuntu） | `receiptvet_*_amd64.deb` | `sudo apt install ./receiptvet_*.deb` |
| Linux（其他） | `receiptvet_*_amd64.AppImage` | `chmod +x` 后双击（能用 deb 就用 deb） |

未签名（没买证书）：macOS 第一次打开右键 App → 打开；Windows
SmartScreen 点「更多信息 → 仍要运行」。详见 [app/README.md](app/README.md)。

诚实说明：回执的主要消费者仍是 CI 门禁和 agent，CLI 本体保持
零依赖、无供应链；桌面版是**可选的** Tauri 壳，验证逻辑全部由
打包在 App 里的同一份 receiptvet CLI 完成，壳本身不做判定。
介意 webview 供应链的，继续用一键安装 + `view` 的单文件离线
HTML 查看页即可。

## 安装

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/xiaoyuzhou21/receiptvet/main/install.sh | sh
# Windows (PowerShell)
irm https://raw.githubusercontent.com/xiaoyuzhou21/receiptvet/main/install.ps1 | iex
# 源码构建
cargo build --release
```

也可 `cargo install receiptvet`（crates.io）。MIT 许可。
