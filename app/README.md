# receiptvet 桌面版（回执查看器 / 验证器）

给不用命令行的人准备的 receiptvet：双击打开，把 `receipt.json`
拖进窗口（或点按钮选文件），就能看到中文验证结果——状态是不是
由账目推导的、哪些没覆盖、能声称什么/禁止声称什么、校验过没过。
没有回执时点「生成并验证样例回执」，马上看一张真的。

它没有自己实现验证逻辑：桌面版是壳，文件交给打包在 App 里的
receiptvet CLI（sidecar）跑 `receiptvet verify <文件> --json`，
界面把回执账目和验证结论一起展示。所以：

- **只读**：不会修改你的回执文件；
- **本地运行**：App 代码里没有网络请求，不上传；
- 状态、退出码（0 完整 / 1 先读回执 / 2 用法·IO / 3 失败 /
  4 校验不通过）与 CLI 完全一致，细节看仓库根 README。

> 诚实标注：界面逻辑与 sidecar 调用在 CI 三平台构建验证；
> 作者本机无桌面环境，未做真机点击验证。

## 下载安装（中文在前）

到 [Releases](https://github.com/xiaoyuzhou21/receiptvet/releases)
找 `app-v*` 版本：

| 系统 | 下载这个 | 怎么装 |
|---|---|---|
| macOS（Apple Silicon） | `receiptvet_*_aarch64.dmg` | 打开 dmg，把 receiptvet 拖进「应用程序」 |
| macOS（Intel） | `receiptvet_*_x64.dmg` | 同上 |
| Windows | `receiptvet_*_x64-setup.exe`（或 `.msi`） | 双击安装 |
| Linux（Debian/Ubuntu） | `receiptvet_*_amd64.deb` | `sudo apt install ./receiptvet_*.deb` |
| Linux（其他） | `receiptvet_*_amd64.AppImage` | `chmod +x` 后双击（体积大，能用 deb 就用 deb） |

下载后对照同页 `SHA256SUMS.txt` 校验。

## 未签名，先说清楚

没买代码签名证书：macOS 只做 ad-hoc 签名、未公证，第一次打开
被 Gatekeeper 拦时 **右键 App → 打开 → 再点「打开」**（或到
「系统设置 → 隐私与安全性」点「仍要打开」）；Windows SmartScreen
弹「Windows 已保护你的电脑」时点 **「更多信息」→「仍要运行」**。
只需要做一次。被系统拦不等于有毒，但请只从本仓库 Release 下载
并核对 SHA256。

## English

Desktop receipt viewer/verifier: drop a `receipt.json` in, get the
verdict (status derived from accounts, `uncovered[]`, allowed /
forbidden claims) from the bundled CLI sidecar. Read-only, local,
no uploads. Unsigned build — see the Chinese section above for the
Gatekeeper / SmartScreen first-open steps and the download table.
