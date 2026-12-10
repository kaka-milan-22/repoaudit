# RepoAudit

RepoAudit 用于静态审计第三方开源项目中的 Credential Access、Data Exfiltration、隐藏后门及 Supply Chain 风险。每条 Finding 都能回到具体版本的文件、行号和 Evidence digest。同 Commit 复审见 [Navop HTML 报告](docs/v0.2/navop.html) 和 [新旧对照](docs/v0.2/navop-review.md)，配置细节见 [English README](README.md)。


```sh
repoaudit scan https://github.com/owner/repo
```

在可信 checkout 内执行 `uv sync --locked`，用 `uv run repoaudit` 启动。安装本地构建的 wheel 可用 `uv tool install dist/repoaudit-0.2.2-py3-none-any.whl`。默认关闭 AI，`--no-ai` 保留静态规则、Data Flow、已配置 Scanner、评估与报告。首页分别显示恶意行为、漏洞风险、Supply Chain Integrity、审计完整性。Advisory 保留官方 Severity，同时单列锁定版本、依赖关系和运行时可达性。源码审计无法证明任意软件绝对安全。[第三轮 Navop 报告](docs/hardening/navop.html) · [Release Notes](CHANGELOG.md)

**Experimental AI Review 默认关闭，仅供人工复核。** 七个独立样例均通过引用校验，语义分类命中 4/7；Navop 新增已确认 Finding 为零，模型意见不参与风险评级。[纯静态报告](docs/hardening/navop.html) · [Static + AI](docs/hardening/navop-with-ai.html) · [质量与费用](docs/hardening/semantic-results.json)

### v0.2.1 的 Advisory 判读

[AnB 实测对照](docs/v0.2.1/comparison.md)记录了官方 HIGH 命中 Go Module Version、实际 import 与受影响 Package 不同的场景。JSON 保留每个 Scanner 的原始版本、Alias、Severity 和证据来源。Effective Exposure 可以为 UNDETERMINED。函数入口访问数、未解析调用、Unsupported Constructs 和预算耗尽分别报告。Scorecard 分别记录进程执行与单项检查状态，全为无分值检查时覆盖状态为 SKIPPED。Synthetic Secret 分类要求测试上下文和内容证据，不调用第三方服务验证凭据。

使用 `repoaudit --version` 核对安装版本，`scan --progress` 显示获取与扫描阶段。公开 GitHub Repository 默认匿名访问。显式设置 `GITHUB_TOKEN` 后仅对 GitHub API 启用认证，先检查 Repository 可见性，再解析 Revision。按 SHA 下载 Archive 始终使用匿名请求。Redirect 与环境 Proxy 默认禁用。瞬态错误最多重试两次，受统一时间与下载预算限制。可选 Metadata 的失败原因保存在 `metadata.http_failures`。每次生成报告请选择新路径。

## 快速开始

在 RepoAudit 自己的目录运行 uv，把目标作为 CLI 参数传入。需要 Python 3.12+。在第三方项目目录直接运行包管理器可能加载该项目的配置。

```sh
uv sync --locked
uv run repoaudit doctor
uv run repoaudit scan ./tests/fixtures/suspicious --no-ai
uv run repoaudit scan ./tests/fixtures/benign --offline
uv run repoaudit scan https://github.com/feigeCode/navop --ref b8b0c3e3614da0b5e18b6deefea678602cb1794b --level deep --official-scanners --no-ai --format json --output report.json
uv run repoaudit scan ./tests/fixtures/suspicious --format html --output ./report
uv run repoaudit diff old.json new.json
uv run repoaudit history
uv run repoaudit config init
```

支持 Terminal、JSON、Markdown、dark HTML、SARIF。无扩展名的输出路径按目录处理。已有报告受到覆盖保护。CLI 返回 0 表示生成了结果，CI 应同时判断顶层状态和每个 Check 的状态。

## 分析范围

quick 执行 Inventory、可用 Metadata、YAML Rules 与 External Endpoint Discovery。standard 增加 Dependency Inventory、Python AST Data Flow、配置好的 Scanner 和可选 LLM。deep 使用 Tree-sitter 和统一 IR 分析 Python、Rust、JavaScript、TypeScript 与 Go，追踪受支持的变量、字段、参数和返回值。规则覆盖 Python、JS/TS、Go、Rust、Bash、PowerShell 及部分 Manifest，每文件每规则保留首处命中。

verified 表示在受支持的静态表达式中，敏感值确实进入了 HTTP request body。PARTIAL_PATH 表示存在未完整解析的调用或中间步骤。HEURISTIC_MATCH 表示规则线索。Coverage 分维度显示，单纯 Capability 单独计数。untraceable 表示只有 Source 线索。调用是否实际发生、是否获得用户授权、是否具有恶意仍需核查。每个 URL hostname 最多保留四条文件引用，文档和测试中的 URL 也会进入清单。

HIGH 或 CRITICAL 触发 HIGH_RISK，MEDIUM 触发 REVIEW_REQUIRED。缺少有效结果或重要检查未完成时会记录 INCOMPLETE。即使顶层需要复核，也应查看独立的 Coverage。工具不根据单条规则或 LLM 回复确认恶意。未发现显著问题仅适用于本次审计范围。

## 获取与隔离

远程获取仅支持公开 HTTPS GitHub URL。先通过 API 锁定 Commit SHA，再读取具有大小限制的源码 ZIP；不 checkout、不执行目标代码、不下载 Submodule 或 LFS 对象。Repository Metadata 包括最近最多 20 个 Commit 的作者分布、最多五个 Release、GitHub 报告的签名状态与可见的默认分支保护信息。无法获取的字段标为 Unknown。Archive 可能受 export-ignore 影响。

本地 Git 根目录默认读取已提交版本，也可指定 ref。系统 Git 仅在隔离的临时对象库读取数据。未提交修改、linked worktree、仅依赖 alternates 的对象库不在此模式覆盖范围。普通目录使用受审文本生成确定性的 synthetic Git commit，并明确标记来源。本地遍历拒绝 Symlink、特殊文件、Hard Link 和敏感凭据路径。单文件上限 1 MiB，接受文本总量上限 128 MiB，CLI 总时限七分钟。

## Scanner 与 LLM 配置

准备环境时运行 `uv run tools/prepare_scanners.py --images --trivy --osv`。运行 `repoaudit doctor --official-scanners` 核对本机镜像，再在 scan 加 `--official-scanners`。六个官方 Scanner 的 Registry、Digest 和数据库时间均有记录。扫描使用 non-root、禁网、只读容器；准备步骤可以独立更新离线数据库。用户提供的 Linux Scanner binary 也可按 SHA256 固定后放入容器执行。[Scanner 配置与实测](docs/scanner-integration.md)

以下命令适用于 v0.2.2 Tag 之后的 `main`。首次运行 `repoaudit config init`，编辑输出路径中的配置文件。使用官方 OpenAI 时设置 `provider = "openai"`、`endpoint = "https://api.openai.com/v1/chat/completions"`、默认 Model、Budget 和 `allow_send = true`。API Key 通过环境变量 `OPENAI_API_KEY` 提供。

```sh
repoaudit scan TARGET                     # 纯静态扫描，包括已配置 Provider 的情况
repoaudit scan TARGET --ai                # 使用已配置的 Model 和 Budget
repoaudit scan TARGET --ai --model MODEL  # 仅覆盖本次扫描的 Model
```

`--no-ai` 保留为显式静态模式。`--ai` 支持 standard 和 deep，与 `--no-ai`、`--offline` 互斥。启用 USD 上限时，切换 Model 需要先在 `[model_pricing."MODEL"]` 下为该模型配置 `input_usd_per_million`、`output_usd_per_million`。重试与首次请求共用 Budget。

配置与 SQLite 默认在 `~/.repoaudit/`，可通过 REPOAUDIT_HOME 选择可信目录。配置文件支持 provider、endpoint、model、allow_send、timeout、max_tokens、candidates、concurrency、token_budget、disabled_scanners 和 scanner_images。OpenAI、Anthropic、OpenAI-compatible 和 Ollama 协议均有 Adapter。endpoint 填完整 API 路径，Key 经 OPENAI_API_KEY 或 ANTHROPIC_API_KEY 提供。自定义 endpoint 使用 REPOAUDIT_PROVIDER_KEY；Ollama 限制为 loopback。

```toml
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1/chat/completions"
model = "your-installed-model"
allow_send = true
```

运行 `repoaudit scan TARGET --preview-ai --format json` 可以在发送前查看实际候选片段及 Endpoint。每条包含脱敏的主片段、最多 12 条引用，以及可取得的项目用途、函数声明、Source-to-Sink 和授权边界。context_window、max_input_tokens、max_tokens、max_requests、requests_per_minute 和 retries 控制预算与重试，cost_budget_usd 需要同时指定模型单价。response_cache_seconds 默认关闭。Secret Redaction 无法保证识别所有敏感信息。offline 只接受本地目标，并禁用全部 LLM 调用。LLM 没有工具调用权限，返回结果必须满足 Pydantic Schema 并匹配实际发出的证据行。失败结果记录为 Unverified Hypothesis，模型无法修改确定性 Finding 和风险状态。

## 当前边界与开发计划

SQLite 缓存与版本和配置绑定的规则命中位置，同时存储审计历史。默认不存源码、Scanner 原始 stdout 或 LLM 原文。diff 可比较风险指纹、Domain、部分依赖声明、权限、安装脚本、Binary 路径及加密和更新相关线索。Scanner 输出保留摘要及定位信息；Manifest 级结果有时只能引用文件首行。verify-release 可对显式提供的本地文件验证 SHA256、Sigstore Bundle，或核对 GitHub SLSA 的 Repository、Workflow、Commit 和 Artifact Digest。仍未验证 Binary 与 Source 的可复现等价性。

下一阶段优先完善复杂分支、Trait / Interface Dispatch、异步回调和跨模块调用摘要。已验证的功能、未覆盖场景与样本指标见 [Data Flow](docs/data-flow.md)、[Benchmark](docs/benchmark.md)、[Self Security Audit](docs/v0.2/self-audit.md) 和 [Threat Model](docs/threat-model.md)。许可证为 MIT。
