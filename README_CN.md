<p align="center">
  <img src="docs/assets/repoaudit.svg" width="96" height="96" alt="RepoAudit">
</p>

<h1 align="center">RepoAudit — Repository Security Auditor</h1>

<p align="center">对固定 Commit 进行 SAST、SCA 和 Secret Scanning，在 CI 中报告证据与覆盖缺口，辅助开发者修复问题。</p>

<p align="center"><a href="https://github.com/kaka-milan-22/repoaudit/releases/tag/v0.3.0">下载 v0.3.0</a> · <a href="#安装">安装指南</a> · <a href="docs/v0.3.0/acceptance.md">验收报告</a> · <a href="docs/threat-model.md">威胁模型</a></p>

<p align="center"><sub>Python 3.12+ · macOS arm64 · Linux amd64 · <a href="LICENSE">MIT License</a></sub></p>

<p align="center"><a href="README.md">English</a> · <strong>简体中文</strong></p>

## v0.3.0 更新

[准备 Scanner 镜像和数据库](docs/scanner-integration.md)后，使用 `repoaudit scan ./project --offline --no-ai --official-scanners --level deep --format json`。Semgrep 从安装包校验并加载[五种语言的规则](docs/v0.3.0/semgrep.md)，扫描时不下载规则。[文件回执](docs/v0.3.0/projection.md)分别说明投递范围、已确认分析的文件和 UNKNOWN。

Rule Engine 保留同一行的多个位置，报告明确列出[匹配截断](docs/v0.3.0/rules.md)和 [IR 传播障碍](docs/v0.3.0/ir.md)。CodeQL 结果在 AI Review 前完成关联与去重。AI 默认关闭。参见 [JSON 迁移说明](docs/v0.3.0/report.md)和[新旧版实测与限制](docs/v0.3.0/acceptance.md)。

RepoAudit 是 Repository Security Auditor。对自有项目，它提供 SAST、SCA、Secret Scanning 和 CI Integration，帮助开发者根据文件、行号和依赖版本完成 Remediation。对第三方代码，它提供人工复核所需的线索。独立实验表明，现有分析无法可靠识别未知恶意软件；干净或不完整的报告都不足以自动批准生产部署。恶意代码检测研究独立于产品发布。[研究记录与决策](docs/research/malware-detection.md)

### 实际使用场景

| 场景 | RepoAudit 的价值 |
| --- | --- |
| 下载陌生开源项目 | 检查可疑 Data Flow、外部地址、漏洞和 Supply Chain 风险 |
| 安装 MCP Server / AI Agent | 检查敏感文件访问、命令执行能力和潜在数据外传 |
| 自己开发项目或使用 AI 生成代码 | 检查安全回归和不安全的实现 |
| 项目或依赖升级 | 比较不同 Revision 的 Finding 与风险指标 |
| CI/CD | 在合并和发布前进行基于证据的安全审查，并检查覆盖是否完整 |

重点保护的敏感资产包括 SSH Private Key、Kubeconfig、Cloud Credentials、GitHub Token、LLM API Key、钱包 Private Key 和本地 Vault。这些是威胁模型中的资产示例，不代表所有访问方式都能被检测到。

### 推荐使用流程

1. 对指定 Revision 进行本地静态扫描。
2. 核查 Finding、源码证据、Data Flow 和 Audit Completeness；在明确授权后，可使用可选 AI Review 辅助分析。
3. 拒绝或进一步调查尚未解决的重大风险。风险可接受时，先在隔离环境中以最小权限验证，再授予真实凭据的访问权限。

RepoAudit 不构建、不安装、不测试、不启动目标项目。静态扫描无法可靠发现所有后门、混淆 Payload 或运行时下载行为，也无法仅凭源码证明 Release Binary 与源码一致。未发现显著问题不等于软件绝对安全。详见[威胁模型](docs/threat-model.md)。

## 报告预览

以 AnB 的 `ec5c1c5` 为例。两个 Scanner 对同一 Go Module 给出 8 条记录，按官方 Alias 归并为 4 个 Advisory，最高 Severity 为 HIGH。源码中观察到的 Import 是 `argon2` 和 `sha3`，Advisory 涉及 `ssh` 和 `openpgp`。传递依赖是否会调用受影响代码仍为 Unknown。

| 评估维度 | 报告结果 |
| --- | --- |
| Malicious behavior | `NO_CONFIRMED_BEHAVIOR` |
| Vulnerability risk | `HIGH` |
| Supply chain integrity | `UNVERIFIED` |
| Audit completeness | `PARTIAL` |

本次报告建议仅在隔离环境中评估。静态审计无法证明任意软件完全安全。[AnB JSON](docs/v0.2.1/anb.json) · [证据与对照](docs/v0.2.1/comparison.md)

## 安装

用 uv 安装 GitHub Release 中的 wheel，然后核对版本。

```sh
uv tool install https://github.com/kaka-milan-22/repoaudit/releases/download/v0.3.0/repoaudit-0.3.0-py3-none-any.whl
repoaudit --version
```

从可信的 RepoAudit checkout 运行时，先执行 `uv sync --locked`，再通过 `uv run repoaudit` 调用。请在被审计项目目录之外运行 CLI。

## 首次扫描

传入公开 GitHub URL 或本地目录。默认执行静态扫描，可用 `--ref` 固定复审版本。

```sh
repoaudit scan https://github.com/owner/repo
repoaudit scan ./local-project --offline
repoaudit scan https://github.com/kaka-milan-22/AnB --ref ec5c1c5864ae5f8220753824e782d3807925faf4 --level deep --format html --output anb.html
```

支持 Terminal、JSON、Markdown、HTML 和 SARIF。每次输出请选择新路径。使用 `--codeql` 或 `--codeql-sarif` 时，NO_SIGNIFICANT_FINDINGS 返回 0，HIGH_RISK 或 REVIEW_REQUIRED 返回 1，INCOMPLETE 或审计错误返回 2。Finding 触发阈值时优先返回 1，未完成的检查可从 audit_completeness 和各项 check 状态查看。其他扫描模式生成报告后返回 0。用 `repoaudit history` 查看记录，用 `repoaudit diff old.json new.json` 比较两份报告。

## 分析范围

npm 报告列出 Lockfile 中的安装路径、Dependency Scope 和 Build Script 引用。Trivy 包含 Development Dependency。官方 CRITICAL Advisory 单独保留，实际 Runtime、Build、开发与测试环境的影响按证据评估。Experimental AI Review 区分引用校验、拒绝记录、Provider 失败和实际返回的用量。[三个固定 Commit 的复审对照](docs/v0.2.4/validation.md)

v0.2.6 新增对动态 HTML、含凭据的 HTTP Error 和可预测临时路径的静态检查。三个已知漏报都在旧 Commit 命中；独立 held-out 测试显示仍有明显的 Recall 缺口。[四组复审与 Benchmark](docs/v0.2.6/validation.md) · [规则和证据边界](docs/detection-rules.md)

quick 执行 Inventory、可用 Metadata、YAML Rules 与 External Endpoint Discovery。standard 增加 Dependency Inventory、Python AST Data Flow、配置好的 Scanner 和可选 LLM。deep 使用 Tree-sitter 和统一 IR 分析 Python、Rust、JavaScript、TypeScript 与 Go，追踪受支持的变量、字段、参数和返回值。规则覆盖 Python、JS/TS、Go、Rust、Bash、PowerShell 及部分 Manifest，每文件每规则保留首处命中。

verified 表示在受支持的静态表达式中，敏感值确实进入了 HTTP request body。PARTIAL_PATH 表示存在未完整解析的调用或中间步骤。HEURISTIC_MATCH 表示规则线索。Coverage 分维度显示，单纯 Capability 单独计数。untraceable 表示只有 Source 线索。调用是否实际发生、是否获得用户授权、是否具有恶意仍需核查。每个 URL hostname 最多保留四条文件引用，文档和测试中的 URL 也会进入清单。

HIGH 或 CRITICAL 触发 HIGH_RISK，MEDIUM 触发 REVIEW_REQUIRED。缺少有效结果或重要检查未完成时会记录 INCOMPLETE。即使顶层需要复核，也应查看独立的 Coverage。工具不根据单条规则或 LLM 回复确认恶意。未发现显著问题仅适用于本次审计范围。

## 获取与隔离

公开 GitHub 项目默认匿名获取，显式设置 `GITHUB_TOKEN` 可为 API 请求启用认证。Archive 始终匿名下载。用 `--progress` 查看当前阶段，可选 Metadata 失败原因记录在 `metadata.http_failures`。

远程获取仅支持公开 HTTPS GitHub URL。先通过 API 锁定 Commit SHA，再读取具有大小限制的源码 ZIP；不 checkout、不执行目标代码、不下载 Submodule 或 LFS 对象。Repository Metadata 包括最近最多 20 个 Commit 的作者分布、最多五个 Release、GitHub 报告的签名状态与可见的默认分支保护信息。无法获取的字段标为 Unknown。Archive 可能受 export-ignore 影响。

本地 Git 根目录默认读取已提交版本，也可指定 ref。系统 Git 仅在隔离的临时对象库读取数据。未提交修改、linked worktree、仅依赖 alternates 的对象库不在此模式覆盖范围。普通目录使用受审文本生成确定性的 synthetic Git commit，并明确标记来源。本地遍历拒绝 Symlink、特殊文件、Hard Link 和敏感凭据路径。单文件上限 1 MiB，接受文本总量上限 128 MiB，CLI 总时限七分钟。

## 外部 Scanner

准备环境时运行 `uv run tools/prepare_scanners.py --images --trivy --osv`。运行 `repoaudit doctor --official-scanners` 核对本机镜像，再在 scan 加 `--official-scanners`。六个官方 Scanner 的 Registry、Digest 和数据库时间均有记录。扫描使用 non-root、禁网、只读容器；准备步骤可以独立更新离线数据库。用户提供的 Linux Scanner binary 也可按 SHA256 固定后放入容器执行。[Scanner 配置与实测](docs/scanner-integration.md)

## 可选 AI Review

**Experimental AI Review 默认关闭，仅供人工复核。** 七个独立样例均通过引用校验，其中四个语义分类与标注一致。[评估结果与费用](docs/hardening/semantic-results.json)

RepoAudit 支持 OpenAI Chat Completions 和 Responses。使用 `--preview-ai` 可先在本地检查脱敏后的 Evidence。报告分别显示 API 执行、Citation Validation 和有效分类率。[Provider 配置示例](docs/semantic-review.md) · [固定 Commit 复审与 Token 实测](docs/v0.2.5/validation.md)

首次运行 `repoaudit config init`，编辑输出路径中的配置文件。使用官方 OpenAI 时设置 `provider = "openai"`、`endpoint = "https://api.openai.com/v1/chat/completions"`、默认 Model、Budget 和 `allow_send = true`。API Key 通过环境变量 `OPENAI_API_KEY` 提供。

```sh
repoaudit scan TARGET                     # 纯静态扫描，包括已配置 Provider 的情况
repoaudit scan . --preview-ai --level deep --independent
repoaudit scan . --ai --level deep --independent --model gpt-6.2-sol
repoaudit scan TARGET --ai                # 使用已配置的 Model 和 Budget
repoaudit scan TARGET --ai --model MODEL  # 仅覆盖本次扫描的 Model
```

`--no-ai` 保留为显式静态模式。`--ai` 支持 standard 和 deep，与 `--no-ai`、`--offline` 互斥。启用 USD 上限时，切换 Model 需要先在 `[model_pricing."MODEL"]` 下为该模型配置 `input_usd_per_million`、`output_usd_per_million`。重试与首次请求共用 Budget。

Finding Review 在证据不足且有新证据时最多补充一次 Context。`--independent` 用剩余 Candidate 名额检查安全属性，零 Finding 也能运行。实际发送必须显式启用 `--ai`，本地预览可单用 `--preview-ai --independent`。所有请求共享 Budget，独立结果不改变静态风险判断。

对比 `repoaudit doctor` 与 `repoaudit doctor --official-scanners` 可区分 PATH 发现、配置及隔离执行条件。仅安装同名 Binary 不会启用 Scanner。Static Rules 保留完整文本分母，另列 Eligible 和未分析原因。函数访问量不能证明所有 Flow 已解析。[Coverage 口径](docs/data-flow.md)

配置与 SQLite 默认在 `~/.repoaudit/`，可通过 REPOAUDIT_HOME 选择可信目录。配置文件支持 provider、endpoint、model、allow_send、timeout、max_tokens、candidates、concurrency、token_budget、disabled_scanners 和 scanner_images。OpenAI、Anthropic、OpenAI-compatible 和 Ollama 协议均有 Adapter。endpoint 填完整 API 路径，Key 经 OPENAI_API_KEY 或 ANTHROPIC_API_KEY 提供。自定义 endpoint 使用 REPOAUDIT_PROVIDER_KEY；Ollama 限制为 loopback。

```toml
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1/chat/completions"
model = "your-installed-model"
allow_send = true
```

运行 `repoaudit scan . --preview-ai --format json` 可以在发送前查看实际候选片段及 Endpoint。每条包含脱敏的主片段、最多 12 条引用，以及可取得的项目用途、函数声明、Source-to-Sink 和授权边界。context_window、max_input_tokens、max_tokens、max_requests、requests_per_minute 和 retries 控制预算与重试，cost_budget_usd 需要同时指定模型单价。response_cache_seconds 默认关闭。Secret Redaction 无法保证识别所有敏感信息。offline 只接受本地目标，并禁用全部 LLM 调用。LLM 没有工具调用权限，返回结果必须满足 Pydantic Schema 并匹配实际发出的证据行。失败结果记录为 Unverified Hypothesis，模型无法修改确定性 Finding 和风险状态。

## 当前边界与开发计划

SQLite 缓存与版本和配置绑定的规则命中位置，同时存储审计历史。默认不存源码、Scanner 原始 stdout 或 LLM 原文。diff 可比较风险指纹、Domain、部分依赖声明、权限、安装脚本、Binary 路径及加密和更新相关线索。Scanner 输出保留摘要及定位信息；Manifest 级结果有时只能引用文件首行。verify-release 可对显式提供的本地文件验证 SHA256、Sigstore Bundle，或核对 GitHub SLSA 的 Repository、Workflow、Commit 和 Artifact Digest。仍未验证 Binary 与 Source 的可复现等价性。

下一阶段优先完善复杂分支、Trait / Interface Dispatch、异步回调和跨模块调用摘要。已验证的功能、未覆盖场景与样本指标见 [Data Flow](docs/data-flow.md)、[Benchmark](docs/benchmark.md)、[Self Security Audit](docs/v0.2/self-audit.md) 和 [Threat Model](docs/threat-model.md)。许可证为 MIT。

### CI 判定

使用已准备的 Scanner 和数据库运行 `repoaudit scan ./project --level deep --offline --no-ai --official-scanners --strict-exit --format json`。新增的 `scan_outcome` 优先反映覆盖缺口；即使返回 INCOMPLETE，仍应读取 `findings`。启用该选项时，PASS、FINDINGS_DETECTED、INCOMPLETE、ERROR 的 exit code 依次是 0、1、2、3。CLI 参数错误沿用 2。未启用时保留原有 exit code。[审计结果及复现命令](docs/static-audit/report.md)

Deep Scan 可追踪受限的布尔条件分支，并在 `metadata.npm_lifecycle` 中给出 npm script、单命令 Shell wrapper 和隐式 node-gyp 入口。命中的文件内可能包含从未调用的函数。原生 `--codeql` 在 macOS 依赖 sandbox-exec，在 Linux 依赖 `/usr/bin/bwrap` 和可用的 user namespace；沙箱或建库失败会保留覆盖缺口。[最终验收和原生 CodeQL 执行记录](docs/static-audit/final/acceptance.md)

v0.2.9 已在 OrbStack 的 Ubuntu 22.04 amd64 用户空间通过原生 CodeQL 验证，使用 bubblewrap 0.6.1，要求可用的 user namespace。[Linux 执行记录](docs/v0.2.9/linux-codeql.json)

### 资源限制与 Coverage

本机可信配置新增 `text_budget_mib`（默认 128，范围 1–512）、`flow_seconds`（默认 75，范围 1–180）、`flow_expressions`（默认 200 万，范围 1,000–800 万）和 `scanner_parallelism`（默认 1，范围 1–6）。已接纳文本超过 8 MiB 时进入匿名临时文件，超过剩余预算的文件记入 `skipped_files`，后续小文件仍可接纳。JSON 新增 `checks[].outcome`、`finding_class`、`evidence_scope`。恶意行为结论见 `assessment.malicious_behavior`。下游应同时读取 `coverage`、`metadata.ir_entry_gaps` 和 `metadata.ir_index_gaps`，运行时可达性需要单独证据。

`scan --official-scanners` 默认逐个运行 Scanner。在可信本机 TOML 中设置 `scanner_parallelism = 2` 可启用并行。默认表为 `scanner_timeouts = { gitleaks = 180, scorecard = 90 }`；显式提供的表会替换默认表，未列出的 Scanner 使用全局 `timeout`（默认 45 秒）。每项接受 1–180 的整数秒数，CLI 整体时限仍为七分钟。每次调用的脱敏回执和清理状态见 `metadata.scanner_attempts`。
