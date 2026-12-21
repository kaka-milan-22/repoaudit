# 验证方法、边界与未解决问题

## 可复核对象

[协议](protocol.md) 在取用新样本前提交。[检测源码](https://github.com/kaka-milan-22/repoaudit/tree/74a90e7d78675d8d66745d68cc31d8cd83a9c8e9) 在读取 Holdout 之前冻结。[候选清单](candidate.json) 绑定源码、环境与脚本摘要，[Holdout 清单](blind-freeze.json) 绑定样本和排除清单。外部交付包持有原始回执、逐例表、选择与计分脚本。未将第三方代码或原始目标文本上传到此仓库。

2026-12-21，macOS 27.3 arm64，Python 3.13.11，uv 0.13.12，Docker Engine 29.8.2 linux arm64。检查了六个本地 image ID、catalog 和八个数据库文件的 SHA256。Semgrep CE 1.189.0 独立组与内嵌组使用同一个 29 条规则的本地 pack，SHA256 为 `186d85e2efeac6246c810d803ae5749674d765c2259de7e6d7344aeb0f755364`。Gitleaks 8.30.1、Trivy 0.77.0、OSV-Scanner 2.7.1、Syft 1.57.2 和 Scorecard 5.7.0 保持原始 digest。容器只读、非 root、禁网络、限制资源，不运行第三方项目或其测试，不安装其依赖，不接受目标 scanner 配置。禁用 AI 和 CodeQL，实际模型请求为 0。安装与构建仅用于可信的 RepoAudit 自身。

Development 复用 [v0.2.11](https://github.com/kaka-milan-22/repoaudit/tree/244ef589202232321fa803017fc52b27bfd83275) 与 [v0.3.0](https://github.com/kaka-milan-22/repoaudit/tree/741aca4edca876cafa68890f532d64f3aa5b99c2) 原始归档。先校验全部 48 对 JSON 与 SARIF、16,688 个历史决策、5,954 个历史错例及证据摘要，主比较仅保留既定 3,830 个完整样本。新对照共两轮，每个批次为独立进程，第二轮反向运行各组。旧版计时来自同机历史回执，没有重新交错调度旧版。计分用第一轮，第二轮校验一致性。两组所有比较臂均无决策翻转。检测结果来自实际扫描，独立 Semgrep 的 SARIF 从同次原始 JSON 转换。

每个标注最多匹配一次。原生 Finding 的主证据摘要逐行复核，独立 Semgrep 用固定源码行派生摘要。新路径同时检查 source、步骤、sink、flow_indices 与路径顺序。Development 有 254 条未对齐原始告警，Holdout 有 133 条。未声明 CWE、不同 CWE 或不在标注行的其他问题不计为 TP 或 FP。TN 不意味着该文件没有其他告警。Holdout 的 1,954 个标注和目标行摘要另行复核。两组均无使样本无法配对的失败。Rust 解释障碍等部分覆盖按原协议继续计分，见 [coverage.json](coverage.json)。

[metrics.csv](metrics.csv) 的 ALL 表示逐臂可评分样本，PAIRED 表示所有臂共同可评分样本。CONTRIBUTION 衡量组件在相同标签上的贡献。对没有执行或没有对应标签的组件，该口径的 TN 和 FN 不能当成该组件独立准确率。Gitleaks、SCA、SBOM、Scorecard 的专项召回率没有在这里测量。Flow 包含原有敏感数据分析和新请求追踪，Rules 包含第一方规则及非流结构检查。NoFlow 保留 Scanner 和 Semgrep 上下文校准。两批的完整命中集合均等于 NoFlow 与 Flow 的并集。每轮峰值和总耗时见 [cycles.json](cycles.json)。scores.json 中 mean_s 和 mean_peak_mib 则按单语言批次平均。所有内存指标只覆盖 host 进程。CPU 竞争、缓存、虚拟机和磁盘状态会影响短运行。

## Holdout 的独立性边界

只在冻结后读取上游 Python、Go、Rust 语言根目录下 security 测试族，排除 correctness、tempfile、JS/TS、敏感文件路径及历史 blob。核对 Git tree 与文件 SHA，比较本地 tests 及 Development 的去注释 token 序列、精确重复和 5-gram Jaccard ≥0.80 的近重复。规则 metadata 只读取 CWE。标注绑定至随后第一个非空、非注释行，多个断言不能合并。抽样框 348 文件，316 个文件进入比较。未采用项包括 30 个无唯一配套文件、1 个无注解文件、6 个 TODO 和 3 个 CWE 或 ID 不明确的注解。文件排除与注解排除的单位不同。详见外部包 receipts/holdout-exclusions.jsonl。

早期回归用过同一上游仓库其他目录的五个样本。本次是未见测试族，无法证明上游项目完全隔离或排除全部语义近重复。ruleid 与 ok 表达上游的规则预期，尤其 ok 不是对同一 CWE 下所有其他规则的安全担保。独立性来自预冻结和新样本，不具备第三方实验室认证。不得将开发集与 Holdout 合并宣传，也不得用本组继续调优后再宣称盲测。

## Scanner 故障实测

工程遥测在开发中从历史固定 Git 对象库重放，用于故障分析，不进入本次准确率或耗时分母。两次独立运行都复现了 Semgrep PartialParsing。esbuild `f6058f83` 中一个 TypeScript 文件出现 98 个恢复区间，首个在第 252 行 public_field_definition 周围。rclone `d281d507` 中一个 Go 文件出现 1 个恢复区间，位于第 3228 行 composite_literal 内。对应的 Tree-sitter 树也带错误标志。证据指向局部语法恢复，不能断言某一 grammar 实现一定有错。保留原始 FAILED 和可用发现，输出 PARTIAL_ANALYSIS、投影索引、区间数与首个可用行号。单条诊断不导出原消息，超过 256 条计数。

rclone 的 Scorecard 首次 45.011s TIMEOUT，单独将预算设为 90s 后在 50.782s 完成并返回 FINDINGS。结果与历史超时一致，没有提高默认时限或把重试回填为成功。Trivy 快照的 NextUpdate 为 2026-12-12 07:12:25 UTC，在本轮已过期。为保持比较条件没有刷新。见[更新流程](../scanner-integration.md)。No manifest、数据库过期、未确认覆盖与原始失败不可合并为安全结论。

AnB `2327133a` 的 130 个 IR 文件完成解析，832/832 函数被访问，8 个来源与 7 个 sink 访问仍未形成静态链路。有 6 个未解或歧义调用、58 个预算事件和未建模结构。现有证据不能判断真实运行时是否传输，不能将访问数折算为检出率。

## 审查与回归

跨模块复核实际修正 Go 重新赋值及别名后的旧绑定、Rust format! 命名参数遮蔽、Python 短路求值与容器修改、单纯域名后缀降类、Trivy 状态优先级以及结构分析总量预算。内部每文件最多 64 条，调度前预留完整文件容量，跨模块合计不超过 8,192 条。主审复核了四个模块的证据绑定和消融。另一位审核者独立检查了评分器、输入选择、排除项与采样偏差。代码审核和样本复核均为本项目协作流程。

冻结后的人工复核用无害合成字符串确认，Go context_filter 可能将整数通过非十进制格式化形成的查询文本错误标为 CONSTRAINED_SQL_TEXT。此处只有局部规则事实，不能证明 SQL 安全。另一个工作进程在冻结后提交到工作区的改动只作为外部 review 补丁保留，没有应用到候选、没有作为本轮修复计分。所有正式运行均从独立导出的同一冻结源码加载并逐模块验证 SHA256。后续必须用新的独立集验证修正。

从冻结 Commit 单独导出、检查并构建，919 个 pytest 测试全部通过，无跳过，覆盖真实 Scanner、CodeQL、attestation、上游 provenance 和旧回执校准。Ruff check 与 format、mypy、uv audit --locked、wheel 和 sdist Build 均通过。uv audit 对 37 个包未报告已知问题。另生成 CycloneDX SBOM。四组保留的内部 Regression 以 TP/FP/TN/FN 表示，development 为 30/0/45/0，independent 为 7/0/4/0，credentials 为 9/0/4/0，ir-v030 为 16/0/18/0。另有未决路径未作命中。历史的规则摘要测试固定在发布时的哈希，因为其计算覆盖 analysis.py 文件自身。未修改语料与标签。测试通过不证明外部表现。[冻结分支 CI](https://github.com/kaka-milan-22/repoaudit/actions/runs/50724519358)
