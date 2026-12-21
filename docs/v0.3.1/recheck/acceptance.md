# v0.3.1 开发分支复验

**NO-GO**。候选 [3aeeeb8](https://github.com/kaka-milan-22/repoaudit/commit/3aeeeb891c639ee535e96929d5586e92b4ee7f65) 比 [冻结基线 74a90e7](https://github.com/kaka-milan-22/repoaudit/commit/74a90e7d78675d8d66745d68cc31d8cd83a9c8e9) 多检出 69 个正例，原有 TP 无丢失，净少 3 个 FP。Go SSRF 仍有 10/25 FP，超过上限 5 个。按本轮顺序，未提交新盲测协议、未选择或查看新 Holdout。**独立泛化证据不足**。不建议以此版本单独阻断生产发布。

[历史报告 ddf3867](https://github.com/kaka-milan-22/repoaudit/blob/ddf38671e871264797d78994623abb70f974e2b6/docs/v0.3.1/readiness.md) · [复跑与归档索引](reproduction.md) · [计算结果](summary.json) · [每轮耗时和增减](rounds.csv) · [逐案例变化](paired-changes.csv) · [语言和 CWE](metrics.csv) · [FN 阶段](fn-stages.csv)

## Development 硬门槛

原始 3,830 例均保留。两次扫描各 1,752 正例、2,078 负例，逐例结果及主证据一致。比率按整数分子分母直接比较。时间用两轮三语言总时长的未舍入均值。历史报告均时 17.29 秒，以下用同机重跑数据。

| 指标 | 74a90e7 实测 | 目标 | 3aeeeb8 实测 | 判定 |
|---|---:|---:|---:|---|
| TP / FP / TN / FN | 283 / 38 / 2040 / 1469 | TP ≥351 | 352 / 35 / 2043 / 1400 | PASS |
| Recall | 16.15% | ≥20% | 352/1752 = 20.09% | PASS |
| F1 | 27.30% | ≥32% | 704/2139 = 32.91% | PASS |
| Precision | 88.16% | ≥80% | 352/387 = 90.96% | PASS |
| FPR | 1.83% | ≤2% | 35/2078 = 1.68% | PASS |
| Go SSRF FPR | 10/25 | ≤5/25 | 10/25 = 40% | **FAIL** |
| Go SSRF 原 TP | 20/25 | 20 个全部保留 | 20/25，原集合一致 | PASS |
| 三语言平均耗时 | 17.5803 s | ≤20 s | 17.9736 s | PASS |
| 新 Holdout Recall、F1 | 未启封 | 均严格提高 | 未运行 | 证据不足 |
| 新 Holdout Precision、FPR、语言、文件、CWE 和 Go SSRF | 未启封 | 比较退步及覆盖 | 未运行，正负分母未知 | 证据不足 |

### 配对结果与退步

| 批次 | 新增 TP | 丢失 TP | 新增 FP | 消除 FP | 结果 |
|---|---:|---:|---:|---:|---|
| 93e45a0 上下文补丁 | 0 | 0 | 0 | 0 | 8 类合成格式恢复 Finding，未改变 Development 分类 |
| 6940e35 三语言 HTTP，含 96a4d06 和 e0fdd87 | 56 | 0 | 1 | 4 | 339 TP、35 FP，F1 31.89% |
| 3b68a1a Go API 结构检查 | 13 | 0 | 0 | 0 | 352 TP、35 FP |
| 7fea352 Scanner 集成和独立审查修正 | 0 | 0 | 0 | 0 | 完整扫描稳定，Rules-only 中一个立即调用的 closure 漏检 |
| 3aeeeb8 统一 closure 处理 | 0 | 0 | 0 | 0 | Rules-only、NoFlow 各恢复 1 个 TP，完整扫描不重复计入 |

[Python](python.md) 的 BenchmarkTest00833 从 TN 变成 FP。与 4 个新增路径 TP 一样，参数经过外部工厂方法后流入文件操作。缺少方法实现，保留 PARTIAL_PATH。00426、00730、00821、00822 在进入代码执行函数前对同一输入实施双端同类引号约束并排除内部引号，4 个 FP 被消除。未将 eval 改映射为 CWE-94。

[Go](go.md) 新增 HTTP 命中 39 个，涉及错误与内部信息响应、Gob 动态解码、模板、进程、路径和 SQL，另有 [13 个弃用 API 结构命中](legacy-api.md)。[Rust](rust.md) 在 HTML、命令文本、路径、响应数据及实际请求发送等方面增加 13 个命中。69 个增益来自 69 个不同文件，其中 52 个在 Go，13 个在 Rust，4 个在 Python。Go 和 Rust 共 65 个均来自同一上游 Benchmark，单文件模板之间可能相关。没有证据支持将观察到的增益外推为生产检出率。

| 语言 | 基线 TP / FP / TN / FN | 候选 TP / FP / TN / FN | 候选有锚点 FN |
|---|---|---|---:|
| Go | 143 / 16 / 659 / 532 | 195 / 16 / 659 / 480 | 63 |
| Python | 88 / 22 / 756 / 364 | 92 / 19 / 759 / 360 | 29 |
| Rust | 52 / 0 / 625 / 573 | 65 / 0 / 625 / 560 | 73 |

**FN 归因**。两版均有 1,235 个正例没有可评分操作行，含 Go 417、Python 331、Rust 487。保留分母后 Recall 上限为 517/1,752。具备操作行的 FN 从 234 降至 165。其中无同 CWE 信号 205 → 132，有同 CWE 信号但操作行不符 19 → 23，明确 CWE-95 与 CWE-94 差异 10 → 10。阶段按首个可核实的评分障碍归类，无同 CWE 信号也可能源于缺少实际消费操作或调用实现。Rust 仍有 1,116 份输入内部语义分析为 PARTIAL。未把这些文件当作完整路径验证。负例也有缺失锚点的情况，特别是 Rust 的 481/625，零评分 FP 不等于人工审核不存在误报。

**引擎交叉验证**。完整结果的 352 TP 包含重复信号合并后的命中。候选仅 Rules 为 29 TP、2 FP，仅 Flow 为 295 TP、16 FP，NoFlow 为 127 TP、19 FP。关闭 Flow 后少 225 个 TP、16 个 FP。新增 Go 结构证据不归功于 Flow。上述均为开发集数据。各组评分表及 raw receipts 保存在本地，外部规则版本未变。

## 四项修复

| 项目 | Commit | 验收证据 | 判定 |
|---|---|---|---|
| Trivy 刷新、缓存及失效 | 2ef343f | 有效快照经实际下载、重复命中、还原、离线扫描。过期、缺库、刷新失败均保留缺口 | PASS（本地），main 专属 CI 证据不足 |
| Semgrep PartialParsing | bb49a01、7fea352 | 同一输入、同一镜像、同一 policy，原先丢失的操作在第 2 行第 11 列恢复。原始失败、有效 Finding 和诊断同时保留 | PASS（有限恢复与状态区分），完整语法覆盖仍不足 |
| Scorecard 默认超时 | d0c6126 | 固定 revision 从 45 秒超时到新默认下完成。另设 1 秒得到真实 TIMEOUT | PASS |
| Go SQL 格式化 | 93e45a0、4b6417f | 动态整数保留经过验证的 %d，8 种未满足条件的格式恢复告警。Go SQL 原 TP 全部保留 | PASS |

[Scanner 实测与测试命令](scanner-validation.md) · [Trivy 快照](trivy.md) · [Go SSRF 逐条复核](ssrf.md) · [实际分类依据变化](classification.csv)

## 工程验收

| 检查 | 实测 | 判定 |
|---|---|---|
| 完整 pytest | 74a90e7 为 919 passed，3aeeeb8 为 1,145 passed，均无跳过 | PASS |
| 单独复测真实 Scanner Integration | 19 passed，含官方镜像、离线有效快照及 Semgrep 真实语法对照，与完整回归有重合 | PASS |
| Ruff check、format、mypy | 全部通过 | PASS |
| uv audit --locked | 37 个包，未报告已知问题 | PASS |
| Wheel、sdist、CycloneDX 1.5 | 本地生成，制品未上传 | PASS |
| [GitHub Actions 50728898536](https://github.com/kaka-milan-22/repoaudit/actions/runs/50728898536) | headSha 与 3aeeeb8 完整 SHA 一致，macOS 15 / Python 3.13、Ubuntu 24.04 / Python 3.12 均成功 | PASS（分支 verify） |
| main 专属数据库更新、原生 amd64 验证及 PR 专属 TypeScript | 当前触发条件为开发分支 push，相关步骤 skipped | 证据不足 |

保留的四组内部 Regression 按 TP/FP/TN/FN 计，development 30/0/45/0、independent 7/0/4/0、credentials 9/0/4/0、ir-v030 16/0/18/0，均与历史记录一致。内部 independent 是既有回归语料，不能充当新的独立盲测。

**下一步优先级**。需要能验证请求最终目标的部署策略与 transport、redirect、解析地址绑定证据。缺少这些信息时，10 个 SSRF FP 继续按原标签计分并保留告警。生产使用宜作为 CI/CD 补充审核工具，交由人工复核证据和 coverage gaps。未合并 main、创建 Tag、发布 Release 或上传包。
