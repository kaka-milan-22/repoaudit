# RepoAudit v0.3.0 · Security Acceptance Report

2026-12-21，macOS arm64，Python 3.13.11。相同检测范围的 15 个标注正例从 6 个命中提高到 15 个，8 个负例均未命中。单独测试的 IR 路径正例从 1/16 提高到 16/16。历史上游样本仍有 9 个漏报。8 个固定仓库都存在覆盖缺口，不能据此批准部署或推断恶意行为。

## 验收范围与证据

基线为 [v0.2.11 的 a9a5dbf](https://github.com/kaka-milan-22/repoaudit/commit/a9a5dbffd3fdff0d6deb81f5016232e2b6e7f495)。候选为本报告所在的 v0.3.0 源码，Rule Engine、Semgrep 和 Benchmark 分别以 SHA256 固定。[对照数据与逐项标签](benchmarks.json)包含数据库元数据、运行时间、RSS 和各组分数。[工程记录](engineering.json)仅保留聚合计数。没有运行、构建、安装或测试目标代码，没有向 AI Provider 发出请求。

复核基线确认了三点。旧版通用 Rule 每文件只保留首个匹配，缓存还能改变被保留的位置。单条 Python eval 策略无法覆盖其他语种，按前缀过滤会遗漏普通源码。CodeQL 在可选 Review 后执行，相关证据赶不上当次 Review。详见 [Rule Engine](rules.md)、[Scanner Projection](projection.md)、[Pipeline](../architecture.md) 和 [JSON 迁移](report.md)。

两版共用同一 [Scanner catalog](../../src/repoaudit/scanner-lock.json)、Trivy artifact 和五份 OSV ZIP 快照元数据。Trivy 的 NextUpdate 是 2026-12-12 UTC，结果为 UPDATE_OVERDUE。OSV 保留 generation、更新时间和 SHA256，独立新鲜度为 UNKNOWN。这次对照固定历史数据库，不能代表当前全部 advisory。容器每个使用 1 CPU、1 GiB、64 PIDs、只读文件系统、非 root 用户、无网络和只读输入，默认并发 1。默认 timeout 为 45 秒，Gitleaks 为 180 秒。基线在本机通过 Docker CLI 参数映射访问同一个 OrbStack Unix socket。扫描未切换镜像、策略目录或数据库。

## 端到端对照

[固定输入](../../tools/acceptance_benchmark.py) 的合成 Git revision 为 `43054ac38554f1ae90766ad51b78fa7ee55b98f3`。按预先指定的规则、位置、路径或 advisory 计分。表中顺序为 TP / FP / TN / FN，后三列为旧 → 新。综合分数按判断点汇总，不重复加总子集。

| 判断范围 | v0.2.11 | v0.3.0 | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rule Engine 位置 | 2/0/2/4 | 6/0/2/0 | 1 → 1 | .333 → 1 | .500 → 1 |
| Semgrep 共有 eval | 1/0/1/2 | 3/0/1/0 | 1 → 1 | .333 → 1 | .500 → 1 |
| Data Flow Engine | 1/0/2/1 | 2/0/2/0 | 1 → 1 | .500 → 1 | .667 → 1 |
| Secret Scanner · Gitleaks | 1/0/2/2 | 3/0/2/0 | 1 → 1 | .333 → 1 | .500 → 1 |
| Dependency Scanner · 关联后 | 1/0/1/0 | 1/0/1/0 | 1 → 1 | 1 → 1 | 1 → 1 |
| **共同范围综合** | **6/0/8/9** | **15/0/8/0** | **1 → 1** | **.400 → 1** | **.571 → 1** |
| Semgrep 新增 pickle、DOM | 0/0/2/2 | 2/0/2/0 | 无定义 → 1 | 0 → 1 | 0 → 1 |
| Semgrep 全部判断点 | 1/0/3/4 | 5/0/3/0 | 1 → 1 | .200 → 1 | .333 → 1 |
| 全部范围综合 | 6/0/10/11 | 17/0/10/0 | 1 → 1 | .353 → 1 | .522 → 1 |

共同范围 FPR 为 0/8 → 0/8，FNR 为 9/15 → 0/15。全范围对应 0/10 → 0/10 和 11/17 → 0/17。这里衡量的是用户能否收到指定输出，无输出按阴性计，包括因适用范围缺失而没有输出的情况。TN 不能用来证明 Scanner 实际读取过文件。多个判断点共享文件，样本小且针对已知缺口，无法外推真实漏洞 Recall。依赖组仅核对 [GHSA-9hjg-9r4m-mvj7](https://github.com/psf/requests/security/advisories/GHSA-9hjg-9r4m-mvj7) 的 requests 2.32.3 和 2.32.4。其他 advisory 不参与这对样本的判定。

两次 deep 扫描的 Wall time 为 3.431 → 3.488 秒，Python 进程 Peak RSS 为 50,905,088 → 50,102,272 bytes，未合计容器内存。两版 Inventory 为 17/17，通用 Rule 文件为 10/17，Parser 为 9/9，IR 函数为 3/3。单次运行含启动和调度波动。六个适配器均正常返回。耗时变化不能视为吞吐量承诺。

## 交叉验证

[Semgrep](semgrep.md) 的 29 条规则覆盖 Python、JavaScript、TypeScript、Go、Rust。冻结的 92 个 development 样本中，旧版只分析 20 个文件。初次引入上游规则后，10 个语义边界样本出现 4 FP 和 3 FN。修正 4 条规则后复测，92 个文件均已分析，46 TP、46 TN，另 30 个变体符合预期。5 轮容器 Wall 中位数 1.1230 → 1.1987 秒，Semgrep 自报内存中位数 85.54 → 101.91 MiB。

[另行冻结的 16 个样本](../../tests/fixtures/semgrep/independent.json) 在校准完成后才交给正式 adapter。[独立复验](../../tests/unit/test_pipeline_v030.py) 固定投递方式，仅切换策略字节。旧版 6 个已分析文件有 0 TP、0 FP、3 TN、3 FN，另有 5 正 5 负未覆盖。新版 16 个文件均分析，8 TP、0 FP、8 TN、0 FN。仅按已扫描范围算，Precision 无定义 → 1，Recall 和 F1 均为 0 → 1。未针对这组结果调整规则。该测试来自同一工程团队，不能代替外部盲测。

[独立 Projection 实验](projection.md) 保持 eval 策略和 CLI 参数不变，匹配从 2/8 恢复至 8/8。密集 1 MiB 测试仍明确省略 130,816 个匹配并报告预算耗尽。[IR 实验与 AnB 归因](ir.md) 分开记录三个已有测试集、35 个新样本和未决路径。AnB 的 832/832 表示入口访问。新版观察到 8 个 Source、7 个 Sink、0 条完整路径。首个可见障碍为 6 次未知调用和 2 次未支持的条件结构。另有 58 次分支预算事件。无法据此断言存在或不存在外传。

历史 boundary 集保持 10/0/12/0，browser 集保持 12/0/16/0。[上游原始标签](../v0.2.6/validation.md) 两组分别保持 0/0/4/8 和 1/0/10/1。6 个 DOM Sink 缺少已观察的参数来源，2 个临时文件样例缺少可解析绑定及后续使用，1 个 React prop 的来源仍未解析。保留原始 Rule ID 和位置标准，未放宽到将 Capability 或其他 Scanner 的告警计为 TP。上述组之间存在不同的统计单位，不能合并为一个总体检出率。

## 固定仓库工程回归

固定 [7 个历史 Commit](../v0.2.10/receipts.json) 和 [AnB](ir.md)。每个版本单独启动进程，使用 deep、offline、官方 Scanner 和 CodeQL。Wall time 和 RSS 以旧 → 新显示，后三列为候选。时间包含启动、缓存和本机并发负载的影响。单次计时仅用于定位成本，不能证明稳定的性能差异。

| 项目 | Wall s | Python Peak RSS MiB | Inventory | IR 函数访问 | Semgrep ANALYZED |
| --- | ---: | ---: | ---: | ---: | ---: |
| AnB | 4.222 → 5.598 | 58.0 → 58.7 | 199/200 | 832/832 | 130 |
| keyring | 2.656 → 2.725 | 52.1 → 51.0 | 69/70 | 221/221 | 43 |
| paramiko | 12.841 → 12.996 | 90.2 → 88.2 | 172/196 | 1407/1407 | 70 |
| axios | 42.030 → 45.195 | 72.4 → 71.3 | 518/536 | 898/898 | 287 |
| esbuild | 43.721 → 46.539 | 98.3 → 96.5 | 344/350 | 2908/2913 | 197 |
| event-stream | 20.080 → 20.283 | 49.0 → 47.9 | 26/26 | 24/24 | 19 |
| rclone | 91.344 → 105.068 | 124.6 → 125.0 | 2756/2855 | 12872/13167 | 1253 |
| aws-cli | 199.484 → 216.984 | 233.8 → 239.5 | 11191/12251 | 15524/15524 | 1263 |

默认预算下 rclone 的 Scorecard 两次均 TIMEOUT。另开仅启用 Scorecard 的独立实验，把两版 timeout 同时设为 180 秒，分别在 51.162 和 50.740 秒返回 FINDINGS。主比较仍计超时。event-stream 的本地 Scorecard 检查为 SKIPPED。aws-cli 两版都触发 endpoint inventory 和 manifest/source parsing 缺口。

esbuild 与 rclone 各有一个文件在 Semgrep CE 扩展语种后触发 PartialParsing，分别为 TypeScript 和 Go。单独重放得到相同诊断。原版 eval 策略不覆盖这两个语种。新版如实保留两个 FAILED 和其余可验证的发现，未调低失败级别或过滤输入。Semgrep 在这两次扫描中分别确认分析了 197 和 1,253 个文件，另有 143 和 1,499 个文件缺少内部证据。CodeQL 在 5 个有适用输入的仓库完成，3 个为 NOT_APPLICABLE。各 Scanner 的结果不能代替另一项的覆盖率。

## 验收结论和复现

本地验收通过。基线完整 pytest 为 503 项，本版 602 项通过、0 跳过。单独重放 Linux CI 使用的 5 项真实容器测试均通过。Ruff check 与 format、mypy strict、uv audit --locked、Build 均通过。uv audit 检查了 37 个包。复核了 wheel、sdist 中代码、规则及 LICENSE 的字节一致性，并从 wheel 加载已固定策略。CLI 验证覆盖可疑 HTML 报告、无 Finding 的 benign JSON 和 6 个真实 adapter 的扫描结果。AI 路径使用本地 Preview 和模拟响应，未验证任何在线 Provider 的实际质量。GitHub CI 结果以对应 Commit 的 Checks 为准。

本次验收验证的是检测改善、隔离、错误可见性和报告契约。真实仓库回归没有漏洞 Ground Truth。8 份审计的 scan_outcome 均为 INCOMPLETE。保留上述原始失败、超时、UNKNOWN、数据库过期和历史漏报。没有把这些项改成 PASS，也没有把无告警视为安全。复杂分支、跨语言动态调用、未知库语义、解析器恢复和资源上限仍需要人工复核。

在可信 RepoAudit checkout 中按 [Scanner 准备说明](../scanner-integration.md)预置固定镜像和数据库。保持两版读取同一离线快照，并核对 [benchmarks.json](benchmarks.json) 中 SHA256。如果数据库已刷新，应重新运行两版。原版 macOS 若无系统 socket，应在受控环境将 CLI 的本地 socket 参数指向同一 Unix socket。

```sh
base=$(mktemp -d)/baseline
git worktree add --detach "$base" a9a5dbffd3fdff0d6deb81f5016232e2b6e7f495
uv sync --locked --project "$base"
uv sync --locked
for project in "$base" "$PWD"; do
  uv run --offline --project "$project" --frozen tools/acceptance_benchmark.py
  for name in AnB keyring paramiko axios esbuild event-stream rclone aws-cli; do
    uv run --offline --project "$project" --frozen tools/engineering_benchmark.py "$OBJECT_STORES" "$name"
  done
done
uv run --offline --frozen tools/semgrep_benchmark.py --runs 5 --baseline "$base"
uv run --offline --frozen pytest -q -ra
uv run --offline --frozen ruff check .
uv run --offline --frozen ruff format --check .
uv run --offline --frozen mypy src
uv audit --locked
uv build
git worktree remove "$base"
```

`OBJECT_STORES` 下各目录以表中项目名命名，使用无 checkout 的本地 Git object store。完整 pytest 还需要预置并指定 `REPOAUDIT_INTEGRATION_STATE`、`REPOAUDIT_CODEQL_FIXTURES`、`REPOAUDIT_ATTESTATION_FIXTURES`、`REPOAUDIT_SEMGREP_SOURCES`。缺少材料时请检查 skip 清单。每份 receipt 中的 checks 按 outcome、failure kind、seconds 排列，coverage 按 analyzed、total 排列。基线没有 file receipt，不能从空对象反推全部已分析。
