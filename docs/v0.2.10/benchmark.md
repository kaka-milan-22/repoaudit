# v0.2.10 固定版本工程回归

Baseline 为 v0.2.9（123834d4b08ee38d15a1d76497f0ddb7ba8480fc）。候选版本使用相同的本机镜像、数据库和 Git Commit，Deep、offline、官方 Scanner、CodeQL、no-ai 和 strict-exit。仓库间及各容器间串行。所有输入均为 Git 对象，只进行静态读取。六个对照仓库未取得整仓恶意行为 Ground Truth。下表记录工程覆盖率，不据此推算攻击检出率。

|项目|固定 SHA|Data Flow 已访入口/全部索引入口，前 → 后|Finding，前 → 后|候选 Outcome|Wall s|Python Peak RSS MiB|
|---|---|---|---|---|---:|---:|
|keyring|`99f7ed9850ae`|221/221 → 221/221|2 → 2|INCOMPLETE|2.5|56.5|
|paramiko|`e93073265bd7`|1407/1407 → 1407/1407|4 → 4|INCOMPLETE|12.4|93.3|
|aws-cli|`523fa3160524`|— → 15524/15524|— → 365|INCOMPLETE|161.3|236.2|
|rclone|`d281d507e242`|836/13167 → 12872/13167|62 → 62|INCOMPLETE|88.7|125.3|
|esbuild|`f6058f8364fe`|137/2913 → 2908/2913|145 → 147|INCOMPLETE|39.0|99.5|
|axios|`26fd9fd43a0c`|317/898 → 898/898|44 → 65|INCOMPLETE|41.0|76.2|
|event-stream|`5999958dfc1b`|24/24 → 24/24|20 → 20|INCOMPLETE|19.6|56.6|

aws-cli 在默认 128 MiB 总文本预算下接纳 134,217,702 字节，1,022 个文件因该预算跳过。原版在 acquisition 阶段退出，此次生成完整格式的部分扫描报告。硬性归档/对象保护仍可在创建快照之前拒绝输入。

## Scanner 回执

|项目|CodeQL|OSV|Trivy|Gitleaks|Semgrep|Syft|Scorecard|
|---|---|---|---|---|---|---|---|
|keyring|NOT_APPLICABLE|SKIPPED (128)|SKIPPED (0)|PASS (0)|PASS (0)|PASS (0)|FINDINGS (0)|
|paramiko|NOT_APPLICABLE|SKIPPED (128)|SKIPPED (0)|FINDINGS (0)|PASS (0)|PASS (0)|FINDINGS (0)|
|aws-cli|PASS (0)|FINDINGS (1)|PASS (0)|FINDINGS (0)|PASS (0)|PASS (0)|FINDINGS (0)|
|rclone|PASS (0)|FINDINGS (1)|FINDINGS (0)|FINDINGS (0)|PASS (0)|PASS (0)|FINDINGS (0)|
|esbuild|FINDINGS (0)|FINDINGS (1)|FINDINGS (0)|PASS (0)|PASS (0)|PASS (0)|FINDINGS (0)|
|axios|FINDINGS (0)|FINDINGS (1)|FINDINGS (0)|PASS (0)|PASS (0)|PASS (0)|FINDINGS (0)|
|event-stream|PASS (0)|FINDINGS (1)|FINDINGS (0)|PASS (0)|PASS (0)|PASS (0)|SKIPPED (0)|

v0.2.9 的 axios CodeQL extractor 日志报告无法启动 TypeScript 所需的 Node。候选版在外部只读目录提供单一 Node 二进制，保留 sandbox 与无构建模式。keyring/paramiko 在 reviewed projection 无适用 JS/TS 时不启动 CodeQL；对有输入但 extractor 失败的场景保留 FAILED。OSV 在识别出官方 exit 128 及固定的 no-package 诊断后保留 exit 和 SKIPPED；Trivy 完成但未返回 manifest targets 时保留 SKIPPED 和 NO_MANIFEST_TARGETS。两者都缺少依赖覆盖。另一次 aws-cli 试跑中 Gitleaks 达到 timeout；上表保留串行对照的实际结果，未将超时试跑视作成功。[OSV exit code 定义](https://google.github.io/osv-scanner/output/)

## Data Flow 根因

原版的候选选择阈值为 eligible 文件数超过 100。三个目标中候选入口数恰好等于完成数（836、137、317），没有未完成的已调度候选。候选版仍先调度反向调用切片，再调度其余函数。分母仍为索引到的所有函数，包括来自错误语法树的入口。语法或尺寸问题发生在索引阶段；未解析调用、分支和不支持的表达式也可能发生于已访问的入口内。

|项目|索引缺口（文件）|入口缺口（函数）|不支持的语法观察|未解析安全调用点|预算事件|
|---|---|---|---:|---:|---:|
|keyring|{}|{'invalid_unit': 0}|263|1|0|
|paramiko|{}|{'invalid_unit': 0}|1632|3|0|
|aws-cli|{}|{'invalid_unit': 0}|20200|19|4|
|rclone|{'syntax_error': 10}|{'invalid_unit': 295}|34077|6|1|
|esbuild|{'file_size': 6, 'syntax_error': 1}|{'invalid_unit': 5}|7996|1|25|
|axios|{}|{'invalid_unit': 0}|2032|0|0|
|event-stream|{}|{'invalid_unit': 0}|77|0|0|

## Finding 变化

按 rule、file、line、行摘要和 Severity 比对多重集合（新增/消失）：keyring +0/−0，paramiko +0/−0，rclone +0/−0，esbuild +2/−0，axios +21/−0，event-stream +0/−0。原始证据和 Severity 均保留。按检测维度分组的 Malicious Behavior 项仍需结合独立的 assessment.malicious_behavior 判断。Event-stream 的恶意依赖记录指向同一包，不能据此证明运行时已执行或外传。

## Event-stream 串行内存归因

独立复跑两版。通过只读挂载的可信 Linux 计量程序启动原镜像入口，保留参数、无网络和只读源投影。每个容器记录 scanner 子进程族的 Linux wait4 最大 RSS；另通过 Docker API 采样 cgroup 实际用量。macOS Python 峰值用 getrusage；CodeQL 阶段约每 80 ms 对进程树 RSS 求和，包含 Python 且可能重复计算共享页。Data Flow 与主程序同进程，记录退出该阶段时的 RSS 和 tracemalloc 在阶段内观察到的 Python 分配峰值；两项均不能当作独立进程 RSS。不同阶段的峰值不可相加。

|度量|v0.2.9|v0.2.10|
|---|---:|---:|
|Wall s|17.22|20.28|
|Python Peak RSS MiB|55.77|54.41|
|Data Flow 墙钟秒|0.07|0.07|
|Data Flow 阶段末主进程 RSS MiB|52.52|51.62|
|Data Flow Python 分配峰值 MiB|0.98|0.81|
|CodeQL 阶段宿主进程树采样峰值 MiB|1676.48|1551.70|
|宿主进程树全程采样峰值 MiB（容器 VM 单列）|1676.48|1551.70|
|docker.io/anchore/syft 最大进程 RSS MiB|171.99|185.78|
|docker.io/semgrep/semgrep 最大进程 RSS MiB|171.34|171.39|
|ghcr.io/aquasecurity/trivy 最大进程 RSS MiB|106.27|105.93|
|ghcr.io/gitleaks/gitleaks 最大进程 RSS MiB|37.06|37.67|
|ghcr.io/google/osv-scanner 最大进程 RSS MiB|601.02|601.63|
|ghcr.io/ossf/scorecard 最大进程 RSS MiB|57.58|57.26|

峰值出现在 CodeQL 阶段。这个单机对照中将 CodeQL 工作线程从 2 调为 1 后，宿主进程树峰值下降约 125 MiB，耗时增加约 3 秒。候选版的容器默认并行上限为 2，本表使用 1；Docker VM 与宿主机不共享 RSS 计数器。

## 复现

在可信工作目录以无 checkout、禁用 hooks 的 Git 获取固定对象库，并预置对应官方镜像和数据库。使用可信本机配置 timeout=120、text_budget_mib=128、flow_seconds=75、flow_expressions=2000000、scanner_parallelism=1，然后运行：

```sh
repoaudit scan "$TARGET" --ref "$SHA" --level deep --offline --no-ai --official-scanners --codeql --strict-exit --format json --output "$NEW_REPORT"
```

[机器可读执行摘要与原始 JSON SHA256](receipts.json)

## Regression 与兼容性

macOS 本机执行 473 个测试，包含原有 466 个与 7 个新增 Regression Tests，全部通过。启用了 CodeQL 上游 fixture、真实官方 Scanner 和 attestation 集成矩阵。Ruff lint 与 format、mypy、uv audit、sdist 和 Wheel Build 通过。旧版与候选版 Report validation schema 相同，旧版可读取全部七份候选报告，候选版可读取六份已有 Baseline JSON。CLI scan 帮助和旧选项保持兼容。6fbc991 的 TypeScript Node staging 记录来自 macOS。最终验收另在原生 Linux amd64 完成，见本文末尾的回执。

```sh
REPOAUDIT_CODEQL_FIXTURES="$FIXTURES_JS" \
REPOAUDIT_ATTESTATION_FIXTURES="$FIXTURES_ATTESTATION" \
REPOAUDIT_INTEGRATION_STATE="$SCANNER_STATE" uv run pytest -q
uv run ruff check
uv run ruff format --check
uv run mypy src
uv audit --locked
uv build
```

## 独立安装 Wheel 复核

在全新的 uv tool 目录离线安装构建出的 Wheel，逐个通过实际 CLI 复扫相同 SHA。此轮未加载 profiling harness，使用 6fbc991 当时默认的 2 个并行 Scanner。表中差异相对于容器串行测量。

|项目|Wheel Wall s|strict exit|Outcome|Finding|与串行记录的差异|
|---|---:|---:|---|---:|---|
|aws-cli|156.79|2|INCOMPLETE|154|+0/−211 gitleaks FINDINGS → TIMEOUT|
|axios|36.68|2|INCOMPLETE|65|+0/−0 |
|esbuild|32.27|2|INCOMPLETE|147|+0/−0 |
|event-stream|17.81|2|INCOMPLETE|20|+0/−0 |
|keyring|2.49|2|INCOMPLETE|2|+0/−0 |
|paramiko|10.46|2|INCOMPLETE|4|+0/−0 |
|rclone|75.81|2|INCOMPLETE|62|+0/−0 |

aws-cli 的差异来自 Gitleaks。容器串行时它在 92.159 秒完成；以当时的并行上限 2 复核时，它在 120.014 秒超时。后一次结果少 211 项，保留 TIMEOUT、154 项已完成的 Finding 和 INCOMPLETE。两轮还都记录了 hostname 上限和 manifest/source 解析失败。大仓库对 Secret Exposure 结果敏感时，可将 scanner_parallelism 设为 1 并核对 Gitleaks 回执。

## 最终验收 · 默认串行

使用无自定义 TOML 的本机状态目录，复用已验证摘要的 OSV 和 Trivy 数据库，在固定 Git SHA 上运行 Deep、official scanners、CodeQL、offline、no-ai 与 strict-exit。下列为最终默认值的结果。

|项目|Git SHA|Finding|Data Flow 入口|Outcome|
|---|---|---:|---:|---|
|aws-cli|`523fa3160524`|365|15524/15524|INCOMPLETE|
|keyring|`99f7ed9850ae`|2|221/221|INCOMPLETE|
|paramiko|`e93073265bd7`|4|1407/1407|INCOMPLETE|
|rclone|`d281d507e242`|62|12872/13167|INCOMPLETE|
|esbuild|`f6058f8364fe`|147|2908/2913|INCOMPLETE|
|axios|`26fd9fd43a0c`|65|898/898|INCOMPLETE|
|event-stream|`5999958dfc1b`|20|24/24|INCOMPLETE|

|Gitleaks 对照|Wall s|CPU s（末次采样）|采样内存峰值 MiB|块读取 MiB|结果|
|---|---:|---:|---:|---:|---|
|serial / 120 s|120.01|119.78|147.6|25.4|TIMEOUT|
|parallel / 120 s|120.01|119.97|127.0|20.8|TIMEOUT|

两次 120 秒对照均耗尽了单 CPU 配额下的时间预算，末次采样已消耗近 120 CPU 秒。并行度 1 也能复现；观测不支持将并发竞争认定为唯一原因。上表是容器 cgroup 采样，块设备计数未覆盖所有缓存与共享文件系统读取。最终默认限时 180 秒，Gitleaks 在 138.914 秒完成，exit 0、FINDINGS。与历史 365 项按 rule ID、severity、完整 evidence、supporting_evidence 和 scanner_evidence 的内容字段对比（单次原始 Scanner 输出的 report_sha256 单独保留），多重集合新增 0、消失 0。1,022 个文本预算跳过项仍在报告中。

[最终扫描、数据库摘要、资源测量及每个 Scanner 的执行回执](final-acceptance.json)

独立按整条 Finding 比较（含 advisory 身份、完整 evidence 和 severity），365 个不同记录均匹配。211 个 Gitleaks 记录引用了本次调用生成的原始输出摘要；两次摘要均保存在回执中。所有严格模式退出码均为 2。keyring 和 paramiko 的 OSV 回执保留 exit 128 与 NO_PACKAGES_FOUND，Trivy 为 NO_MANIFEST_TARGETS；两者均缺少依赖结论。

### 原生 Linux 与最终质量门禁

GitHub 托管 Ubuntu 22.04 x86_64 runner 实测 bubblewrap 0.6.1、CodeQL CLI 2.27.6。axios 与 esbuild 的 database create 和原生 suite 均退出 0，分别导入 21/21 和 2/2 条 SARIF。另一次只读查询在对应 Git 快照内分别确认 29 和 18 个 TypeScript 文件含表达式。实际提取进程的 exec 跟踪确认使用了只读 staged Node；探针无法访问宿主机合成凭据、宿主环境变量和 loopback listener。两次均使用仅含 JS/TS 源文件的投影和无构建模式，未发现执行目标脚本或调用包管理器的记录。[结构化回执](linux-native.json) · [原生执行日志](https://github.com/kaka-milan-22/repoaudit/actions/runs/48762802758/job/149906775356)

本机完整 Regression 476 passed，包含原有 473 个用例及 3 个本轮用例，并启用真实官方 Scanner、CodeQL 和 attestation fixtures。Ruff、format、mypy、uv audit 与 sdist/Wheel Build 均通过。旧版与候选的 CLI 参数契约及 Report validation schema 摘要一致。
