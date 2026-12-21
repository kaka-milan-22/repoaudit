# Development 复跑与证据索引

## 代码和数据

起点为 feature/v0.3.1-detection 分支的 `ddf38671e871264797d78994623abb70f974e2b6`。与 `74a90e7d78675d8d66745d68cc31d8cd83a9c8e9` 相比只增加或更新 14 份报告文件，工作区既有 3 个未追踪文件保持原状。先校验上一轮交付的 SHA256、77,068 条判定、78 对 JSON/SARIF 和 1,693 条历史错误。冻结代码重新导出后复跑两轮，复跑的 7,660 条完整 Development 判定记录与归档一致，随后才应用补丁。

| 对象 | SHA256 |
|---|---|
| cases.jsonl | `18b8099ddb6ca469a55ed8c18cf57f60921e22b942f753c8482581e11276ead4` |
| score31.py | `16fb673bbcbb096091185e96c213093196d5a61278ccc0fad392c4a4207f3052` |
| environment.json | `0f96c236e123ccd3a22f0a191be4931095aa35bf256f4433231f3ee35226f823` |
| Semgrep policy | `186d85e2efeac6246c810d803ae5749674d765c2259de7e6d7344aeb0f755364` |
| late-unmerged.patch | `ca6828fa4b846df830a1acc6bde0084b6c22c4a7b1ada272fe6474a37cd1d930` |
| late-notes.patch | `a1ba5238f3602ac3cdcb8b8a5f5152c3b8cbc9ec0a2b53f798c60ab308298567` |

`late-unmerged.patch` 通过 git apply --check。逐项审核了数字格式、按 sink 分离的值域、URL 原值重新绑定、后缀保留、版本和来源。保留补丁，追加边界回归。`late-notes.patch` 因 ddf3867 增加历史说明而无法直接应用。手工合并了约束说明，保留旧报告链接。语料为 [OWASP Python](https://github.com/OWASP-Benchmark/BenchmarkPython/tree/f1291485808b66e20ddb6b01b10dc71b3df8c8ba) 与 [sast-benchmark Go 和 Rust](https://github.com/0llino/sast-benchmark/tree/0f12ec7dff4254a8c098a3acb9af737a0aeb1c00)。未改动源文本、样本选择、上游标签、CWE、操作行、证据摘要或评分脚本。

## 执行条件

本机固定环境回执为 macOS 27.3、arm64、Python 3.13.11、OrbStack。Semgrep 1.189.0、Trivy 0.77.0、Gitleaks 8.30.1、Syft 1.57.2、osv-scanner 2.7.1、Scorecard 5.7.0。每个版本用独立 checkout 和 state。校验 image ID、架构、catalog、policy、模块与数据库 SHA256。扫描完全离线，不运行目标代码、安装依赖或加载目标 Scanner 配置。每轮按 Python、Go、Rust 扫描全部文件，deep、CodeQL 关闭、AI requests 为 0、Scanner 串行。每轮取三个语言的 wall time 之和，计入扫描、不计报告渲染。取两轮算术均值。Frozen 的有效上限为 Gitleaks 180 秒，其余 45 秒。`fixed.py` 在进入未修改的 run.py 前为候选明确指定相同的 Scorecard 45 秒，不改任何解析、规则或计分。新默认 90 秒单独回放。

数据库对照沿用 [原锁定快照](trivy.md)，每批使用独立副本。无 manifest 的语言批次中 Trivy 为 NO_MANIFEST_TARGETS、OSV 为 NO_PACKAGES_FOUND、Scorecard 无适用检查。Syft 与 Gitleaks 逐文件可见性有限。新鲜度与 Scanner 完成状态分开报告。Semgrep 在这三组 Development 文件中没有解析诊断。Rust 内部解释器仍对部分语法标记 PARTIAL。评分器的 ANALYZED 表示满足原计分前提，不能解读为所有 Scanner 全量覆盖。

## 本地归档

完整证据目录为 `repoaudit-v031-recheck-20261221-3aeeeb8`，与工作仓库同级。根目录是基线，sql、web、legacy、final 与 accepted 是按运行顺序建立的实验目录。最后两个目录分别对应 7fea352 和 3aeeeb8，目录名仅标识批次，最终以验收报告的 NO-GO 为准。各目录含 receipts、inputs、harness、out 和参与对照的模块摘要。每个 out 下的 raw/development 按 repeat、引擎、版本和语言分层，results.json、results.sarif 和 receipt.json 来自同一次调用。旧 0.2.11、0.3.0 及 standalone 控制组复用历史记录。基线的 Rules、Flow 和 NoFlow 也复用同一冻结 commit 的旧记录。完整产品基线和候选实际复跑，候选各消融组也实际复跑。每组两次逐例比较。

summary/all-cases.csv 汇总全部判定。summary/fn-detail.csv 列出基线和最后一轮的每个 FN。每批 out/errors.jsonl 保存误报、漏报与行摘要。engineering 目录保存工程复测和隔离的语法对照。trivy-check 记录独立四情景。checks-new 记录候选测试命令、标准输出和退出码。validation 包含 SBOM 和构建摘要。构建包、运行时缓存、私有配置及数据库本身未打入证据目录。

在归档根目录执行以下只读检查，使用标准库校验 SHA256、样本字节、判定与证据位置。归档中所有 inputs 只作文本，勿运行或导入。

```sh
uv run --offline --no-project verify.py
```

如需复核原始打分，在归档副本的对应批次内使用 RepoAudit 的锁定环境运行 `uv run --offline --frozen --project "$REPO" harness/score31.py development`。完整重放还需历史 image、数据库及可信开发环境。paired.sh 记录独立 checkout、校验和每个引擎命令。完整产品单次调用、汇总和本地工程验证命令如下。固定快照与新库使用不同的 REPOAUDIT_HOME，离线准备路径须为无 symlink 的绝对路径。

```sh
uv run --offline --no-sync --project . "$X/fixed.py" v0.3.1 repoaudit go 1 development
uv run --offline --no-project "$X/compare.py" final accepted
uv run --offline --frozen pytest -q -rs
uv run --offline --frozen ruff check .
uv run --offline --frozen ruff format --check .
uv run --offline --frozen mypy src
uv audit --locked
uv build --offline --out-dir "$X/dist-new"
uv export --locked --no-dev --format cyclonedx1.5 --output-file "$X/dist-new/sbom.cdx.json"
```

未启封新的 Holdout。旧 Holdout 及历史公开结果均不能作为本轮独立证明。
