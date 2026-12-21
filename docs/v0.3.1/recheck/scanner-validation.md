# Scanner 和上下文可靠性复验

完整原始 JSON、SARIF、标准输出、摘要和退出码保存在[本地证据目录](reproduction.md)。工程仓库只从既有固定 Git 对象读取许可的文本。没有运行目标代码、依赖安装、Build Scripts 或 Tests。所有人工合成片段只做静态处理。

## Trivy

`2ef343f` 将目标无关的显式在线准备和离线使用分开。实际解析并下载的 schema 2 快照为 `01ba38d46cbdb4e844d30434bb205be2028be860ebe064e3c2130b3fbbd3cc69`。UpdatedAt 为 2026-12-21 01:14:49 UTC，NextUpdate 为 2026-12-22 01:14:49 UTC。对照沿用 2026-12-12 已过期快照，未将 DB 变化归入检出增益。

用 [四情景复测](trivy.md) 的独立 state 执行以下操作。有效缓存得到 CACHE_HIT 和 FINDINGS，过期得到 DATABASE_STALE，离线缺库得到 DATABASE_UNAVAILABLE 和 SCAN_FAILED，刷新失败后保留上次有效快照并记录 REFRESH_FAILED 与 PARTIAL_ANALYSIS。两个有风险的合成依赖记录在有效和过期快照均可重现。覆盖不完整不能解读为通过安全审计。

```sh
uv run --offline --frozen pytest -q tests/unit/test_trivy_refresh.py
uv run --frozen python -m repoaudit.trivy_refresh --refresh
uv run --offline --frozen python -m repoaudit.trivy_refresh --check
uv run --offline --frozen repoaudit scan ./tests/fixtures/scanners --no-ai --offline --official-scanners --format json
```

最后一条用有效库和六个真实镜像返回 0。三份投影文件中 Trivy 对一份 manifest 有直接观测，其余两份 UNKNOWN，所以整体分析仍是 PARTIAL_ANALYSIS。单文件四情景与多文件集成的覆盖分母不同。数据库有效不保证文件覆盖。

## Semgrep

`bb49a01` 与 `7fea352` 保持 1.189.0、已锁定的 29 规则、容器参数和第一遍输入不变。在同一镜像上单独输入原始两份文件，重新观察到 99 个 PartialParsing 区间。与完整仓库一致，排除了缺失投影、仓库配置和同批其他文件造成的差异。

| 固定对象与路径 | 第一遍 | 同镜像语法对照 | 原始表达式补扫 |
|---|---|---|---|
| [rclone azureblob.go](https://github.com/rclone/rclone/blob/d281d507e24271e62fead16024de25dff6bfc945/backend/azureblob/azureblob.go#L3228) | Go，3228 行，列 45 至 46，共 1 段 | 仅在诊断副本把 new 表达式对照为普通函数调用，1 → 0 | 1 条原操作数单独解析成功 |
| [esbuild decorator-tests.ts](https://github.com/evanw/esbuild/blob/f6058f8364fe7ab91ca57a83e02577ed74c9cae4/scripts/decorator-tests.ts#L252) | TypeScript，252 至 3820 行，共 98 个离散区间 | 仅在诊断副本移除 accessor 修饰符，98 → 66。余下涉及 decorator 的逗号表达式及私有成员等语法 | 66 条 decorator 表达式单独解析成功，剩余 32 段没有补扫证明 |

结果支持固定解析器在上述语法上下文中发生局部恢复。未验证换用其他版本一定有效。单独的诊断副本不参与评分。生产补扫只提取第一遍诊断附近经 AST 核对的原始字节，保持行号和字节列，对可独立解析的内容使用同一 policy、同一隔离参数和剩余预算。一次额外执行最多 128 个片段，原始上下文失效的结果为 PARTIAL_PATH。补扫不能替代整文件分析。原始两个文件仍记录 FAILED，汇总 PARTIAL_ANALYSIS，候选在两份文件上的补扫没有新增 Finding。

```sh
uv run --offline --frozen pytest -q tests/unit/test_semgrep_recovery.py tests/unit/test_quality_v031.py tests/unit/test_projection_v030.py
uv run --offline --no-sync --project . "$X/native-grammar.py" original-pair
bash "$X/parsed.sh"
```

`engineering/baseline-complete` 与 `candidate-complete` 的正常 TypeScript 控制组均为 FINDINGS，位置 2:12。另一个合法的 parenthesized decorator 表达式中，基线 PARTIAL_ANALYSIS 且 Semgrep 无命中。候选在 2:11 补回 inner-html-dynamic，仍为 PARTIAL_ANALYSIS。原始 check 为 FAILED / SCANNER_DIAGNOSTICS，exit 0。原命中不被覆盖。异常退出合成回归返回 SCAN_FAILED，补扫超时也保留首轮证据。JSON 记录受限的结构化类型、文件索引、区间与丢弃计数，SARIF 保留 properties、结果及 executionSuccessful=false。CI 摘要和 strict exit 输出缺口。原始诊断可能包含源码，归档保留坐标、原始输出及诊断摘要哈希，报告不输出未脱敏消息。

## Go SQL

`93e45a0` 分离了不同 sink 使用的约束。动态数值只在已知转换、精确的十进制格式、参数数量一致、当前绑定未失效时才允许转为 capability。`4b6417f` 增加跨分支目标约束验证。

```sh
uv run --offline --frozen pytest -q tests/unit/test_context_filter.py
uv run --offline --no-sync --project "$X/candidate" "$X/sql-replay.py"
uv run --offline --no-sync --project . "$X/sql-replay.py"
```

包括两组历史回放共 137 passed。相同的合成输入下，%d 保持 CONSTRAINED_SQL_TEXT，%c、%q、%[1]c、%v、%x、%o、%b、%%d 从 capability 恢复到 Finding。另覆盖变量覆盖、别名、指针、跨调用、字段更新、混合格式和不同 sink。仅应用格式化补丁，Go SQL 维持 53 TP、1 FP、64 TN、12 FN。最终 56 TP、1 FP、64 TN、9 FN。3 个 TP 来自 HTTP 传播增强。原始 Semgrep SQL 结果没有改变分类。

## Scorecard

`d0c6126` 将默认 Scorecard 预算从 45 秒调至 90 秒。可信 TOML 仍能按 Scanner 设置 1–180 秒，显式表替换默认表。CLI 七分钟总期限、镜像、Pinned-Dependencies 范围及容器限制不变。固定 rclone revision 为 `d281d507e24271e62fead16024de25dff6bfc945`，AI 和 CodeQL 关闭。各次回放独立计时，不用成功重试覆盖前一轮的超时。

| engineering 回执 | 上限 s | Scorecard 墙钟 s | 原始结果 | 本地 audit 总墙钟 s |
|---|---:|---:|---|---:|
| base-rclone.json | 45 | 45.006 | TIMEOUT | 未单独计时 |
| base-budget.json，两种 Scanner | 45 | 45.009 | TIMEOUT | 67.266 |
| budget.json，两种 Scanner | 90 | 50.666 | FINDINGS | 73.209 |
| forced.json，两种 Scanner | 1 | 1.010 | TIMEOUT | 23.191 |
| base-full-resolved.json，74a90e7 | 45 | 45.006 | TIMEOUT | 93.110 |
| final-full.json，7fea352 | 90 | 51.244 | FINDINGS | 99.686 |
| verified-full.json，3aeeeb8 | 90 | 50.752 | FINDINGS | 101.335 |

同一历史 DB、六个 Scanner 和串行配置下，最后一轮 Scorecard 增加 5.746 秒，完整本地扫描增加 8.225 秒。增量还包括 Semgrep 局部补扫和运行波动。每版此表只有一次对应的六工具测量，不可当作 GitHub runner 的总耗时估计。旧版完整扫描首次尝试因 state 路径经过 macOS 的 /tmp symlink，Trivy 和 OSV 预检失败。该次回执保留在 base-full.json，Scorecard 为 45.008 秒 TIMEOUT。改为相同 state 的规范绝对路径后重跑，只有成功挂载数据库的一对用于估算增量。另一次输入路径预检直接拒绝非规范路径，见 preflight-path.log 和 budget.log，此时未运行 Scanner。

```sh
uv run --offline --frozen pytest -q tests/unit/test_reliability.py
bash "$X/score.sh" "$X/budget"
uv run --offline --no-sync --project . "$X/score.py" verified-full
```

Scorecard 完成返回的是 FINDINGS。该结果不代表项目安全，也未补齐 Semgrep 的完整文件覆盖。
