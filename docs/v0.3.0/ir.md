# Data Flow / IR 验收

固定的合成测试集里，v0.3.0 较 v0.2.11 多识别了 15 个有 Ground Truth 的 Source-to-Sink Path。AnB 的两个版本都没有形成完整静态链路。两次实验的结论应分开解读。

## 合成测试与复现

[ir-v030.json](../../tests/fixtures/deep/ir-v030.json) 的 SHA256 为 `7c3a7f045ec7698be12c89cfd5eba086f2ecf8255c5969e0e88ac776ca0a047d`。先独立于原语料标注 16 对 Positive / Negative Cases 和 2 个额外 Negative Cases，再在原版运行并修改实现。另有一个动态调用样本，Ground Truth 标为 `UNRESOLVED`，预期引擎只给出 `PARTIAL_PATH`，不计入 TP/FP/TN/FN。数据均为静态字符串，没有导入、执行或编译样本。维护者同时参与了用例设计与修复，这套针对已知问题的测试不能代表独立盲测或真实项目检出率。

[Benchmark](../../tools/benchmark.py) 以每个 case 是否有 `STATIC_PATH_VERIFIED` 且具有 Sink 作为判定依据。[Regression Tests](../../tests/unit/test_ir_v030.py) 另外检查预期 Sink 类型、每一步的 SHA256、同一行多位置、Guard 和未解决路径。结果以 TP / FP / TN / FN 排列。

| 测试集 | v0.2.11 | v0.3.0 | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| ir-v030 | 1 / 0 / 18 / 15 | 16 / 0 / 18 / 0 | 1 → 1 | 0.0625 → 1 | 0.1176 → 1 |
| development | 30 / 0 / 45 / 0 | 30 / 0 / 45 / 0 | 1 → 1 | 1 → 1 | 1 → 1 |
| independent | 7 / 0 / 4 / 0 | 7 / 0 / 4 / 0 | 1 → 1 | 1 → 1 | 1 → 1 |
| credentials | 9 / 0 / 4 / 0 | 9 / 0 / 4 / 0 | 1 → 1 | 1 → 1 | 1 → 1 |

新语料 FPR 为 0/18 → 0/18，FNR 为 15/16 → 0/16。新增正例覆盖 Go 6 个、Python 4 个、JavaScript 3 个、TypeScript 2 个。旧版已命中一条 Python 条件日志路径。每组对照尽量只改变传给 Sink 的字段、调用的参数、Guard 或是否实际调用。单次 macOS arm64 独立进程观测中，35 个样本的分析循环耗时 12.87 → 15.33 ms，进程 Peak RSS 44,384,256 → 44,417,024 bytes。运行负载会影响结果，不能据此估计生产环境的吞吐量。

在可信候选 checkout 运行以下命令。两个版本使用同一份候选 Benchmark 和语料。原版本使用固定 Git worktree 及其自身锁定的依赖。

```sh
base=$(mktemp -d)/baseline
git worktree add --detach "$base" a9a5dbffd3fdff0d6deb81f5016232e2b6e7f495
for project in "$base" "$PWD"; do
  for split in development independent credentials ir-v030; do
    uv run --project "$project" --frozen tools/benchmark.py "$split"
  done
done
uv run --frozen pytest -q tests/unit/test_ir_v030.py
git worktree remove "$base"
```

## 能力变化

Go 现在为共享类型的每个参数分配正确的位置，保留方法 Receiver 上各 Struct Field 的独立来源。支持 `os.LookupEnv` 的首个返回值、已识别凭据文件的 `io.ReadAll`、`os.WriteFile` 的数据参数和标准 `log` 调用。只打开文件会保留 Capability，传递文件句柄不能证明读取了内容。简单的 `err != nil`、`err == nil` 和布尔取反可以跨语句关联，写入新值会使旧条件失效。提前 return 的分支不再复制后续语句。

Python 支持按名字绑定简单 keyword 参数和类型注解参数，保留跨文件函数别名、返回值、字典字段和 Wrapper 证据。HTTP URL 与请求参数分开处理，增加了对 `Path.write_text`、`Path.write_bytes` 和 `logging.getLogger` 的识别。JS / TS 增加了导出的 concise arrow function、对象属性简写、部分 `node:fs` 文件写入、`node:dns` 和 `console` 调用。Go 短声明和 JS / TS 的 `let`、`const` 在条件分支中遮蔽同名外层变量时，会在离开该分支时恢复外层绑定。

同一行中的不同 IR Source 和 Sink 按一基 Unicode code point 列号区分。Python AST 和 IR 共享位置语义，避免同一条已验证的 HTTP 链重复计数。只有词法线索时保留 `HEURISTIC_MATCH`，IR 确认读取但没有观察到 Sink 时记录 `UNRESOLVED`，经过未知转换或未解决的间接调用抵达 Sink 时标记 `PARTIAL_PATH`。`STATIC_PATH_VERIFIED` 仅说明建模的静态值传递，运行时可达性、数据实际内容、执行结果、权限、用户同意和意图均需要独立证据。

## AnB 固定版本复测

[历史报告](../v0.2.11/follow-up.md) 对应 AnB [2327133a](https://github.com/kaka-milan-22/AnB/tree/2327133a79893505b28db882ae372524f556aed8)。本次使用同一 Git Commit 做离线工程回归，AI 关闭。只比较聚合计数，未给项目设定存在外传的标签。

| 计数 | v0.2.11 | v0.3.0 |
| --- | ---: | ---: |
| 可解析文件 | 130/130 | 130/130 |
| 访问函数入口 | 832/832 | 832/832 |
| 已解析的内部调用位置 | 717 | 806 |
| 观察到的 IR Source / Sink 位置 | 8 / 7 | 8 / 7 |
| 完整静态路径 | 0 | 0 |
| HEURISTIC_MATCH / UNRESOLVED | 19 / 6 | 33 / 8 |
| 未解析的带标记值或歧义调用位置 | 11 | 6 |
| 不支持的结构观测数 | 2,380 | 4,387 |
| Branch budget 事件 | 0 | 58 |

旧版完成一次入口解释就增加访问数，即使遇到不支持的控制流并提前返回。旧版有 1,498 次复杂控制流障碍，前 100 个样本含 74 个 `if_statement` 和 26 个 `for_statement`。这些次数可以包含同一位置的重复访问。旧版以行位置判断来源是否已记录，词法线索可能占用同一行，因而 8 个 IR Source 只新增 6 条未解决记录。19 条词法线索加这 6 条正好是历史 25 条 Flow。无需假设 25 条都具有实际 Sink，旧版也没有证据将缺失的链路归因于资源耗尽。

新版对每个没有完整静态路径的来源记录首个观测到的障碍。8 个来源中有 6 个先遇到未知调用，另 2 个先遇到仍不支持的 `if_statement`。这表明当前模型在这些位置无法继续证明值传递。另有 7 个被访问的 Sink 位置，没有一个被已建模的来源连接。数据不足以重建旧版每条路径，也不能推断这些障碍后存在外传或排除其他未识别的 Source。

新版能够越过原先提前停止的简单条件，解释更多后续语句。新的 Branch budget 事件与不支持的结构观测增加，是仍需关注的工程成本。重复访问同一位置也会累积事件数。合成测试中 12 个连续早返回可以通过，12 个会分叉的独立条件会耗尽预算并报告缺口。三个原始语料集未出现 Recall 回退，真实仓库上未覆盖的路径仍没有 Ground Truth。

## 结果边界

`metadata.ir_source_gap_sample` 最多收录 100 个来源，`first_observed_gap` 可为 null。它记录携带该来源的值遇到的未知调用，或该值仍在环境中时出现的控制流障碍，不能单独证明因果关系。读取 `metadata.security_resolution`、`ir_limits`、`ir_entry_gaps` 与 `ir_index_gaps` 可区分访问缺口、解释障碍和预算耗尽。词法扫描位置与 IR 调用位置的粒度不同，跨版本直接比较 Flow 数量没有准确率意义。

每次函数解释最多为非终止分叉保留 16 个后续分支，活动 Guard 最多 16 层。仍有 7 层调用、32 步 Trace、4,000 条路径状态、默认 200 万表达式和 75 秒的限制。复杂 Guard、带初始化语句的条件、循环、反射、动态分派、跨调用别名变更、Promise 链、闭包和多返回值仍有缺口。合并集合时通常只保留一个代表来源。环境变量只说明取值位置，凭据路径只说明建模的读取类型，均不能证明包含真实 Secret。
