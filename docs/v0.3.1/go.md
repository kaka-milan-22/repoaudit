# Go 请求数据与 TLS 配置复核

`go-request-2` 是 deep 模式中独立的 Tree-sitter Go 检查。[实现](../../src/repoaudit/go_quality.py)只读已采集的文本，不加载 Go module、构建项目或执行样本。模块代码的 SHA256 由 [quality.provenance](../../src/repoaudit/quality.py) 生成。

## 证据及边界

入口识别依赖显式 import 与参数类型。可识别部分 net/http、Gin、Echo、Fiber、chi 和 mux 的输入，以及直接从请求体解码到本地对象的 JSON 字段。只读取请求字段不会产生 Finding。支持同文件的简单函数参数和返回、局部绑定、部分结构字段、字面量索引、字符串构造及提前返回。支持的路径必须抵达对应操作参数。主证据和 supporting evidence 使用文件名、行号、一基 Unicode 列、原始行 SHA256 与受控描述，不输出字符串字面量。

| 规则 | CWE | 建模范围与已知限制 |
| --- | ---: | --- |
| RA-WEB-GO-PATH | 22 | 文件操作的路径参数和 ServeFile 路径。Clean 本身不能证明路径受限。部分路径校验分支会使检查放弃匹配。未解析 symlink、平台路径和最终权限。 |
| RA-WEB-GO-COMMAND | 78 | 输入选择程序或若干常见 shell 的命令文本。exec.Command 一类构造需继续观察到执行方法。普通固定程序的单独参数不直接判为注入。未解析环境别名和子进程内部语义。 |
| RA-WEB-GO-SQL | 89 | 检查查询文本，忽略独立绑定值。支持 database/sql 类型和部分字符串构造器。无法解析类型时，对少量常用数据库接收者名称保留 PARTIAL_PATH，其方法可能并非 SQL API。 |
| RA-WEB-GO-SSRF | 918 | 输入影响具体 HTTP 目标地址或直接拨号位置。构造请求后仍需观察到客户端 Do。排除固定 origin 后附加的路径或查询组件。命中某些地址或完整性检查后放弃推断，未验证校验器有效性、DNS、重定向和网络可达性。 |
| RA-WEB-GO-XSS | 79 | 仅支持显式设为 text/html 的 ResponseWriter 和有限的写入、格式化调用。未解析模板上下文、浏览器处理和所有响应头变化。 |
| RA-STRUCT-GO-TLS | 295 | tls.Config 中用可还原为 true 的局部布尔值间接关闭默认证书校验。直接字面量仍走既有 RA-TLS。两者均保留默认校验关闭的信号，VerifyConnection 等回调的实际校验能力为 UNKNOWN，需人工排查误报。 |

`STATIC_PATH_VERIFIED` 表示发现已建模的静态传递，`PARTIAL_PATH` 保留接收者类型不明的候选。TLS 的 `STRUCTURAL_MATCH` 仅表明配置赋值，没有创建 Flow。以上均不证明真实可达、成功利用、意图或严重后果。未知调用、多返回值、循环、跨文件包装、闭包、泛型、动态别名和复杂分支仍可导致漏报。分支合并优先保留两侧相同的绑定，可能遗漏只在一条路径上的行为。多个上游值有时只保留一个代表来源。

`go-request-2` 补充了覆盖写入、map 的 delete 与 clear、Buffer 的 Truncate、出站 URL 或程序选择器改写、Content-Type 删除等负例。两种开关组合均会放弃传入未知调用的直接取址变量及字段。支持部分同作用域引用别名与 struct 值复制，独立对象不会因成员值相同而共享更新。遇到动态删除键、截断或无法区分的新目标，可能放弃原有匹配，即使部分输入仍被保留。未完整追踪嵌套指针、派生 URL 别名、跨调用修改及响应头实际发送时序。

每个输入最多 256 KiB，50,000 个语法节点，50,000 次解释访问，48 层语法递归，5 层调用，384 个活跃绑定，每个复合值 128 个跟踪成员和每条路径 24 步。每文件证据行处理预算 4 MiB，每文件 64 个 Finding，单次报告本模块最多 4,096 个 Finding。失败、预算和省略原因见 `metadata.go_quality` 的 `failed`、`skipped`、`reasons` 与最多 100 条 `gaps`。上层限额另见 `structured_analysis_gaps`。已处理文件数无法说明所有语句和路径均已解释。

## Development 实测

使用 [0llino Go 0.5.1](https://github.com/0llino/sast-benchmark/tree/0f12ec7dff4254a8c098a3acb9af737a0aeb1c00/go) 的 1,350 个原字节合成样本，每文件 SHA256 与既有独立评估清单核对。样本已用于分析偏差和迭代，现在属于 development。未使用 holdout。以下仅统计此模块独立输出，未叠加已有 RA-TLS、IR、Semgrep 或其他 Scanner。评分沿用冻结的文件、精确 CWE、操作行 anchor 与行 SHA256。输入交给 `inspect_go`，逐文件记录新增 Finding，核验 origin 后按原始 ID 计分，每个 case 最多一次命中。

| CWE | TP | FP | TN | FN |
| ---: | ---: | ---: | ---: | ---: |
| 22 | 18 | 0 | 30 | 12 |
| 78 | 24 | 0 | 30 | 6 |
| 79 | 10 | 0 | 25 | 15 |
| 89 | 34 | 0 | 65 | 31 |
| 295 | 0 | 0 | 25 | 25 |
| 918 | 11 | 0 | 25 | 14 |
| 上述六类 | 97 | 0 | 200 | 103 |
| 含其余未覆盖类别 | 97 | 0 | 675 | 578 |

有 6 条路径操作、1 条 HTTP 请求、1 条间接 TLS 告警具有相同 CWE，却落在冻结 anchor 之外，未计 TP。另有 17 条告警对应该文件标签之外的 CWE，未据此认定对错。不能将表中零 FP 推广到其他 CWE 或未知项目。初期试验出现过 5 个同 CWE 误报，分别涉及只构造未调用的进程、路径边界检查和三处条件校验，后续加入了对应的控制流或参数约束。

macOS arm64、Python 3.13.11，预读输入后同一进程每种配置测 5 轮，计时仅含检查本身。模块全开中位数 180 ms，Flow 单开 175 ms，配置规则单开 138 ms。全开 123 个唯一 fingerprint，其中 87 STATIC_PATH_VERIFIED、35 PARTIAL_PATH、1 STRUCTURAL_MATCH。本组两个单开结果并集与全开相同。1,350 个文件完成解析，无执行失败或预算触发。这些计时受缓存和负载影响，无法直接换算为端到端开销。

```sh
uv run --offline --frozen pytest -q tests/unit/test_go_quality.py
uv run --offline --frozen ruff check src/repoaudit/go_quality.py tests/unit/test_go_quality.py
uv run --offline --frozen mypy src/repoaudit/go_quality.py
```
