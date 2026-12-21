# Go Development 复核

基于 `74a90e7` 的 [Go 检查](../../../src/repoaudit/go_quality.py) 更新为 `go-request-3`，文件 SHA256 为 `7d04fb4c17e7fa73710f9fe4b58e5758204d34d0f4d96b1eca2ed7c760c85d6d`。只使用原 Development 合成输入。未访问新 holdout，未编译、执行样本或安装样本依赖。原先的 [go-request-2 报告](../go.md) 保留作历史记录。

## 配对结果

从既有 `cases.csv` 选择 Development、Go、0.3.1、repeat 1。1,350 个文件的原始 SHA256 均与记录一致，675 positive 和 675 negative 均保留。源文件交给 `inspect_go`。逐条检查相对路径、精确 CWE、主证据行属于冻结 anchors、该行 SHA256 与原始文件一致。另验 supporting evidence、render 行摘要及所有 RA-WEB 记录的 Flow 关联。每个样本最多计一次。

原产品记录为 143 TP、16 FP、659 TN、532 FN。本轮单模块严格命中 139 个 positive、0 个 negative，未命中另外 536 个 positive。原记录中归属于该模块的 97 个 case 及其匹配位置全部保留。42 个新增模块命中中，3 个已有 Semgrep 命中，涉及 SQL 和 SSRF。剩余 39 个命中对应既有产品 FN。最终整机结果须单独运行 CLI 统计，原有的其他引擎 FP 未在此扣减。

| CWE | 原产品 FN 新命中 | STATIC_PATH_VERIFIED | PARTIAL_PATH | 新命中原 TN |
| --- | ---: | ---: | ---: | ---: |
| 22 | 2 | 1 | 1 | 0 |
| 78 | 3 | 2 | 1 | 0 |
| 79 | 9 | 1 | 8 | 0 |
| 89 | 3 | 0 | 3 | 0 |
| 200 | 14 | 7 | 7 | 0 |
| 502 | 8 | 8 | 0 | 0 |
| 合计 | 39 | 19 | 20 | 0 |

模块共输出 172 个 Finding，其中 107 个 STATIC_PATH_VERIFIED、64 个 PARTIAL_PATH、1 个 STRUCTURAL_MATCH。10 条 CWE 相符但操作行不在 anchors 内，另有 22 条不同 CWE，均未用于判定命中。其余 140 条对应 139 个 case。特别是两处 text/template 输出操作行没有 anchor，按原规则保持漏报。未单独重判其他 CWE 的阳性或阴性，零新增 FP 只适用于这一组冻结标签。

本次输入预读后在同一进程每个配置运行 5 轮，使用 monotonic clock 累计各次模块调用。全开中位数 201 ms，Flow 单开 200 ms，结构检查单开 142 ms。每个配置的 fingerprint 集合跨轮一致，两个单开集合的并集等于全开。1,350 个文件均完成解析，无预算或解析失败。该计时不含第三方 Scanner、读盘及报告生成。

## 增量证据及限制

`RA-WEB-GO-GOB` 要求可追溯 HTTP 来源、encoding/gob Decoder 和 Decode 的动态目标同时出现。支持部分请求体、Cookie、base64、reader 封装、同文件函数和局部 interface 字段。普通 JSON、静态类型目标、可信本地 reader、单纯创建 Decoder 不满足条件。该路径不能说明特定类型已注册或反序列化会导致代码执行。

`RA-WEB-GO-DISCLOSURE` 要求内部信息进入已识别的 HTTP ResponseWriter。覆盖部分 runtime stack、进程环境、操作系统元数据、数据库和网络诊断、含认证信息的 DSN、显式赋值且可序列化的凭据字段。覆盖写、已识别的脱敏值、JSON 忽略标签和本地自定义编码器会使相应字段检查放弃判断。错误内容、访问者权限、字段是否为真实凭据和自定义编码逻辑仍需验证。

模板 XSS 检查要求实际调用 Execute 写入显式 HTML 响应。html/template 的信任类型转换需与具体模板槽位、已跟踪字段和支持的输出上下文相符。主证据记录信任转换或不可信模板 Parse，`scanner_evidence[].render` 单列后续 Execute 坐标与行摘要，避免把后续操作写成上游数据源。text/template 的普通字段未转义输出以 Execute 为主证据。复杂条件、动态模板、管道函数和一般浏览器上下文不在该模型内。部分缓冲区继续传播到 SQL 或实际运行的 shell 命令。只有程序依赖搜索路径且观察到执行时，受请求影响的 PATH 修改才构成候选。

额外支持同作用域单次 buffered channel 传递、无参 closure、部分 Header 写回和双分支均为输入的合并。交叉审查补充了四组边界。混合路径优先保留未信任输入，可能遗漏同一表达式中的内部信息外发。简单显式 fmt 索引只追踪实际输出值。HTML 信任类型排除 script、textarea 等不匹配位置。闭包调用后放弃被写入的旧绑定，局部同名声明不会覆盖外层变量。并发先后、延迟调用时变量状态、动态别名、跨文件类型、包级可变状态和复杂格式说明符仍可能导致误报或漏报。未对通用库名、无关字符串或模拟操作直接给出安全结论。STATIC_PATH_VERIFIED 仅指已建模的静态路径。Development 数据已用于改进这些模型，不能推算盲测检出率。

## 验证

[新增回归用例](../../../tests/unit/test_go_recheck.py) 包含普通与动态类型、运行与仅构造、HTML 与非 HTML、字段清空、目标重绑定、模板上下文、证据校验、脱敏和禁用 Flow 对照。合计 132 项 Go 检查通过。

```sh
uv run --offline --frozen pytest -q tests/unit/test_go_quality.py tests/unit/test_go_recheck.py
uv run --offline --frozen ruff check src/repoaudit/go_quality.py tests/unit/test_go_recheck.py
uv run --offline --frozen mypy src/repoaudit/go_quality.py tests/unit/test_go_recheck.py
```
