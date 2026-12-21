# Python HTTP Data Flow

`0.3.1-python-web-2` 是 RepoAudit 新编的 [Python AST 检查](../../src/repoaudit/python_web_flow.py)。deep 扫描复用已解析的语法树，分析同一模块中的 HTTP 输入。规则按公开 API 的参数角色和 Python 值传递语义编写，没有引入外部规则、动态下载或运行目标代码。下列 OWASP 用例已参与开发，不能再用于独立验证。

## 规则和证据

| 规则 | CWE | 检测的操作及边界 |
| --- | ---: | --- |
| RA-WEB-PATH | 22 | HTTP 值用于打开、查询或修改文件。跟踪路径组装和部分 pathlib 操作，以实际文件操作为主位置。 |
| RA-WEB-COMMAND | 78 | 输入决定程序、shell 命令或已识别的解释器命令参数。固定程序的一般数据参数不触发。 |
| RA-WEB-SQL | 89 | 可识别的数据库操作使用受输入影响的 SQL 文本。只传给单独的绑定参数不触发。 |
| RA-WEB-CODE | 94 | 输入用于 exec 或 compile 的程序文本。编译本身不证明执行。 |
| RA-WEB-EVAL | 95 | 输入用于 eval 的表达式。保留与 CWE-94 的独立分类。 |
| RA-WEB-SSRF | 918 | 输入影响 requests、httpx 或 urllib 部分请求的目标地址。可确认固定 HTTP 主机且只拼接后续路径时不触发。不验证重定向、DNS 或网络访问。 |
| RA-WEB-DESERIALIZATION | 502 | 输入传递至 pickle、部分 dill 或显式非安全 YAML Loader。未解析的 Loader 不作确定判断。 |

按导入绑定识别常见 request 字段、取值方法和别名，支持部分名为 request 的 handler 参数、字典、字段、列表、配置项、字符串转换、同模块函数实参和返回值。调用点、位置和来源共同决定记录。主 Evidence 是 sink 起始行，supporting_evidence 保留来源和中间步骤。证据只含固定描述、文件、行、列及 SHA256。STATIC_PATH_VERIFIED 仅表示模型中的值传播，无法证明调用可达、外部用户掌控输入或实际安全影响。外部请求包装器的返回值和约束不足的 Guard 保留 PARTIAL_PATH 及原始 Finding。

仅对常量选择、固定允许列表等已建模约束裁剪传播。已解析的路径对象同时验证相对已解析根目录时，可消除该条静态信号。单个危险子串过滤、普通前缀检查和单独规范化不能证明路径受限。路径在运行时仍可能受符号链接、竞态和平台行为影响。

第二版按常量短路条件裁剪不可达的操作。静态 `str.format` 仅读取替换字段，排除未使用的实参。对 `str.replace` 区分替换文本和查找文本。字典按已知键跟踪 `update`、`clear`、`pop` 和 `del`，对来自请求的整张映射保留可能覆盖的键。动态模板、未知键读取及 `while` 循环体内的候选路径仅按 PARTIAL_PATH 报告。交叉审核发现的这些边界已纳入合成回归，复测下表结果没有变化。

## Development 实测

固定输入来自 [OWASP BenchmarkPython v0.1](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/expectedresults-0.1.csv)。直接用 inspect_python 处理 1,230 个原始文件，逐一核验文件 SHA256，对同一文件要求 Finding CWE 精确相等、主行在前一轮冻结的操作 anchors 内且行摘要匹配。官方 CSV 标注到文件和类别，anchors 只作为评估方的补充约束。该表单独衡量本模块，和 Semgrep、旧规则可能有重叠。

| 官方 CWE | TP | FP | TN | FN |
| --- | ---: | ---: | ---: | ---: |
| 22 | 42 | 15 | 88 | 23 |
| 78 | 13 | 0 | 7 | 0 |
| 89 | 5 | 0 | 11 | 0 |
| 94 | 10 | 4 | 29 | 10 |
| 502 | 16 | 0 | 36 | 2 |
| 其余官方标签 | 0 | 0 | 588 | 331 |
| 全部 | 86 | 19 | 759 | 366 |

该轮未记录资源超限。141 条记录中，86 个正例和 19 个负例满足评分条件。另有 26 条路径记录落在冻结 anchors 之外，其中 17 个正例继续计 FN。其余 10 条为 CWE-95，而官方类别为 CWE-94，不跨类计分。19 个误报都存在未能证明有效的约束，按原始 Finding 计 FP。部分文件操作由对象方法完成，原有候选行没有覆盖这些实际 sink；部分自定义转换缺少可解析实现。未为提高分数修改样本、映射或证据位置。没有 CWE-918 或独立 CWE-95 官方标签，这两类仅有本地回归测试证据。

## 限制

单文件上限为 32,000 个计费步骤、64 个容器项、512 个局部绑定、16 步来源证据和 5 层函数调用。字符串常量只保留至 512 个字符。最多保留每文件 64 条、每报告 4,096 条本模块 Finding。触发硬预算或递归限制时，保留已有证据，python_web_flow Check 标记 FAILED。metadata.python_web_flow.incomplete 计受影响文件数，budget_gaps 最多列 100 项。外层文件大小和总量限制独立统计。

循环最多模拟一次代表性迭代，并追踪零次路径、break 和 continue。未知分支合并时只能保留部分代表值。动态键写入、复杂格式字段、动态分派、装饰器、运行时导入、生成器、跨模块调用、复杂异常流及间接别名仍可能漏报。单纯同名 API 和请求参数也可能造成误报。完整性不足时应检查运行回执和源码上下文。

运行 `uv run --offline --frozen pytest -q tests/unit/test_python_web_flow.py` 可验证每条规则的正负操作、参数角色、常量分支、作用域、Guard、资源限制和证据摘要。
