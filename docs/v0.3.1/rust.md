# Rust 检测范围与 development 回归

[实现](../../src/repoaudit/rust_quality.py) 版本 `0.3.1-rust-request-2`。仅在 deep 模式对采集到的 Rust 文本做 Tree-sitter 静态分析。读取语法和部分顶层 use 绑定，不解析 Cargo 依赖，不加载模块、执行项目或展开任意宏。规则版本和模块 SHA256 一起记录在报告中。

## 检测边界

`RA-WEB-RUST-*` 从 Request、HttpRequest、WebRequest 和 ServiceRequest 参数的特定访问方法识别来源。自定义类型名以 Request 结尾时，还需函数返回类型以 Response 结尾。仍可能误识别拥有相同接口的普通消息处理器。在同一函数内跟踪局部绑定、重赋值、简单 Struct 字段、Path 构造、部分字符串转换和 format! 的简单插值。显式命名参数优先于同名隐式捕获。不能解析的参数不回退到同名变量。按实际参数位置判断操作，多个来源汇合时保留一条代表路径。每一步保留一基 Unicode 列、行号和行摘要。Flow 的 STATIC_PATH_VERIFIED 只表示静态值传递。输入是否受攻击者控制、运行时可达性、外部校验与实际危害需要复核。

| 后缀 | CWE | 主证据与限制 |
| --- | ---: | --- |
| PATH | 22 | std::fs 和 tokio::fs 的选定路径参数。写入内容、不含文件操作的路径拼接不计。 |
| COMMAND | 78 | 标准库或 Tokio Command 的动态程序选择，或显式 shell 命令文本。要求可见的链式启动调用。固定程序的普通参数、只构造 builder 不计。 |
| HTML | 79 | 显式 HTML 包装器，或带动态 HTML 标记且直接返回的 Response。后者的真实 Content-Type 未知。仅拼接字符串、构造后再修改的普通 Response 不计。 |
| SQL | 89 | 部分 sqlx 和 Diesel API 的 SQL 文本。不计 bind 值、仅展示查询的字符串。创建查询对象不保证执行。 |
| SSRF | 918 | reqwest::get 及其 blocking 形式的动态地址。排除可识别的固定 HTTP(S) 主机后的路径、query 或 fragment 插值，未建模 DNS 或重定向。 |

`RA-STRUCT-RUST-TLS` 针对已知 reqwest 和 native-tls builder 上显式为 true 的证书校验选项，映射 CWE-295。`RA-STRUCT-RUST-CRYPTO` 只检查指定 DES 和 RC4 构造 API，映射 CWE-327。这两个结构规则的 verification 为 HEURISTIC_MATCH，不产生 Flow。不把演示函数名、注释、协议名称、序列化 API 或普通摘要计算当作已验证路径。原 RA-TLS 可能在同一操作产生另一条观察，计分时每个 case 只计一次。

## 成本和缺口

独立开关 enable_flow 与 enable_rules 分别控制请求流与结构检查。每个文件限 256 KiB、每行 16 KiB、25,000 个具名节点、60 层节点深度、每条路径 16 个源或中间证据。标识符和 import 另有长度与嵌套限制。最多保留 64 个结果每文件、4,096 个 Rust 结果每报告。上层还有跨语言预算。

查看 `metadata.rust_quality_files` 的 status、reason、barriers、findings 及上层 `structured_analysis_gaps`。语法错误为 FAILED，达到文件、语法或结果上限为 BUDGET_EXHAUSTED。遇到未知条件、复杂赋值或无法解释的敏感值转换时终止相应传播，并对已观察的限制报告 PARTIAL。不支持完整类型消解、用户定义宏、复杂格式参数、跨函数调用、异步任务调度或所有验证器。ANALYZED 仅表示本次受限检查未记录这些障碍。单文件中已确认的路径可与其他语句的缺口并存。

## 实测

只对 0llino 传统 Rust 单文件 development 语料复跑此模块。复核冻结 cases.jsonl（SHA256 `18b8099ddb6ca469a55ed8c18cf57f60921e22b942f753c8482581e11276ead4`）和全部输入字节。计分要求官方 case 标签、精确 CWE、原文件、冻结操作行和源行 SHA256 一致。原标签不提供官方操作行，冻结 anchors 属于评分协议的额外约束。保留没有 anchor 的全部样本。未查看 holdout。

| 范围 | TP | FP | TN | FN | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| CWE-22 | 16 | 0 | 25 | 9 | 64% |
| CWE-78 | 16 | 0 | 25 | 9 | 64% |
| CWE-79 | 20 | 0 | 25 | 5 | 80% |
| 其余标签 | 0 | 0 | 550 | 550 | 0% |
| 合计 | 52 | 0 | 625 | 573 | 8.32% |

v0.3.0 历史结果为 0 TP、0 FP、625 TN、625 FN。新模块在同一开发集的 Precision 为 100%，FPR 为 0%，F1 为 15.36%。初稿按 HTML Response 构造计分时出现 1 FP。对普通 Response 加入返回位置约束后，未返回或后续可修改的中间对象不再直接计入。该组数据参与了开发，不代表外部盲测。

本次只计模块本身，1,250 个文件已解析，131 个 ANALYZED，1,119 个 PARTIAL，0 解析失败，0 预算终止。52 个命中中 32 个文件还有其他分析障碍。78 个告警中另有 26 个无法计分。7 个为 CWE-22，其中 5 个没有 anchor，2 个操作行不匹配。19 个为其他 CWE，包括 3 个来自原标签为负的样本，不据此确认告警真伪。不能据此认为零误报适用于生产项目。完整样本循环单次约 0.15 秒，不含磁盘读取、外部工具、整个 IR 和报告生成。

运行 `uv run --offline --frozen pytest -q tests/unit/test_rust_quality.py` 复核合成正反例、位置、预算、引擎开关和 Flow 索引。
