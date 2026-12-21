# Semgrep 上下文校准

`0.3.1-context-1` 是 RepoAudit 自编的本地分类逻辑，使用 Python ast 与项目已有的 tree-sitter-go 解析器。实现位于 `src/repoaudit/context_filter.py`，版本和来源分别记录在 `metadata.context_filter.version` 与 `metadata.context_filter.source`。本模块未复制上游规则或引入新的外部规则包，触发信号的来源和许可证见 [Semgrep policy](../v0.3.0/semgrep.md)。 历史基线的模块摘要和格式化限制见[上轮验收](validation.md)。

[apply_context](../../src/repoaudit/context_filter.py) 在外部 scanner 完成后、合并证据前调用一次。它将能在同一 sink 证明输入受限的 Semgrep Finding 从 `findings` 移到 `capabilities`，保留原始 evidence、scanner_evidence、CWE、严重性、置信度和建议。唯一更新的 Finding 字段是 `classification_basis`，在原始风险名称后追加下表的依据。由该字段派生的 fingerprint 会随分类改变。复核原始命中应使用 rule ID、路径、行、列和摘要。

只接受下表列出的完整 rule ID，支持 `semgrep/` 和 `semgrep/policy.` 前缀。使用同一快照的源文本核对 SHA256 行摘要和调用起点，将一基 Unicode 列换算为 AST 的零基 UTF-8 字节偏移。同一行的多个调用分别判定。缺失位置、摘要不一致、已验证的 Finding、其他 scanner 或无法证明约束的命中全部保留。校准不运行目标代码，不查询网络，不改变 pinned pack、原始回执、scanner checks 或 coverage。最终 JSON 的 pack 信息在 `metadata.rule_set_provenance.semgrep`，本模块摘要在 `metadata.context_filter_sha256`。

## 可复核的约束

| 规则 | classification_basis 追加项 | 证明范围 |
| --- | --- | --- |
| `go_injection_rule-ssrf` | `FIXED_REQUEST_TARGET` / `FIXED_URL_AUTHORITY` | 按 net/http 方法选择 URL 参数。固定 URL，或常量 HTTP(S) authority 后已有 /、?、# 分隔符，或后缀经过同一变量的前导斜杠约束。仅 body、method 等参数动态不影响此判断。 |
| 同上 | `FINITE_TARGETS` | 静态 map 的有限值、明确 allowlist，或 net.LookupHost 的结果逐项通过有限集合校验，随后使用同一 slice 的元素。 |
| 同上 | `INITIAL_HOST_MATCH` | 同一 url.Parse 输入或其结果的 String()。初始 Hostname() 必须经过精确匹配或静态集合校验，拒绝分支必须返回。未验证 redirect 后的目标。 |
| 同上 | `FILTERED_LITERAL_IP` | 仅当同一 URL 的 Hostname() 经 net.ParseIP，拒绝 nil、loopback、private 和 link-local unicast 后，直接请求原始 URL。只证明这些检查存在，未覆盖全部保留地址。 |
| `go_sql_rule-concat-sqli` | `FIXED_SQL_TEXT` / `FINITE_SQL_TEXT` / `CONSTRAINED_SQL_TEXT` | 按 Query、QueryRow、Exec 及 Context 变体区分 SQL 文本和绑定参数。认可常量、有限集合、受限数字转换和格式化。支持部分确定分支、局部 map 精确键以及未逃逸的新 struct 直接 string 字段被常量覆写。 |
| `stelnyx.py.security.unsafe-pickle-load` / `stelnyx.py.security.unsafe-yaml-load` | `FIXED_PICKLE_INPUT` / `FIXED_YAML_INPUT` | 在 Python AST 的同一作用域内验证 loads/load 首个实参为常量或常量的有限选择。支持部分常量分支、字符串副本、字典键、列表位置以及对固定输入的标准 base64 解码。仅有 decode 调用或 helper 名称不足以证明来源。 |

单独的 `strings.HasSuffix` 只说明初始 hostname 后缀受限，共享后缀下的域名可能属于不同主体。此类 Finding 保留原分类，`metadata.context_filter.retained_reasons` 用 `INITIAL_HOST_SUFFIX_ONLY` 标记同一调用上的后缀约束。原始 URL 重绑定、解析对象重赋值、字段写入、可变别名或将对象传给未知函数都会使相关证明失效。

对 `fmt.Sprintf` 分别验证各个 sink 的参数用途。固定 URL authority 不保证完整文本可用于 SQL。SQL 中的受限数字文本也不保证请求目的地固定。动态整数插值只识别参数数目相符的十进制 `%d`，因为 `%c` 等转换可以产生任意字符。

Go 只跟踪可解释的局部赋值和控制流。指针逃逸、复杂循环和未识别的分支使相关证明失效。包级可变 map 只接受私有字面量声明，要求当前 Go 快照里只有声明和一次引用。额外的同名标识符、注释或遗漏的 Go 文件可使这一证明失效。Python 的未知分支只有两侧均确定时才保留固定输入事实。涉及 global、nonlocal 的文件不转移记录。

这些约束只说明源码中的参数如何形成。仍需审查常量本身、环境配置、重定向、DNS、allowlist 维护、运行时替换及具体授权。模块不验证这些外部条件。动态构造、跨函数传播、反射和未建模的库行为可能超出分析能力。

## 预算和可观察性

`metadata.context_filter` 给出 considered、moved、retained 及对应的按规则计数，constraints 按依据汇总，retained_reasons 区分无证明、证据缺失或不符、预算不足与解析失败。bytes 记录提交解析的字节数。计数以校准时的原始 Finding 为单位，后续合并或去重可能改变报告条数。

最多处理 4,096 条候选、1,024 个候选文件、合计 8 MiB，每文件 128 KiB、8,192 个 AST 节点、深度 48、局部状态 256 项。超过预算或解析失败时保留相应 Finding。Go 包级引用检查另限 32,768 个快照条目、8 MiB Go 文本和 4,096 个候选 map 名。已知快照缺口或该检查超限时关闭依赖这个检查的证明，分别记录 go_snapshot_incomplete 和 go_snapshot_budget_exceeded。

## Development 冻结回放

使用 v0.3.0 第一轮原始 JSON，仅调用本模块。校验归档的 results.json、receipts/cases.jsonl 与每份输入文件的 SHA256。Go 共 1,350 份，Python 共 1,230 份。下表限于对应 CWE 的案例。命中要求同一路径、匹配 CWE、主行位于冻结 anchors 且行摘要匹配。anchors 是评估方的位置约束。参与校准的数据只用于 Development 回归，不能估计未知样本表现或完整 v0.3.1 的扫描效果。

| 语言和类别 | TP 前后 | FP 前 → 后 | TN 前 → 后 | FN 前后 | FPR 前 → 后 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Go SSRF，CWE-918 | 19 | 21 → 10 | 4 → 15 | 6 | 84% → 40% |
| Go SQL，CWE-89 | 50 | 17 → 1 | 48 → 64 | 15 | 26.15% → 1.54% |
| Python pickle / YAML，CWE-502 | 18 | 12 → 3 | 24 → 33 | 0 | 33.33% → 8.33% |

184 条候选中转移 57 条，Go SSRF 13 条、SQL 35 条、Python pickle 4 条、YAML 5 条。部分记录位于其他类别案例或 anchors 之外。三组正例没有匹配评分条件的原始证据被移走，原始检查回执保持一致。

**SSRF 的 FPR 未达到 20% 目标。** 仍计入 FP 的 10 例中，1 例只限制域名后缀，2 例在 DNS 预检后重新按 hostname 请求，2 例依赖环境配置，2 例拼接 Path 但无法证明 authority 边界，1 例只限制 scheme，2 例依赖签名或 JWT 的运行时授权。SQL 余下 1 例使用循环生成占位符和 strings.Builder。Python 余下 3 例中，2 例依赖缺少实现的 helper，另 1 例的分支仍可将请求值传给 sink。全部按原标签统计并保留告警。

## 复现

[专属测试](../../tests/unit/test_context_filter.py) 使用手写合成文本。运行下列命令会跳过未配置的两组冻结回放。

```sh
command -v uv
uv run --offline --frozen pytest -q tests/unit/test_context_filter.py
uv run --offline --frozen ruff check src/repoaudit/context_filter.py tests/unit/test_context_filter.py
MYPYPATH=src uv run --offline --frozen mypy src/repoaudit/context_filter.py tests/unit/test_context_filter.py
```

如有上述冻结材料，将 `REPOAUDIT_CONTEXT_DEVELOPMENT` 指向包含 raw 和 receipts 的归档根目录，将 `REPOAUDIT_CONTEXT_INPUTS` 指向包含 go 和 python 的输入根目录，再运行同一 pytest 命令。测试仅在内存中重新分类，不写回归档。
