# 离线 Semgrep Rule Management

Policy `2026.12.21.2` 保留 v0.2.11 的 Python `dynamic-evaluation`，另选入 28 条上游规则。29 条规则在 5 种语言上形成 41 个 rule × language 组合。每个组合都有一对合成正负样本。[初测](semgrep-benchmark-initial.json) 的 10 个语义边界样本有 4 FP、3 FN。校准 4 条规则后，[复测](semgrep-benchmark.json) 的 82 个直接样本和同一组 10 个边界样本均符合预期。这些样本已用于 development，无法据此估计真实项目的准确率。

## 使用与兼容性

[Policy loader](../../src/repoaudit/semgrep_policy.py) 仅从安装包读取 [manifest](../../src/repoaudit/semgrep/manifest.json)、[rules.yaml](../../src/repoaudit/semgrep/rules.yaml) 和 LICENSE。每次 staging 都先核验代码中固定的 manifest SHA256，再按 manifest 核验各 LICENSE 和 YAML 原始字节。缺失或损坏时返回 `INVALID_POLICY`，不会回退到单条规则、目标目录或在线 Registry。Docker 只读挂载独立的 `/policy`。目标提供的 ignore 文件、scanner config 和二进制无法替代它。[Projection 与文件覆盖语义](projection.md)

| 对象 | SHA256 |
| --- | --- |
| v0.2.11 Python 单规则字节 | `880e1f59165fae050272f83204e03657cb3041948881798e542f788d5841d4e4` |
| 2026.12.21.1 初测 rules.yaml | `33495d6fac65ae27d13072e5df5adace90ccc6fd948bce06f156f2c832421a38` |
| 2026.12.21.2 rules.yaml | `186d85e2efeac6246c810d803ae5749674d765c2259de7e6d7344aeb0f755364` |
| 2026.12.21.2 manifest.json | `459bc245b7b5d6092795eb0df7c7399221ac9d6eea76d1622987262a45ed5618` |
| Semgrep 1.189.0 [image pin](../../src/repoaudit/scanner-lock.json) | `2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40` |

最终 CLI JSON 在 `metadata.rule_set_provenance.semgrep` 记录 policy 版本、两个 SHA256、测试过的 Semgrep 版本、语言、风险标签、来源和授权文件。`metadata.semgrep_policy` 仅见于 [scanners()](../../src/repoaudit/scanners.py) 返回的中间态。[Orchestrator](../../src/repoaudit/orchestrator.py) 在生成报告前将其移到上述最终路径。只有成功暂存并核验 policy 后才有这条记录。实际 image 与执行状态见 Semgrep Check，`metadata.scanner_attempts.semgrep.policy_sha256` 对应挂载字节。

单个 Finding 从 ID 去掉 `semgrep/` 和可选的 `policy.` 后可直接查 manifest。只接受已登记的完整 ID 和固定目录前缀，额外前缀或未知 ID 触发 adapter failure。旧 ID `semgrep/policy.dynamic-evaluation` 保留。新增 Finding 使用本地类别、建议与优先级，保留适用的 CWE。上游 ERROR 也只作为静态 review 信号，单条命中不会标记 verified。

本次实际测试范围为 Semgrep CE 1.189.0、Linux arm64 和 catalog entrypoint。自定义 image 或 Linux ELF override 仍需支持现有 CLI、引擎规则语法和 JSON 协议。报告中的 `tested_semgrep` 不代表实测过任意 override。其他架构、旧引擎、跨文件推理和生产数据没有在这里做验证。

## 上游与版权

| 来源与固定 commit | 文件范围 | 分发记录 |
| --- | --- | --- |
| [RepoAudit a9a5dbf](https://github.com/kaka-milan-22/repoaudit/blob/a9a5dbffd3fdff0d6deb81f5016232e2b6e7f495/src/repoaudit/scanners.py) | 1 条内嵌 Python 规则，原件 SHA256 针对整个 scanners.py | [MIT](../../src/repoaudit/semgrep/LICENSE.repoaudit) |
| [Stelnyx SecGate 8393143](https://github.com/Stelnyx/secgate/blob/83931436af6d70bb381f29763b83d0af432917af/docs/rules/PROVENANCE.md) | 8 条 Python、12 条 JS/TS，逐条核对 metadata.license | [MIT](../../src/repoaudit/semgrep/LICENSE.secgate) |
| [GitLab sast-rules 33f1b38](https://gitlab.com/gitlab-org/security-products/sast-rules/-/tree/33f1b38cd66c74655cf5b12fc0e3dec303804fb9/go) | 6 条 Go，其中 TLS version 标明 GitLab MIT，其余 5 条文件头标明 gosec Apache-2.0 | [GitLab LICENSE](../../src/repoaudit/semgrep/LICENSE.gitlab) |
| [gosec 69fbb8c](https://github.com/securego/gosec/blob/69fbb8caa186ff4bf9b96fe4c9f580aef2bffa5e/LICENSE.txt) | 提供 Apache-2.0 文本。匹配规则的直接来源为上行 GitLab snapshot | [Apache-2.0](../../src/repoaudit/semgrep/LICENSE.gosec) |
| [Apiiro f2cb7e0](https://github.com/apiiro/malicious-code-ruleset/tree/f2cb7e0e7a3849248593bc46c64d6670269c3d94) | 2 条 Rust | [MIT](../../src/repoaudit/semgrep/LICENSE.apiiro) |

仅选取 manifest 列出的文件。完整 commit、相对路径、原文件 SHA256、源 ID、本地 ID、逐条 SPDX 和 LICENSE 文件来源均在 manifest 内。原件经固定 commit 下载，GitHub 及 GitLab rule blob ID 与 commit tree 核对，LICENSE 独立计算 SHA256。以上核验将字节绑定到审阅的 snapshot，未验证作者签名或可复现构建。

分发版将匹配子句重新序列化到一个 YAML，保留 GitLab 的版权和来源注释。删除上游 metadata，在 manifest 记录适用的 CWE，并将第三方 message 改为简短的本地风险标签加 review。Apiiro 的 Rust 文件原 ID 为 `ruby-dynamic-execution-system`，改为 `rust-dynamic-execution-system`。25 条规则保留原匹配逻辑。其余 4 条在 manifest 逐条声明 `local_change`，保留来源 ID、语言和 Semgrep severity。原件核验通过 [校准前的 4 条规则](../../tests/fixtures/semgrep/pre-calibration.yaml) 对照这部分的上游匹配逻辑。未导入上游脚本、目标代码、测试集或在线规则包。

## 检测范围

下表按审核问题归组。Python 9 条、JS 和 TS 共用 12 条、Go 6 条、Rust 2 条。具体子类使用 manifest 的 `risk`，不能从某种语言出现过一条命中推断其他类别有覆盖。

| 审核问题 | 直接支持 | 边界 |
| --- | --- | --- |
| Dynamic Evaluation | Python eval、JS/TS 非字面量 eval 或 Function | 旧 Python 规则也匹配常量表达式，无法证明用户输入可控 |
| Command Injection | Python shell=True 与部分 os 调用、JS/TS exec 拼接和 shell 选项、Go 动态 executable | 部分规则只观察命令构造，未证明进程执行或参数被解释 |
| Unsafe Deserialization | Python pickle 与部分 yaml.load 形式 | 未验证输入可信性、PyYAML 版本或对象构造行为 |
| SQL Injection | Python execute、JS/TS query 和 execute、Go 特定字符串构造到 query 的 taint | 拼接固定关键字可能误报，跨函数包装可能漏报 |
| Path Traversal | Python、JS/TS request 到 path join，Go archive 到 filepath.Join | 未验证实际文件 I/O、symlink、授权根目录和最终解析结果 |
| XSS | JS/TS 动态 innerHTML | 未建立 browser source、sanitizer、可达性或上下文安全性 |
| SSRF | JS/TS 参数的部分 request 字段到 fetch 和 axios URL，Go 部分 request 或环境输入到网络 API | 未确认请求可达、DNS、redirect 或 egress policy |
| TLS、SSH 与 password hashing | Python、JS/TS 关闭 TLS 校验和部分 password hash，Go TLS 版本和 SSH host key callback | 未验证运行时配置、所有调用点或最终 password storage |
| Access Control 与信息暴露 | JS/TS JWT decode 后的 claim 读取、CORS 配置、NEXT_PUBLIC 名称线索 | 不证明认证绕过、缺少授权、实际 secret 或敏感数据外发 |
| Supply Chain 与可疑命名 | Rust 的 Cargo run 构造和特定 identifier 形态 | 不解析 Cargo manifest，不确认启动、malware、backdoor 或 persistence。未执行的 command builder 和 generated code 也可能命中 |

Credential Theft、Data Exfiltration、Backdoor、Persistence 和 Known Vulnerability 均无直接判定规则。公开变量名、动态调用与可疑命名最多提供待核查线索。Secret 检测、dependency advisory、静态数据流与其他 scanner 保留各自独立的责任范围。

## Ground truth 与成本

[直接案例](../../tests/fixtures/semgrep/cases.json) 和 [边界案例](../../tests/fixtures/semgrep/boundaries.json) 是人工编写的纯文本，未使用上游测试。每对样本给定扩展名、rule ID 和预期起始行。直接案例测试语法支持，边界案例另按上下文定义待审核行为。正负标签均在运行前确定。每个样本独立成文件，JS/TS 相同文本分别以两种扩展名提交。额外的 TS 边界样本包含类型注解。没有执行样本、装载上游模块、联网、更新数据库或调用 AI。

计分键是文件、归一化 rule ID 和起始行，错误行或其他规则不会补足预期命中。额外结果单列 `unexpected`，本次为空。只有 `paths.scanned` 中的文件进入混淆矩阵。缺失引擎、版本不匹配、parser error、规则数或覆盖数异常以及重复结果不稳定都会阻止输出成功报告。

| 样本组 | Policy | TP | FP | TN | FN | 未扫描正例 | 未扫描负例 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 直接语法 82 | v0.2.11 | 1 | 0 | 9 | 8 | 32 | 32 |
| 直接语法 82 | 初测与校准后各自 | 41 | 0 | 41 | 0 | 0 | 0 |
| 语义边界 10 | v0.2.11 | 0 | 0 | 1 | 1 | 4 | 4 |
| 语义边界 10 | 2026.12.21.1 初测 | 2 | 4 | 1 | 3 | 0 | 0 |
| 语义边界 10 | 2026.12.21.2 校准后 | 5 | 0 | 5 | 0 | 0 | 0 |

### Development 校准

初测和复测的两个 fixture SHA256 一致。Go 动态 executable 和二选一常量判断在两次都符合预期，保留原规则。其余 4 条由单纯语法匹配调整为函数内 taint 分析。规则不读取 fixture 名、样本序号或预期标签。

| 规则 | 初测偏差 | 改动与剩余边界 |
| --- | --- | --- |
| JS/TS SSRF | 任意对象属性触发，变量转存漏报 | 跟踪函数参数上选定的 request 字段到 fetch / axios 的 URL，排除固定 origin 后的路径拼接。自定义字段和封装会漏报，配置参数带同名字段仍可能误报。 |
| Python SQL | 只看 execute 内的拼接，漏掉预先生成的 SQL，将有限关键字选择报为危险 | 跟踪参数和部分常见输入到 execute / executemany 的 SQL 参数，排除两个字面量间的选择。无法推断所有调用者是否可信或所有动态 SQL 是否经过校验。 |
| Rust Cargo | 任意同名 builder 都可触发，只识别 arg | 限制来源为 std 或 Tokio 的 Cargo command builder，识别 arg 和部分 args 集合写法。动态命令名、跨函数 builder 和其他参数顺序可能漏报。 |
| JS/TS JWT | 单纯格式化已解码对象也触发 | 检查解码结果是否进入属性或索引读取，未知函数不传播。显示单项 claim 仍可能误报，经包装的授权判断可能漏报。 |

[额外变体](../../tests/fixtures/semgrep/variants.json) 有 15 对正负样本。正式 adapter 回归一次提交原 92 个样本和这 30 个变体，检查完整的文件、规则、起始行和摘要。122 个文件均被扫描，61 个预期命中，无额外结果。变体同属 development，不加入下面固定输入的成本比较。

同一台 macOS arm64 主机，OrbStack Linux arm64，固定 digest，单 CPU、1 GiB、64 PIDs、128 MiB tmpfs、非 root、read-only、`--network=none`、`--pull=never`。每轮都提交相同的 92 个文件。两组使用相同的 scanner 参数，额外加 `--time`。各运行 5 次，逐轮交替先后次序，包含首次运行，取中位数。仅替换 policy，未在这里对比完整旧版 CLI、projection 或 AI。旧版 checkout 的 scanner-lock、scanners.py 摘要和 policy 字面量均已核对。

| 指标 | v0.2.11 | v0.3.0 |
| --- | ---: | ---: |
| active rules | 1 | 29 |
| 实际扫描文件 | 20 | 92 |
| 实际扫描 bytes | 1,551 | 6,852 |
| Docker CLI wall seconds | 1.1230 | 1.1987 |
| Semgrep core seconds | 0.1917 | 0.2674 |
| Semgrep max_memory_bytes 换算 MiB | 85.54 | 101.91 |
| profiling JSON bytes | 4,950 | 57,442 |

本表对应校准后复测。本机 wall 中位数增加 75.7 ms，约 6.7%。初测两组分别为 1.2854 s 和 1.4130 s，跨轮次负载不同，不能把两次观测之差归因于校准。wall 包含容器启动与退出，不含创建样本、Python 载入 policy 和生成报告。内存来自引擎自报值。profiling JSON 包含额外 timing 数组，不能直接当作常规扫描的输出体积。新增语言使实际扫描 bytes 同时上升，耗时差异不能全部归因于单条规则开销。小样本结果受缓存和系统负载影响。

## 离线复现与更新

在可信 checkout 中，依赖和 catalog image 已准备后运行。只要有镜像即可直接运行 benchmark，默认使用 [旧版精确字节](../../tests/fixtures/semgrep/v0211.yaml)。提供 `--baseline` 可额外验证旧版 checkout。测试中的 `REPOAUDIT_INTEGRATION_STATE` 仅作为启用 Semgrep 实测的标记。

```sh
uv run --offline --frozen pytest -q tests/unit/test_semgrep_policy.py
REPOAUDIT_INTEGRATION_STATE=1 uv run --offline --frozen pytest -q tests/unit/test_semgrep_policy.py -k catalog_adapter
uv run --offline --frozen tools/semgrep_benchmark.py --runs 5
uv run --offline --frozen tools/semgrep_benchmark.py --runs 5 --baseline /path/to/a9a5dbf
```

更新前先在独立准备阶段从各来源的完整 commit 取得选定原件，按 `<root>/<source>/<path>` 存放。例如 `<root>/secgate/rules/js/security/exec-concat.yaml`、`<root>/gosec/LICENSE.txt` 和 `<root>/repoaudit/src/repoaudit/scanners.py`。只需 manifest 中的规则文件、历史 scanners.py 和 LICENSE。以下检查使用本地字节并验证各条匹配语义。

```sh
REPOAUDIT_SEMGREP_SOURCES=/path/to/originals uv run --offline --frozen pytest -q tests/unit/test_semgrep_policy.py -k reproduce_pinned
```

逐文件复核授权、版权、来源和匹配范围后，再同步更新本地 YAML、风险映射、manifest、单独版本号及 loader 的 manifest pin。新增规则必须补齐每种声明语言的正负样本。重新核验原件、adapter、边界案例和 benchmark 后更新记录。打包后验证 wheel 内同样能调用 `policy_bytes()` 与 `provenance()`。升级引擎还要复核 image pin、CLI 参数、ID 前缀、路径、坐标与错误协议。回滚时使用同一发行版内配套的 loader、manifest、规则和授权文本。
