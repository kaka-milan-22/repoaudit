# Rule Engine 位置、预算与回归

v0.2.11 的 `analysis.analyze` 对一个文件中的每条通用规则只保留首个位置。旧版使用合法的缓存 offset 时甚至会改变所保留的位置。对三行 `eval` 的合成文本，把缓存改为第三行的有效 offset，冷启动只返回第 1 行，热启动只返回第 3 行。v0.3.0 在两种状态下都返回第 1、2、3 行。

## 位置语义

每条适用的 YAML 规则按源码顺序枚举非重叠匹配。每个位置保留独立的 Evidence，`line` 和 `column` 从 1 开始，列按 Unicode code point 计数。`digest` 仍然是原始行去掉行尾 CR/LF 后的 UTF-8 SHA256。相同行可以共享摘要。区分位置使用 Finding fingerprint。SARIF 同时保留 `repoaudit/v1` 和可区分位置的 `repoaudit/v2`。旧 JSON 缺少列号时读取为 null。通用规则写入 `changes` 的字符串末尾新增 `line:column`，跨版本 diff 可能产生格式差异。

同一行出现多次 `atob` 时，每处单独判断直接 consumer，每个文件在该步骤仅解析一次。Go 文件在 256 KiB 以内时，`RA-PERSIST` 会过滤所有 package 和 import 声明中的候选。超过此上限仍有 lexical match 误报风险。`RA-LIFECYCLE` 按有效的顶层 `scripts` 对象定位字符串 hook，重复 JSON 键以后者为准。`RA-ACTION` 仅对 workflow 路径生效。通用 lexical match 可能命中注释、样例和普通操作，仍需结合上下文。

## 预算和缓存

| 限制 | 默认值 | 超限处理 |
| --- | ---: | --- |
| 每条规则每个文件 | 256 | 保留该规则最早的匹配，继续其他规则 |
| 每个文件 | 1,024 | 文件级标记和非 INFO 通用规则优先，之后按 YAML 顺序接纳 INFO |
| 每次扫描 | 32,768 | 文件按路径排序，达到上限后继续计数，后续位置可能不保留 Evidence |
| `metadata.rule_truncations` 明细 | 4,096 | `metadata.rule_match_limits.omitted_detail_rows` 记录省略的明细行数 |

上述限制适用于通用规则及 `RA-RUSTBUILD`、`RA-LOCK`，结构化规则、IR 和外部 Scanner 各自独立。超过限制后，`rules` Check 标记 FAILED 和 RULE_MATCH_LIMIT，已保留的 Finding 继续可见。`metadata.rule_match_limits` 给出完整接纳和省略数。明细按文件与规则列出原因、数量和首个被省略匹配的 `first_omitted_offset`，它是从 0 开始的文件内 Unicode code point 偏移量。即使明细超限，每个受影响文件在 `metadata.static_rule_files` 中仍标为 BUDGET_EXHAUSTED，附带省略数量。只有完成全部通用规则的文件计入 `inventory.rule_files`。

SQLite 缓存只保存可复核的位置索引。规则版本摘要覆盖 YAML、匹配逻辑、decoder 及相关结构化规则。每次审计都重新枚举源码匹配，只有缓存位置集合完全一致、顺序正确时才复用缓存顺序。缺失、不完整、乱序或无效记录会重建。单次读入限制为 4 MiB 编码数据、32,768 个位置和 30,000 个文件。缓存不提供跳过规则扫描的捷径。

## 资源对照

基线为 `a9a5dbffd3fdff0d6deb81f5016232e2b6e7f495`，候选使用同一份 YAML。两版的 RULE_VERSION 分别为 `7bdcd967093cd21c94c8394af7c59cdcfbd9502901a2d61b5d696a62147dbb9a` 和 `e5d3ad8161029c84201896092ebf71cdbdbf6dcc72ea94e32a67ef15cab638a2`。macOS arm64，Python 3.13.11，按表中顺序，每个版本使用独立进程。仅测 `analyze(snapshot, "quick")`，关闭缓存、网络、AI 和外部 Scanner。时间取 5 轮中位数，RSS 是进程截至该行的历史峰值，包含 Python 和解析器。单机结果会受负载影响。

| 合成输入 | 位置真值 | 保留位置，旧 → 新 | 新版明确省略 | Wall ms，旧 → 新 | Peak RSS MiB，旧 → 新 |
| --- | ---: | ---: | ---: | ---: | ---: |
| dense.py，1 MiB 单行 | 131,072 | 1 → 256 | 130,816 | 133.86 → 152.42 | 42.78 → 45.31 |
| sparse.py，1 MiB 分散在 128 行 | 128 | 1 → 128 | 0 | 154.63 → 166.53 | 43.67 → 45.36 |
| decode.js，210,000 bytes | 10,000 | 1 → 256 | 9,744 | 57.22 → 60.20 | 62.27 → 63.42 |

完整枚举与生成多份 Evidence 增加了运行时间。密集输入保留比例仍低，报告必须检查预算缺口。这组测试用于评估位置保留与成本，不估计真实漏洞检出率。`tests/unit/test_rule_v030.py` 对单行重复哈希、分散位置重复扫描前缀、decoder 重复解析设置确定性检查，避免 CI 依赖单机时间阈值。

在两个可信 checkout 中分别运行以下代码。所有测试字符串只作为文本输入。

```sh
uv run --locked - <<'PY'
import hashlib, platform, resource, statistics, sys, time
from repoaudit.acquisition import Snapshot
from repoaudit.analysis import RULE_VERSION, analyze

print(sys.version.split()[0], platform.system(), platform.machine(), RULE_VERSION)
for name, source in [
    ("dense.py", "eval(1);" * 131072),
    ("sparse.py", ("a" * 8183 + " eval(1)\n") * 128),
    ("decode.js", "JSON.parse(atob(x));\n" * 10000),
]:
    s = Snapshot("synthetic", files={name: source})
    elapsed = []
    for _ in range(5):
        start = time.perf_counter()
        r = analyze(s, "quick")
        elapsed.append((time.perf_counter() - start) * 1000)
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(name, hashlib.sha256(source.encode()).hexdigest()[:12],
          len(r.findings), r.metadata.get("rule_match_limits", {}).get("omitted_matches"),
          round(statistics.median(elapsed), 2),
          round(rss / (2**20 if sys.platform == "darwin" else 1024), 2))
PY
```
