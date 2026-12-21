# Trivy DB 刷新与离线复核

2026-12-21 在 macOS arm64、OrbStack 上分别准备两份真实数据库。两次使用相同的 Trivy 0.77.0，镜像来自 [scanner-lock.json](../../../src/repoaudit/scanner-lock.json)，固定为 `ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36`。镜像内 `--version` 实测为 0.77.0。下表时间均为 UTC，精确值保存在原始 metadata.json。

| 项目 | 刷新后的快照 | 历史锁定快照 |
| --- | --- | --- |
| DB schema | 2 | 2 |
| UpdatedAt | 2026-12-21 01:14:49 | 2026-12-11 07:12:25 |
| NextUpdate | 2026-12-22 01:14:49 | 2026-12-12 07:12:25 |
| DownloadedAt | 2026-12-21 04:14:55 | 2026-12-21 04:12:09 |
| OCI manifest SHA256 | `01ba38d46cbdb4e844d30434bb205be2028be860ebe064e3c2130b3fbbd3cc69` | `a6d903fc4767c9032bae019c0486efd238f8c3eeec1a0cf9319e20048159c43a` |
| 解压后 trivy.db SHA256 | `efc039f82d14cd460d9c771c36f2b502794ff0be744d2827dc66c0e0d2859fd7` | `432099b4d195ac132386e795b2acacece2e47a31019bdc32c72c7674192464d7` |

## 显式准备和缓存

在可信 checkout 中运行，使用已经准备好的 digest-pinned 镜像。为 `REPOAUDIT_HOME` 指定用户所有、权限 0700 的独立绝对路径，目录必须与待检查的源码分离。需要历史对照时在另一份空白 state 中运行原有的 `uv run --frozen tools/prepare_scanners.py --trivy`。不要覆盖或混用两份 state。

```sh
command -v uv
command -v docker
uv run --frozen python -m repoaudit.trivy_refresh --refresh
uv run --offline --frozen python -m repoaudit.trivy_refresh --check
```

[更新模块](../../../src/repoaudit/trivy_refresh.py) 不接受任何扫描目标。在线步骤从 [Aqua Security 发布的 Trivy DB](https://github.com/aquasecurity/trivy-db#download-the-vulnerability-database) 解析 schema tag `ghcr.io/aquasecurity/trivy-db:2`，通过 HTTPS 获取仅用于匿名 pull 的临时授权。逐字节计算 manifest SHA256，要求与 Docker-Content-Digest 一致，限制 OCI media type、层数、大小和摘要格式。以已核验的 digest 调用 [Trivy 的数据库下载模式](https://trivy.dev/docs/latest/configuration/db/)。固定本地 Docker socket、空白 client config、非 root、只读容器根、资源上限和 `--pull=never`，只挂载一次性缓存。未验证发布者签名。更新依赖官方 registry、固定的 downloader、受信任的 CI 缓存与用户私有 state。

`--resolve` 只输出已核验的 64 位 manifest digest。`--refresh --expected "$digest"` 会再次解析并要求一致，防止解析与刷新之间 tag 改变。单写者使用文件锁。快照位于 `databases/trivy-v2/<digest>/`，保存原始 manifest、两个数据库文件和 snapshot.json。缓存命中时重新核对 OCI manifest、metadata、数据库内容、镜像身份以及更新窗口。新下载在临时目录校验后再发布，最后原子替换 current.json。旧快照继续保留。缓存损坏、更新时间无效或刷新失败会返回非零状态，不发布不合格的候选。只从受信任的存储恢复缓存，不能将同一来源提供的文件和自报摘要当作独立签名。

`--check` 全程离线，核验当前快照及最后一次刷新状态，成功返回 0。失败返回 1，即使上一次成功快照仍可读取。数据库窗口用 `UpdatedAt <= 审计时间 < NextUpdate` 判定。下载时间不会延长有效期。在线刷新与离线复现应分开排程。

## 四种实测状态

只使用手工构造的单行 requirements.txt，内容为 `requests==2.32.3` 加 LF，SHA256 为 `4b8183101fd19f071771805a42a31fbb234a7961921fdb8b783a279755a1b5d5`。没有安装依赖或运行目标。使用相同的 Trivy fs 参数、只读挂载、`--network=none`、`--skip-db-update`、`--skip-java-db-update` 和 `--offline-scan`。两个 advisory 只是这份输入与快照对应的原始记录数，不能推断整体检测质量。

| 条件 | 离线检查结果 | 实际 Trivy 行为 |
| --- | --- | --- |
| 有效 | 0，WITHIN_UPDATE_WINDOW | 退出 0，2 条记录 |
| 已过期 | 1，UPDATE_OVERDUE | 历史快照仍可离线复现，退出 0，2 条记录 |
| 缺库 | 1，DATABASE_MISSING | 缺库预检阻止执行，不能报告零发现 |
| 刷新失败 | 1，REFRESH_FAILED | 上次有效快照保持原 digest，退出 0，2 条记录 |

刷新失败通过在隔离副本内明确要求旧 manifest digest 触发。实际 registry 返回新 digest，刷新进程以 RESOLUTION_FAILED 退出 1。保留的快照在复核时仍处于发布者更新窗口。该情景没有更改 metadata 或模拟系统时钟。原 state 二次刷新和另一独立 state 只恢复 digest 目录后再刷新均为 CACHE_HIT。当前实现检测到校验不一致时拒绝复用，不会静默回退到另一份数据库。

### 报告判读

四种情景分别用独立 state 的副本运行 `repoaudit scan <fixture> --offline --no-ai --format json`。只配置 catalog 中的 Trivy 镜像。下表来自完整 CLI JSON 和同一 adapter 的 preflight，四份报告中 scanner_attempts 都只有 Trivy。用例只含一个依赖清单，单个 scanner 的执行成功不代表整体覆盖完整。

| 条件 | doctor | 原始 Check | analysis_status | freshness | scan_outcome |
| --- | --- | --- | --- | --- | --- |
| 有效 | AVAILABLE | FINDINGS | FINDINGS | WITHIN_UPDATE_WINDOW | INCOMPLETE |
| 过期 | AVAILABLE，DATABASE_UPDATE_OVERDUE | FINDINGS | DATABASE_STALE | UPDATE_OVERDUE | INCOMPLETE |
| 缺库 | DATABASE_MISSING | FAILED，DATABASE_UNAVAILABLE | SCAN_FAILED | UNKNOWN | ERROR |
| 刷新失败，上次快照仍有效 | AVAILABLE，DATABASE_REFRESH_FAILED | FINDINGS | PARTIAL_ANALYSIS | WITHIN_UPDATE_WINDOW | INCOMPLETE |

扫描时不触发更新。官方镜像只读取一次选择记录，按该记录验证目录及文件摘要，再只读挂载对应数据库。若没有选择记录，沿用 catalog 旧目录以支持历史配对。已选择的快照损坏或缺失时失败，不改用其他快照。实际 artifact、更新时间和到期时间写入 `metadata.trivy_database`，每条 advisory 的 `provenance.database_snapshot` 同步保留实际快照。此次真实 CLI 复核中三份可执行报告各有两条记录，引用的 digest 均与挂载快照一致。

`metadata.scanner_coverage.trivy.analysis_status` 区分原始命中和分析缺口。过期场景保留历史命中，`assessment.audit_completeness` 标记 INCOMPLETE。刷新失败时，`metadata.trivy_refresh` 保留失败原因，`metadata.coverage_gaps` 增加 DATABASE_REFRESH_FAILED。刷新结果与数据库有效期分别记录在 `metadata.database_freshness.trivy.refresh_status` 和 `status`。可读取的上次快照不代表本轮刷新成功。默认 CLI 写出报告时四次均退出 0，自动化必须检查 JSON 与 `--check` 的返回值。

## CI 与复核范围

[CI](../../../.github/workflows/ci.yml) 在 Linux 的 main push 上使用 [固定版本的 actions/cache](https://github.com/actions/cache/tree/55cc8345863c7cc4c66a329aec7e433d2d1c52a9)。key 包含操作系统、scanner lock 与 updater 的内容哈希、实测 manifest digest。只缓存该 digest 的目录，未缓存配置、令牌、当前指针或历史扫描结果。无需缓存命中即可刷新。刷新失败、过期或验证失败均阻止通过。离线检查在运行扫描前后各执行一次，CI 还核对扫描 JSON 中实际使用的 artifact 与 freshness。工作流已做本地结构验证，未在 GitHub hosted runner 上执行。

`uv run --offline --frozen pytest -q tests/unit/test_trivy_refresh.py` 使用合成单测数据，隔离网络并覆盖 manifest 不匹配、缓存完整性、指针异常、失败回退、超期和缺库。真实四场景另行执行，历史 catalog 和用户已有的数据库均未修改。
