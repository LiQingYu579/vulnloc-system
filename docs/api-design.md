# API 设计

## 阶段十接口

- `GET /api/projects/{id}/workflow-status`：返回步骤、当前步骤、流程完成比例和下一步操作。比例不是安全评分。
- `POST /api/demo/seed?run_semgrep=true&run_ranking=true`：幂等创建或返回 `VulnLoc Demo Project`，通过现有服务完成受控演示链路。

Demo API 不产生 PA-SRank 排名；Semgrep 失败会返回警告，项目可安全重试。

## 阶段九接口

- `GET /api/dashboard/summary`、`GET /api/dashboard/recent-activities`
- `GET /api/audit-events`
- `GET /api/projects/{id}/report`
- `GET /api/projects/{id}/report/export.json`
- `GET /api/projects/{id}/findings/export.csv`
- `GET /api/projects/{id}/report/print`

不存在的项目使用统一 404 错误结构。导出产生审计记录，普通读取不会为每个 GET 写数据库。

所有接口使用 `/api` 前缀。业务错误以 `{"detail":"错误说明"}` 返回，不暴露 Python 堆栈。

| 方法与路径 | 用途 | 成功状态 |
| --- | --- | --- |
| `GET /api/health` | 健康检查 | 200 |
| `POST /api/projects` | 创建项目 | 201 |
| `GET /api/projects` | 按创建时间、ID 倒序查询项目 | 200 |
| `GET /api/projects/{id}` | 查询项目详情 | 200 |
| `GET /api/projects/{id}/files` | 按相对路径查询源文件 | 200 |
| `POST /api/projects/{id}/upload` | 上传并替换项目源码 ZIP | 200 |
| `POST /api/projects/{id}/functions/extract` | 同步提取并替换函数索引 | 200 |
| `GET /api/projects/{id}/functions` | 分页查询项目函数 | 200 |
| `GET /api/functions/{id}` | 查询函数完整详情 | 200 |
| `POST /api/projects/{id}/scans/semgrep` | 创建并同步执行 Semgrep 扫描 | 200 |
| `GET /api/projects/{id}/scans` | 分页查询扫描历史 | 200 |
| `GET /api/scans/{id}` | 查询扫描任务摘要 | 200 |
| `GET /api/scans/{id}/findings` | 分页筛选静态证据 | 200 |
| `GET /api/findings/{id}` | 查询静态证据详情 | 200 |

## 请求与响应

创建项目使用 JSON：

```json
{"name":"demo-c","description":"C source demo"}
```

项目响应包含 `id`、`name`、`description`、`source_file_count`、`function_count`、`created_at`、`updated_at`；详情额外包含 `original_archive_name`。名称会去除首尾空白，空名称返回 422。

上传接口使用 `multipart/form-data`，字段名为 `file`。成功响应：

```json
{
  "project_id": 1,
  "archive_name": "source.zip",
  "source_file_count": 3,
  "warnings": []
}
```

源文件响应包含 `id`、`project_id`、`file_path`、`language`、`size_bytes`、`line_count`、`sha256`、`created_at`，不返回源码内容或服务端绝对路径。

## 函数提取与查询

提取接口没有请求体。成功响应示例：

```json
{
  "project_id": 1,
  "source_file_count": 3,
  "parsed_file_count": 3,
  "skipped_file_count": 0,
  "function_count": 12,
  "warning_count": 1,
  "warnings": ["legacy.c 含 1 个不完整语法节点，已保留可靠函数"],
  "duration_ms": 18
}
```

函数列表支持 `skip`（默认 0）、`limit`（默认 50，最大 200）、`keyword`、`language=C|C++` 和 `source_file_id`。响应为 `{total, items, skip, limit}`，列表项包含名称、限定名、签名、语言、文件路径、行号、行数、哈希和解析状态，不返回完整源码。

`GET /api/functions/{id}` 返回列表字段以及 `project_id`、`source_file_id`、返回类型、行列与 byte range、完整 `code` 和创建时间。项目或函数不存在返回 404；无源文件时提取返回 400；参数越界或语言值错误返回 422。

## 主要错误状态

- 404：项目不存在；
- 400：非 ZIP 扩展名、无效 ZIP、路径穿越、特殊成员、成员数/上传大小/解压总大小超限；
- 422：JSON 或 multipart 请求结构不合法；
- 500：持久化、源码包处理或解析器初始化发生未预期错误，响应仅提供稳定错误说明。

风险排序结果接口属于后续阶段，当前未开放。

## Semgrep 扫描与静态证据

扫描文件数取自 Semgrep JSON 的唯一 `paths.scanned` 相对路径。若数据库中有源码记录但磁盘源码已丢失，任务错误为“数据库中存在源码记录，但项目源码目录为空或已丢失”；若磁盘存在支持的 C/C++ 文件但 `paths.scanned` 为空，任务错误为“Semgrep 未选择任何目标文件，请检查项目根目录、忽略规则和文件扩展名”。前端将两类情况统一提示为未扫描到可分析源码，不显示成功状态。

扫描接口无请求体，任务经历 `pending → running → succeeded|failed`。成功摘要包含 Semgrep 版本、文件数、finding 数、函数映射数、warning 数和耗时。未安装/禁用 Semgrep 返回 503，已有 running 任务返回 409，无源码返回 400；失败任务仍可通过历史和详情查询。

findings 支持 `skip`、`limit`、`severity`、`rule_id`、`mapped_only`、`function_id` 和 `keyword`。详情返回裁剪代码、筛选后的 metadata、关联函数摘要和任务摘要，不返回原始 JSON 路径、stderr 或 traceback。

## Ranker 与风险排序 API

`GET /api/rankers` 返回 `ranker_type`、版本、展示名、可用状态和不可用原因。`simple-risk` 可用；`pa-srank` 动态读取 PipelineStatus，当前返回 `available=false` 和 Full 流水线未冻结原因，不得执行或产生占位分数。

`POST /api/projects/{project_id}/rankings/simple` 请求示例：

```json
{"scan_task_id": null, "top_k": 20, "use_static_scan": true}
```

`scan_task_id=null` 且启用静态扫描时自动选择最新 succeeded Semgrep 任务；`use_static_scan=false` 明确仅用代码特征。项目不存在返回 404，无函数、扫描不属于项目或扫描非 succeeded 返回 400，同项目已有 running 的 simple-risk 任务返回 409。响应包含任务摘要和 `top_results`。

`GET /api/projects/{project_id}/rankings` 支持 `skip`、`limit`、`ranker_type`、`status`；`GET /api/rankings/{id}` 返回任务摘要。`GET /api/rankings/{id}/results` 支持 `keyword`、`language`、`has_findings`、`min_score`、`source_file_id` 和分页。`GET /api/rank-results/{id}` 返回函数完整源码、四项子分数、最终风险分数、结构化 evidence 与任务摘要。字段名始终使用 `score`/“风险分数”，不使用 probability。

## 补丁对与 PA-SRank Pipeline API

`POST/GET /api/reference-pairs` 创建或筛选补丁对；详情、元数据更新和未引用删除分别使用 `GET/PUT/DELETE /api/reference-pairs/{id}`。列表不返回 fd/fp 完整代码。`POST /api/reference-pairs/import-json` 接受严格的 `items` 数组，限制记录数和代码总字符数，逐条返回成功或错误，不读取客户端文件路径。

`GET /api/pipelines/pa-srank/status` 是正式状态接口，返回生命周期、执行开关、协议版本、特征规划和不可用原因。`GET /api/models/pa-srank/status` 是兼容别名，并返回 `deprecated=true` 与 replacement。`POST /api/projects/{id}/rankings/pa-srank/validate` 只验证数据库候选、补丁对、语言和输入协议；流水线不可用不会被表述为输入失败。执行接口当前返回 503，不创建 RankingTask/RankResult，也不回退 SimpleRiskRanker。
