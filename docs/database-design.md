# 数据库设计

## 阶段九审计表

迁移 `0002_add_audit_events.py` 追加 `audit_events`。`project_id`、`event_type`、`created_at` 建索引；项目外键使用 `ON DELETE SET NULL`，兼容 SQLite 与 MySQL 并保留删除历史。`context_json` 不存源码、补丁正文、密钥或 traceback。

本地开发默认使用 SQLite，Docker Compose 使用 MySQL。应用启动时通过 SQLAlchemy `create_all` 初始化；当前 MVP 未引入正式迁移工具。

## Project

`projects` 保存 `id`、`name`、`description`、`original_archive_name`、`storage_path`、`source_file_count`、`function_count`、`created_at`、`updated_at`。API 不返回内部 `storage_path`。成功提取后 `function_count` 与实际函数记录数一致。

## SourceFile

`source_files` 保存 `id`、`project_id`、`file_path`、`language`、`size_bytes`、`line_count`、`sha256`、`content`、`created_at`、`updated_at`。

- `project_id` 外键关联 `projects.id`，删除项目时级联删除源文件；
- `file_path` 是相对于项目 `source` 根目录的 POSIX 风格路径；
- `(project_id, file_path)` 具有唯一约束，防止同一项目重复索引相同文件；
- `language` 取 `C`、`C++` 或 `Header`；
- 超过内容入库上限的文件仍保存元数据，`content` 可为空。

## Function

`functions` 保存 `id`、`project_id`、`source_file_id`、`name`、`qualified_name`、`signature`、`return_type`、`language`、起止行列、起止 byte offset、`line_count`、完整 `code`、`code_sha256`、`parse_status`、创建和更新时间。

- `project_id`、`source_file_id` 分别关联项目和源文件，删除上游数据时级联清理函数；
- `(source_file_id, start_byte, end_byte)` 唯一，定义同一源码位置的稳定函数身份；
- `source_file_id/start_line/end_line` 支持文件位置查询；
- `project_id/name`、`project_id/qualified_name` 支持项目内搜索；
- `code_sha256` 为规范化换行后的函数源码摘要，用于变化识别而不是漏洞判断。

`rank_results` 仍是后续阶段边界，本阶段不写入排序数据。

## ScanTask 与 StaticFinding

`scan_tasks` 保存项目、类型、状态、规则来源、Semgrep 版本、起止时间、耗时、扫描文件数、finding 数、函数映射数、warning 数、安全错误信息和内部原始结果路径。`static_findings` 保存任务/项目关联、可空的源文件和函数关联、规则、消息、级别、类别、置信度、CWE、相对路径、行列、代码片段、fingerprint 和筛选 metadata。

同一扫描任务内 `(scan_task_id, finding_fingerprint)` 唯一；任务与项目、finding 与任务采用级联删除。源文件或函数变化时 finding 仍保留为文件级历史证据，并将关联置空。
## 风险排序任务与结果

`ranking_tasks` 保存每次独立执行：所属项目、可空的成功 Semgrep 任务、ranker 类型和版本、状态、Top-K、候选/结果/warning 数量、warning 与权重 JSON、起止时间、耗时和简洁错误。状态为 `pending → running → succeeded|failed`；失败任务不会删除以前成功任务。

`rank_results` 为项目全部候选函数保存排名、六位小数风险分数、四项子分数、finding/API 数和结构化 evidence。`ranking_task_id + function_id`、`ranking_task_id + rank` 分别唯一，分数受 `[0,1]` 检查约束，并按项目、任务、函数建立索引。删除 Function 或 RankingTask 时结果级联清理；删除关联 ScanTask 时 RankingTask 的 `scan_task_id` 置空。

关系为：Project 一对多 RankingTask；ScanTask 一对多可选 RankingTask；RankingTask 一对多 RankResult；Function 一对多 RankResult。MVP 不引入 Alembic，开发库结构变化后通过重建本地数据库初始化，不宣称支持正式迁移。

`reference_patch_pairs` 保存 fd/fp 完整代码、函数名、语言、来源及三类 SHA-256。`pair_sha256` 唯一。RankingTask 可选关联补丁对，并预留 task type、输入协议、模型名称/版本和 bundle 哈希；RankResult 预留 similarity_fd、similarity_fp、directional_margin、model_score，SimpleRiskRanker 记录中保持为空。被 RankingTask 引用的补丁对采用 RESTRICT 和 API 409 保护。
# 阶段七持久化边界

PA-SRank Full 流水线未冻结时，执行请求在持久化之前返回 503，因此不新增 `ranking_tasks`，也不产生 `rank_results`。Dry-run 验证是只读操作。现有 `ReferencePatchPair` 及其与历史任务的引用保护保持不变；阶段七不新增模型、流水线资产或特征表。
