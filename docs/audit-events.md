# 操作审计记录

`audit_events` 记录有业务意义的写操作和验证/导出动作，不记录全部 GET。字段包括事件类型、动作、实体、状态、摘要、结构化上下文、request_id 和时间。项目删除后的记录使用 `project_id = NULL`，原项目 ID 保留在 `entity_id`。

上下文只保留数量、状态、耗时、任务类型等摘要；服务会丢弃源码、fd/fp 正文、密码、数据库 URL 和 traceback。审计落库异常会写应用日志，不应导致已完成的核心业务失败。

查询接口为 `GET /api/dashboard/recent-activities` 和 `GET /api/audit-events`，支持项目、事件类型和状态筛选。
