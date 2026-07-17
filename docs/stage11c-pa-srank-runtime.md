# 阶段 11C：PA-SRank 正式接入

## 已实现架构

调用链为 `frontend -> backend (Python 3.12) -> pasrank-runtime (Python 3.8) -> PA-SRank MegaVul 1.0.0`。主后端只通过 HTTP 调用运行时，不导入冻结 pkl 或 `ranking_engine`。

`pasrank-runtime` 仅通过 Compose 内部网络的 8090 端口提供 `/health/live`、`/health/ready`、`/metadata` 和 `/rank`，不映射宿主机端口。启动时加载三个冻结向量器，并连续执行两次固定 Smoke Test；结果不确定或与期望输出不一致时 readiness 返回 503。

运行时不安装 PyTorch、不读取 `.pt`，不接收候选 label、CVE、side 或 kind，也不重新拟合向量器或搜索参数。应用代码不会写入 `/bundle`。

## 项目级 API

`POST /api/projects/{project_id}/rankings/pa-srank`

```json
{
  "reference_patch_pair_id": 1,
  "task_type": "vulnerability",
  "top_k": 20
}
```

`task_type` 支持 `vulnerability` 和 `patch`。后端过滤空代码和不兼容语言，以函数 ID 作为 `candidate_id` 调用运行时，保存最终排序分数、fd/fp 相似度、方向性差异、删除/新增片段证据，并记录 AuditEvent。分数是排序分数，不是漏洞概率。运行时不可用时统一返回 HTTP 503。

## 部署与验证

```powershell
docker compose --env-file .env.docker build pasrank-runtime backend frontend
docker compose --env-file .env.docker up -d
docker compose --env-file .env.docker ps
docker compose --env-file .env.docker exec -T pasrank-runtime pytest -q
docker compose --env-file .env.docker exec -T backend python -m pytest -q
```

数据库升级由 backend 入口执行 `alembic upgrade head`。迁移 `0003` 保留现有排序表，允许 PA-SRank 的非概率实数分数，并增加删除/新增片段证据列。不得使用 `down -v`。
