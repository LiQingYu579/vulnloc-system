# 数据库迁移

Alembic 使用 `app.database.Base.metadata`，`alembic/env.py` 显式导入全部 ORM 模型。`DATABASE_URL` 优先来自环境；未配置时本地使用 `sqlite:///./vulnloc_dev.db`，Compose 使用带 `charset=utf8mb4` 的 `mysql+pymysql` 地址。

```powershell
cd backend
.\.venv\Scripts\python.exe -m alembic current
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic downgrade -1
```

新增模型变更后生成版本并人工审查：

```powershell
.\.venv\Scripts\python.exe -m alembic revision --autogenerate -m "describe change"
.\.venv\Scripts\python.exe -m alembic upgrade head
```

`0001_initial_schema.py` 覆盖当前 8 张业务表、外键、索引、唯一约束和分数检查约束，同时兼容 SQLite 与 MySQL。正式应用不调用 `Base.metadata.create_all()`；仅 pytest 临时库保留该方式以隔离测试。
