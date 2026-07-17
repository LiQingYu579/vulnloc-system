# Docker Compose 部署

## 阶段九迁移

阶段九不新增容器或环境变量。执行 `python -m alembic upgrade head` 会从 0001 升级到 0002 并保留 MySQL 数据。禁止通过 `down -v` 验收迁移。

阶段八采用三个容器：Nginx 提供 Vue 静态文件并代理 `/api`，FastAPI 执行业务与 Alembic 迁移，MySQL 8.4 持久化结构化数据。Semgrep 位于后端镜像的 `/opt/semgrep-venv`，不与 FastAPI Python 依赖混装，也不拆成独立服务。

```text
Browser :8080 -> Nginx -> /api -> FastAPI :8000 -> MySQL :3306
                                      |
                                      +-> /opt/semgrep-venv/bin/semgrep
```

首次启动：

```powershell
Copy-Item .env.docker.example .env.docker
# 修改四个密码相关值，DATABASE_URL 使用相同的 MYSQL_USER/MYSQL_PASSWORD
.\scripts\docker-up.ps1
.\scripts\docker-status.ps1
```

访问 `http://localhost:8080`。`mysql_data` 保存数据库，`vulnloc_storage` 保存上传及扫描运行文件。普通 `docker compose down` 不删除卷；只有明确执行 `docker compose down -v` 才删除数据。

镜像不包含本地 `.venv`、SQLite、storage、缓存、正式模型清单或 `.pt`。后端以非 root 用户运行；入口先执行 `alembic upgrade head`，成功后才 `exec uvicorn`。当前部署不包含 TLS、云发布、正式权限、备份恢复和高可用能力。
