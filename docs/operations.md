# 运行与运维

## 阶段九验收入口

访问 `/dashboard`、项目报告页和 `/api/audit-events`。演示数据使用 `scripts/seed-demo.ps1` 通过 API 写入。CSV 使用 UTF-8 BOM；打印报告由浏览器另存为 PDF，服务端不安装 PDF 依赖。

本地开发：`scripts/dev-backend.ps1` 先升级 SQLite 再启动 FastAPI；`scripts/dev-frontend.ps1` 启动 Vite。`scripts/test-all.ps1` 执行 pip check、pytest、Alembic 空库升降级烟雾测试、`npm ci` 与生产构建。脚本均从自身路径解析仓库根目录，不修改 ExecutionPolicy。

容器操作：

```powershell
.\scripts\docker-up.ps1
.\scripts\docker-status.ps1
docker compose logs -f backend
docker compose logs -f frontend
.\scripts\docker-down.ps1
```

`GET /api/health/live` 不访问数据库；`GET /api/health/ready` 执行 `SELECT 1`，数据库异常返回 503；`GET /api/health` 保持兼容。响应包含 `X-Request-ID`，合法请求 ID 会透传，否则生成 UUID。请求日志包含 method、path、status_code、duration_ms 和 request_id；Docker 默认 JSON，本地默认 text。日志不得记录源码全文、fd/fp 全文、密码或受控资产绝对路径。

`.env.docker` 不提交到 Git。`docker-reset.ps1` 会要求输入 `RESET`，确认后删除数据库与上传卷，正式验收不得运行该脚本。默认模式可执行 Semgrep 与 SimpleRiskRanker；PA-SRank 仅在合法安装冻结资产并启用 Python 3.8 隔离 runtime 后可执行，不加载 `.pt`，状态不可用时不会生成假分数。
