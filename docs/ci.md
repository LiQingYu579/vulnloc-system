# GitHub Actions CI

`.github/workflows/ci.yml` 在 push 和 pull request 运行三个独立任务：

- 后端：Python 3.12、安装正式 FastAPI 依赖、pip check、pytest、临时 SQLite `alembic upgrade head`；不安装 Semgrep CLI 的集成测试按能力检测跳过。
- 前端：Node 24、`npm ci`、`npm run build`。项目当前没有 lint 命令，因此 CI 不虚构 lint 步骤。
- Docker：分别构建后端和前端镜像，不启动完整业务、不发布镜像，也不需要真实密码。

CI 不依赖 MySQL、GPU、网络模型或 PA-SRank checkpoint。它验证工程可构建性和迁移闭环，不等同于生产发布或完整端到端性能验证。
