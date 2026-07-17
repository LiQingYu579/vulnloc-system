# VulnLoc 1.0.0 发布检查清单

## 代码与配置

- [ ] `git diff --check` 无空白错误；
- [ ] 已阅读 `git status --short`，确认没有凭据、数据库或无关大文件；
- [ ] `.env.docker` 未被跟踪；
- [ ] `docker compose --env-file .env.docker config` 通过；
- [ ] Alembic 位于 head，历史迁移未修改；
- [ ] 公开默认版不包含 PA-SRank pkl；如验收完整模式，另行确认合法 bundle 校验完整且三个 pkl 未修改。

## 自动化测试

- [ ] 后端全部 pytest 通过；
- [ ] 前端 `npm run build` 通过；
- [ ] 默认模式不要求 runtime；完整模式的固定 Smoke Test 与 runtime pytest 通过。

## 默认三服务

- [ ] MySQL healthy；
- [ ] backend healthy，live/ready 成功；
- [ ] frontend HTTP 200；
- [ ] PA-SRank 显示 `not_installed` / `unavailable`，不伪造 ready；
- [ ] `/api/system/info` 不包含敏感配置。

## 演示流程

- [ ] ZIP 上传、函数提取成功；
- [ ] Semgrep 演示成功；
- [ ] SimpleRiskRanker 演示成功；
- [ ] 完整模式（如合法资产已安装）：pasrank-runtime healthy，metadata 与 Smoke Test 均真实 ready；
- [ ] 完整模式（如合法资产已安装）：PA-SRank 漏洞定位和补丁定位成功；
- [ ] JSON、CSV 与打印报告可访问；
- [ ] 数据卷在重建容器后仍保留。

运行 `scripts/release-check.ps1`、`scripts/git-clean-check.ps1` 和 `scripts/demo-status.ps1` 保存验收输出。发布检查不得执行 `down -v`，不得删除数据。
