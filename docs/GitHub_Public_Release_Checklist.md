# VulnLoc GitHub 公开发布检查清单

## 绝对不能提交

- `.env`、`.env.docker`、真实密码、Token、API Key
- `*.db`、`*.sqlite*`、MySQL 数据目录
- 用户上传的 ZIP、解压目录、报告、日志
- `.venv`、`node_modules`、`dist`、缓存目录
- MegaVul、CVEfixes 原始数据集及划分文件
- AutoDL 地址、私有服务器信息、个人绝对路径
- 未确认再分发权利的第三方模型或数据资产

## 发布前必须确认

- `git status` 中没有敏感文件
- `git diff --check` 通过
- Git 历史中没有提交过真实密钥
- 单文件大小符合 GitHub 限制
- 后端 pytest 通过
- 前端 build 通过
- 四个 Docker 服务正常
- README 中的端口、目录和命令与实际仓库一致
- 所有截图已经脱敏
- PA-SRank 部署包的许可证与大小已经确认

## 推荐仓库信息

- Repository name: `vulnloc-system`
- Description: `A FastAPI + Vue code security analysis and vulnerability function localization system.`
- Topics: `fastapi`, `vue3`, `mysql`, `docker-compose`, `semgrep`, `static-analysis`, `vulnerability-localization`, `python`
- 首次上传建议设为 Private，在线复核后再改为 Public
