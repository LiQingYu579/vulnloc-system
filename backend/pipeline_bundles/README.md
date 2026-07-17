# PA-SRank 冻结资产安装说明

公开仓库保留 PA-SRank 的运行时服务、HTTP 协议、Docker 集成和测试逻辑，但不分发 PA-SRank MegaVul 1.0.0 的三个冻结 `.pkl`、配套运行代码或 Smoke Test 资产。

## 安装位置

从有权使用的可信来源取得完整且已经冻结的部署包后，将其原样放到：

```text
backend/pipeline_bundles/pa_srank/1.0.0/
```

部署包必须包含运行时所需的 `manifest.json`、`requirements.autodl-reference.txt`、`pasrank/`、三个冻结向量器以及 `smoke_test/`。保留来源包中的文件名、目录结构和校验值；不要修改、重新序列化或替换 `.pkl`。

## 运行与验证

未安装资产时，主后端把 PA-SRank 报告为 `not_installed`，系统服务状态显示 `unavailable`，执行请求返回 503；不得显示 `ready`。默认 Compose 不构建、不启动也不等待 `pasrank-runtime`：

```powershell
docker compose --env-file .env.docker config --quiet
docker compose --env-file .env.docker up -d
docker compose --env-file .env.docker ps
```

安装完整资产后，显式启用可选 profile：

```powershell
docker compose --env-file .env.docker --profile pa-srank build pasrank-runtime backend frontend
docker compose --env-file .env.docker --profile pa-srank up -d
docker compose --env-file .env.docker --profile pa-srank ps
docker compose --env-file .env.docker exec -T pasrank-runtime python -c "import urllib.request; print(urllib.request.urlopen('http://localhost:8090/health/ready').read().decode())"
Invoke-RestMethod http://localhost:8000/api/system/info | ConvertTo-Json -Depth 8
```

只有冻结对象成功加载，且固定 Smoke Test 连续两次输出一致并匹配预期时，运行时 readiness 和 `/api/system/info` 才能返回 `ready` / `smoke_test_passed=true`。安装过程不得生成假模型文件、读取旧 `.pt`，也不得重新拟合向量器。完整模式可用 `scripts/release-check.ps1 -PASRank` 验收；默认模式直接运行脚本时不会要求 PA-SRank。
