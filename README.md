# VulnLoc

一个面向 C/C++ 项目的代码安全分析与漏洞函数定位原型。

VulnLoc 是我在硕士阶段完成的一个 C/C++ 代码安全分析原型系统。项目最初用于验证漏洞函数定位方法，后续逐步加入了源码上传、函数提取、Semgrep 扫描、函数风险排序和分析报告等功能。

目前系统支持两种使用方式：

- 通用风险初筛：使用 Semgrep 检查危险代码模式，再通过 SimpleRiskRanker 对项目中的函数进行排序。
- 已知漏洞追踪：给定修复前函数 fd 和修复后函数 fp，使用 PA-SRank 在候选代码中定位可能的漏洞函数或补丁函数。

> 这是一个研究和演示性质的项目。页面中的分数主要用于候选函数排序，不等同于漏洞概率，实际结果仍需要结合代码上下文进行人工判断。

## 为什么做这个项目

论文阶段需要验证漏洞函数定位方法，也需要一个能被实际操作的演示系统。我把源码上传、函数解析、静态分析、排序和报告串起来，用来观察方法在工程流程中的输入、输出和失败情况。

这个仓库是公开版原型，不是企业级安全产品。它没有承诺高并发、高可用，也不能自动发现所有漏洞。

## 现在能做什么

- 接收受大小、类型和成员数量限制的 C/C++ ZIP，并安全解压到隔离目录。
- 使用 Tree-sitter 提取函数名、语言、源码位置和有限代码片段。
- 运行仓库内的 Semgrep 规则，保存规则命中、文件位置和代码证据。
- 用 SimpleRiskRanker 对函数做启发式排序，并展示危险 API、静态发现、函数规模等分项信息。
- 在安装合法 PA-SRank 冻结资产后，根据 fd/fp 参考补丁对执行漏洞函数定位或补丁函数定位。
- 查看项目报告，并导出 JSON、CSV 和打印格式；关键操作会写入审计记录。

## 三个分析组件

Semgrep 负责规则匹配。它回答的是“代码中是否出现了预先写好的危险模式”，结果可能误报或漏报，不能单独作为漏洞结论。

SimpleRiskRanker 用于没有参考漏洞函数时的初筛。它把静态发现、危险 API、复杂度和函数规模等工程特征组合成相对排序分数，不是训练完成的漏洞分类模型。

PA-SRank 用于有参考补丁对的已知漏洞追踪。系统把修复前函数 fd、修复后函数 fp 和项目候选函数交给独立运行时，分别支持漏洞函数定位和补丁函数定位；没有冻结资产时，该功能保持 `not_installed` / `unavailable`。

## 系统架构

```mermaid
flowchart LR
    B[浏览器] --> N[Nginx / Vue 3]
    N --> F[FastAPI / Python 3.12]
    F --> M[(MySQL)]
    F --> S[Semgrep]
    F --> R[SimpleRiskRanker]
    F -. 可选 profile .-> P[PA-SRank Runtime / Python 3.8]
    P --> A[PA-SRank MegaVul 1.0.0 冻结资产]
```

默认 Compose 只启动 MySQL、backend 和 frontend。PA-SRank 运行时使用可选的 `pa-srank` profile，8090 只在 Compose 内部网络可见，主后端通过 HTTP 调用它，不直接加载冻结 pkl。

## 技术栈

| 层次 | 技术 |
|---|---|
| 前端 | Vue 3、Vite、Element Plus、Axios、Nginx |
| 后端 | FastAPI、SQLAlchemy、Alembic、Python 3.12 |
| 数据库 | MySQL 8.4；本地测试支持 SQLite |
| 源码解析 | Tree-sitter C/C++ |
| 静态分析 | Semgrep |
| 排序 | SimpleRiskRanker、PA-SRank MegaVul 1.0.0 |
| 部署 | Docker Compose |

## Python 版本兼容问题

PA-SRank 的冻结向量器是在 Python 3.8 环境中导出的，主后端使用 Python 3.12。实际接入时，我确认直接在 Python 3.12 中反序列化会遇到兼容性问题，因此没有把 pkl 强行放进主后端。

现在的做法是让 PA-SRank 在独立的 Python 3.8 容器中启动，主后端只通过 HTTP 传递协议化输入和结果。运行时会加载冻结对象并连续执行两次固定 Smoke Test，只有输出一致且符合预期时才报告 `ready`。

## Docker 默认模式

1. 复制 `.env.docker.example` 为 `.env.docker`，修改示例密码；不要提交 `.env.docker`。
2. 在仓库根目录执行：

```powershell
docker compose --env-file .env.docker config
docker compose --env-file .env.docker build
docker compose --env-file .env.docker up -d
docker compose --env-file .env.docker ps
```

默认模式只有 MySQL、backend、frontend 三个服务，不启动也不等待 `pasrank-runtime`。此时 Semgrep 和 SimpleRiskRanker 可以使用，系统信息中的 PA-SRank 应为 `not_installed` / `unavailable`。

访问地址：

- 前端：<http://localhost:8080>
- 系统信息：<http://localhost:8080/system-info>
- 后端 OpenAPI：<http://localhost:8000/docs>
- 后端 readiness：<http://localhost:8000/api/health/ready>

`docker compose down` 会保留数据。只有确定要删除 MySQL 和上传数据卷时，才使用 `docker compose down -v`。

## 本地开发

后端使用 Python 3.12 和 SQLite：

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m alembic upgrade head
uvicorn app.main:app --reload
```

前端使用 Node.js：

```powershell
cd frontend
npm ci
npm run dev
```

## PA-SRank 完整模式

公开仓库不包含 PA-SRank MegaVul 1.0.0 的三个冻结 `.pkl`，也不会生成替代资产。取得有授权的完整部署包后，按 [资产安装说明](backend/pipeline_bundles/README.md) 原样放入 `backend/pipeline_bundles/pa_srank/1.0.0/`。

安装后显式启用 profile：

```powershell
docker compose --env-file .env.docker --profile pa-srank build
docker compose --env-file .env.docker --profile pa-srank up -d
docker compose --env-file .env.docker --profile pa-srank ps
```

只有冻结对象加载成功、两次固定 Smoke Test 一致并通过校验，PA-SRank 才会显示 `ready`。安装过程不得生成假模型文件、读取旧 `.pt` 或重新拟合向量器；详细状态检查方法见 [backend/pipeline_bundles/README.md](backend/pipeline_bundles/README.md)。

## 演示项目

仓库中的 `examples/demo-vulnerable-project/` 是一个受控 C/C++ 示例，可以自行打包成 ZIP 后上传。默认演示顺序是创建项目、上传源码、提取函数、运行 Semgrep、生成 SimpleRiskRanker 排序并查看报告。

只有在完整模式可用时，才继续录入 fd/fp 参考补丁对并演示 PA-SRank 定位。详细步骤见 [用户指南](docs/user-guide.md) 和 [演示脚本](docs/demo-presentation.md)。

## API 与测试

常用入口包括 `GET /api/system/info`、`POST /api/projects/{id}/scans/semgrep`、`POST /api/projects/{id}/rankings/simple` 和 `POST /api/projects/{id}/rankings/pa-srank`。完整契约以 OpenAPI 和 [API 设计](docs/api-design.md) 为准。

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -q
cd ..\frontend
npm run build
cd ..
docker compose --env-file .env.docker config --quiet
docker compose --env-file .env.docker --profile pa-srank config --quiet
```

## 论文评测数据

在 MegaVul 严格跨实例 D=500 评测协议下，PA-SRank 的漏洞定位 Top1 为 52.71%，补丁定位 Top1 为 52.33%。这组数据只对应该评测协议，不代表任意用户项目的固定准确率。

## 目录结构

```text
backend/                 FastAPI、数据库模型、迁移、Semgrep 与排序服务
  app/                   API、服务、Ranker、Schema
  pasrank_runtime/       Python 3.8 PA-SRank 内部服务
  pipeline_bundles/      冻结 PA-SRank 部署包安装说明
  tests/                 后端回归测试
frontend/                Vue 3 前端
docs/                    架构、用户、论文、求职与运维材料
examples/                受控 C/C++ 演示项目
scripts/                 启动、演示与发布验收脚本
docker-compose.yml       默认三服务及可选 PA-SRank profile 编排
```

## 当前限制

- 只读取受支持的 C/C++ 源文件，不编译或运行上传内容。
- Semgrep 规则覆盖有限，可能误报或漏报。
- PA-SRank 需要语言兼容的 fd/fp 参考补丁对和合法冻结资产。
- 排序结果用于安排人工复核，不等于已经确认漏洞。
- 当前没有动态分析、自动修复、全面漏洞检测或企业级部署能力。

## 许可证

许可证尚未确定。正式公开前需要补充 `LICENSE`，并确认 PA-SRank 冻结资产、规则和第三方依赖的分发许可。
