# VulnLoc 1.0.0

智能代码安全分析与漏洞函数定位系统。VulnLoc 是面向硕士论文、答辩演示和软件工程求职展示的 C/C++ 安全分析原型，提供源码管理、函数提取、Semgrep 静态证据、SimpleRiskRanker 通用风险初筛、PA-SRank 已知漏洞追踪、审计记录和分析报告。

> 所有分数都是相对排序分数，不是漏洞概率。系统不能代替人工安全审计。

## 核心功能

- 安全接收 C/C++ ZIP，限制类型、大小、成员数量和解压范围；
- 基于 Tree-sitter 提取函数、源码位置和代码片段；
- 运行固定 Semgrep 规则并持久化规范化静态证据；
- 使用 SimpleRiskRanker 对未知风险函数进行启发式相对排序；
- 可选安装 PA-SRank MegaVul 1.0.0 冻结资产后执行漏洞函数定位或补丁函数定位；
- 展示 Top-K、fd/fp 相似度、方向性差异和 Diff 片段证据；
- 提供项目报告、JSON/CSV/打印导出和 AuditEvent 审计记录；
- 默认通过 Docker Compose 运行 MySQL、后端和前端；PA-SRank Python 3.8 运行时由可选 profile 启用。

## 系统截图

> 截图预留：系统信息页、项目详情页、Semgrep 结果页、SimpleRiskRanker 结果页、PA-SRank 漏洞定位页、PA-SRank 补丁定位页、分析报告页。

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

公开仓库不分发 PA-SRank 冻结资产。合法安装后，运行时仅在 Compose 内部网络暴露 8090，不映射宿主机端口；主后端不导入冻结 pkl，而是通过 HTTP 调用运行时。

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

## 两类业务流程

### A. 未知风险初筛

源码项目 → 函数提取 → Semgrep 静态规则扫描 → SimpleRiskRanker 风险排序 → 分析报告。

Semgrep 结果是静态规则证据；SimpleRiskRanker 分数是启发式相对风险分数。

### B. 已知漏洞追踪（可选完整模式）

参考漏洞函数 fd + 修复函数 fp + 项目候选函数 → PA-SRank → 漏洞函数定位或补丁函数定位 → Top-K 与分项证据。

PA-SRank 分数是相对排序分数，不是漏洞概率。

## Docker 默认模式

1. 复制 `.env.docker.example` 为 `.env.docker`，修改示例密码；不要提交 `.env.docker`。
2. 在仓库根目录执行：

```powershell
docker compose --env-file .env.docker config
docker compose --env-file .env.docker build
docker compose --env-file .env.docker up -d
docker compose --env-file .env.docker ps
```

默认模式只有 MySQL、backend、frontend 三个服务，不启动也不要求 `pasrank-runtime` healthy。PA-SRank 在系统信息中显示 `not_installed` / `unavailable`；Semgrep 与 SimpleRiskRanker 可正常使用。

访问：

- 前端：<http://localhost:8080>
- 系统信息：<http://localhost:8080/system-info>
- 后端 OpenAPI：<http://localhost:8000/docs>
- 后端 readiness：<http://localhost:8000/api/health/ready>

`docker compose down` 保留数据。不要执行 `docker compose down -v`，除非明确决定删除 MySQL 与上传数据卷。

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

前端：

```powershell
cd frontend
npm ci
npm run dev
```

## PA-SRank 完整模式（可选）

公开仓库不包含三个冻结 `.pkl`，也不会生成替代资产。取得合法且完整的原始部署包后，按 [资产安装说明](backend/pipeline_bundles/README.md) 放入指定目录，再显式启用 profile：

```powershell
docker compose --env-file .env.docker --profile pa-srank build
docker compose --env-file .env.docker --profile pa-srank up -d
docker compose --env-file .env.docker --profile pa-srank ps
```

只有资产加载和真实固定 Smoke Test 都通过后，PA-SRank 才显示 `ready`。冻结资产不能在主后端 Python 3.12 中直接加载。

## 演示项目

可在仪表盘使用受控演示入口，或自行将 `examples/demo-vulnerable-project/` 打包为 ZIP 后上传。默认演示顺序：创建项目 → 上传 ZIP → 提取函数 → Semgrep → SimpleRiskRanker → 查看报告。仅完整模式再演示 fd/fp 参考补丁对与 PA-SRank 定位。

详细步骤见 [用户指南](docs/user-guide.md) 和 [演示脚本](docs/demo-presentation.md)。

## PA-SRank 说明

- 公开版默认状态：`not_installed` / `unavailable`；
- 名称：PA-SRank MegaVul；版本：1.0.0；
- 运行时：Python 3.8 隔离容器；无需 PyTorch、`.pt` 或 GPU；
- 支持 `vulnerability` 与 `patch`；
- 启动时连续执行两次固定 Smoke Test，未通过则 readiness 失败；
- 不读取候选 label、CVE、side、kind，不重新拟合向量器；
- 三个冻结 pkl 不随公开仓库分发，安装后也不得修改、重新序列化或替换。

在论文的 MegaVul 严格跨实例 D=500 评测协议下，PA-SRank 取得漏洞定位 Top1 52.71% 和补丁定位 Top1 52.33%。该指标不代表任意用户项目的固定准确率。

## API 与测试

核心入口：`GET /api/system/info`、`POST /api/projects/{id}/scans/semgrep`、`POST /api/projects/{id}/rankings/simple`、`POST /api/projects/{id}/rankings/pa-srank`。完整契约以 OpenAPI 和 [API 设计](docs/api-design.md) 为准。

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -q
cd ..\frontend
npm run build
cd ..
.\scripts\release-check.ps1
```

## 目录结构

```text
backend/                 FastAPI、数据库模型、迁移、Semgrep 与排序服务
  app/                   API、服务、Ranker、Schema
  pasrank_runtime/       Python 3.8 PA-SRank 内部服务
  pipeline_bundles/      冻结 PA-SRank 部署包
  tests/                 后端回归测试
frontend/                Vue 3 前端
docs/                    架构、用户、论文、求职与运维材料
examples/                受控 C/C++ 演示项目
scripts/                 启动、演示与发布验收脚本
docker-compose.yml       默认三服务及可选 PA-SRank profile 编排
```

## 安全声明与局限性

- 上传内容视为不可信输入，系统不会编译或运行上传代码；
- Semgrep 规则覆盖有限，可能误报或漏报；
- PA-SRank 依赖语言兼容的参考补丁对；
- 当前重点支持 C/C++，不执行动态分析或自动漏洞修复；
- 排序靠前不等于已确认漏洞，结果必须人工复核；
- 本系统是研究与教学原型，不应直接作为生产环境唯一安全控制。

详见 [系统局限性](docs/system-limitations.md)。

## 论文与系统对应关系

项目管理与函数提取对应系统数据准备模块；Semgrep 对应静态证据模块；SimpleRiskRanker 对应通用风险初筛工程基线；PA-SRank 对应论文漏洞函数定位方法的工程接入；任务持久化、报告、审计和 Compose 对应系统实现与功能测试。论文写作草稿见 [系统章节](docs/thesis-system-chapter.md)。

## 许可证

许可证尚未确定。正式开源前需补充 `LICENSE`，并确认 PA-SRank 冻结资产、规则与第三方依赖的分发许可。
