# VulnLoc 1.0.0 系统架构

## 1. 总体架构

VulnLoc 采用浏览器、前端、主后端、数据库和隔离排序运行时组成的单体原型架构。Vue 3 页面由 Nginx 提供，业务请求转发至 Python 3.12 FastAPI；MySQL 保存项目、函数、扫描、排名、报告基础数据和审计事件；Semgrep 与 SimpleRiskRanker 在主后端侧执行；PA-SRank 在 Python 3.8 容器中执行。

```mermaid
flowchart TB
  U[用户浏览器] --> V[Vue 3 / Element Plus]
  V --> N[Nginx]
  N --> B[FastAPI Python 3.12]
  B --> DB[(MySQL 8.4)]
  B --> SG[Semgrep]
  B --> SR[SimpleRiskRanker]
  B --> PR[PA-SRank Runtime Python 3.8]
  PR --> PB[PA-SRank MegaVul 1.0.0 冻结部署包]
```

## 2. 前后端与 Docker 服务

前端负责项目、流程状态、静态发现、两类排序结果和报告展示，不计算或伪造分析结论。后端负责输入校验、函数数据读取、任务状态、工具调用、结果持久化和统一错误响应。Compose 默认启动 `mysql`、`backend`、`frontend`；安装合法冻结资产后可通过 `pa-srank` profile 启用 `pasrank-runtime`。只有前端 8080 和后端 8000 映射到宿主机，PA-SRank 8090 仅内部可见。

## 3. 主要数据实体

- `Project`：项目元数据与源码统计；
- `SourceFile`：相对路径、语言、摘要和受控文本内容；
- `Function`：函数名、位置、代码和 SHA-256；
- `ScanTask` / `StaticFinding`：Semgrep 任务及规范化证据；
- `ReferencePatchPair`：fd/fp、语言、来源和摘要；
- `RankingTask` / `RankResult`：Ranker、任务类型、Top-K、分数和解释证据；
- `AuditEvent`：关键业务操作及安全裁剪后的上下文。

## 4. 两类数据流

未知风险初筛：项目源码入库后提取函数，Semgrep 生成静态规则证据，SimpleRiskRanker 融合证据、危险 API、复杂度和规模代理进行相对排序，报告聚合持久化结果。

已知漏洞追踪：用户选择 ReferencePatchPair；后端读取 fd/fp 和项目内语言兼容、非空候选函数；构造 `pa-srank-input-v1`；隔离运行时调用冻结 `rank()`；后端保存 Top-K、fd/fp 相似度、方向性差异和删除/新增片段证据。

```mermaid
sequenceDiagram
  participant UI as Vue
  participant API as FastAPI 3.12
  participant DB as MySQL
  participant RT as PA-SRank Runtime 3.8
  UI->>API: POST /projects/{id}/rankings/pa-srank
  API->>DB: 读取 fd/fp 与候选函数
  API->>RT: POST /rank
  RT->>RT: 冻结向量器 transform 与 rank
  RT-->>API: Top-K 与分项证据
  API->>DB: 保存任务、结果、AuditEvent
  API-->>UI: 排序结果（非概率）
```

## 5. Semgrep 与 SimpleRiskRanker

Semgrep 仅扫描项目隔离目录中的受支持文本文件，使用参数数组、超时、资源限制和机器可读 JSON。结果按相对路径和行号关联函数。SimpleRiskRanker 使用确定性工程特征，输出相对风险优先级；它不是训练模型，也不是论文核心 PA-SRank 方法。

## 6. Python 版本隔离

冻结向量器由 Python 3.8 使用 cloudpickle-by-value 导出，在 Python 3.12 直接反序列化存在代码对象 ABI 不兼容。为保持资产真实性，主后端不加载 pkl，也不重新序列化或拟合；Python 3.8 运行时负责加载和自检，FastAPI 3.12 通过内部 HTTP 契约调用。这一边界同时降低了依赖冲突和主服务启动失败风险。

## 7. 安全边界

上传 ZIP 受类型、大小、成员数、路径穿越和解压总量限制；系统只读取 C/C++ 文本，不执行项目脚本、构建命令或二进制。API 不返回密码、内部地址、绝对路径或 traceback。运行时不接收候选 label、CVE、side、kind，不安装 PyTorch、不加载 `.pt`，冻结 `/bundle` 不可写。
