# 智能代码安全分析与漏洞函数定位系统：求职材料

## A. 一页简历简版

- 基于 FastAPI、Vue 3、MySQL 与 Docker Compose 实现 C/C++ 源码安全分析原型，打通 ZIP 安全上传、Tree-sitter 函数提取、任务持久化和 REST API 展示链路。
- 集成 Semgrep 静态规则证据与 SimpleRiskRanker 启发式风险初筛，展示规则命中、源码位置、Top-K 与结构化分数解释。
- 将 PA-SRank MegaVul 1.0.0 冻结排序流水线接入独立 Python 3.8 容器，解决与 Python 3.12 主后端的序列化兼容问题，并实现 readiness、固定 Smoke Test 和统一 503 降级。
- 完成漏洞/补丁函数定位、MySQL 结果与 AuditEvent 持久化、JSON/CSV/打印报告以及 Compose 一键验收脚本。

## B. BOSS 直聘项目描述版

独立设计并实现“智能代码安全分析与漏洞函数定位系统”。前端使用 Vue 3 + Element Plus，后端使用 FastAPI + SQLAlchemy + MySQL，Docker Compose 编排 MySQL、主后端、Nginx 前端和 PA-SRank 独立运行时。系统支持 C/C++ ZIP 安全上传、Tree-sitter 函数提取、Semgrep 静态证据、SimpleRiskRanker 通用风险初筛，以及基于 fd/fp 参考补丁对的 PA-SRank 漏洞函数/补丁函数 Top-K 定位。针对冻结向量器只能在 Python 3.8 可靠加载的问题，采用多版本容器隔离而非修改模型资产；补充 Smoke Test、健康检查、错误降级、排名持久化、审计记录和分析报告。系统结果用于辅助人工审计，排序分数不解释为漏洞概率。

## C. 技术面试详细版

项目从工程上分为数据准备、静态证据、排序、展示与部署四条链路。上传服务限制 ZIP 类型、解压路径、成员数和总体积；Tree-sitter 将 C/C++ 文件结构化为 Function；Semgrep 以受控命令和固定规则输出 JSON，再关联到函数。SimpleRiskRanker 保证没有参考补丁对时仍能做通用风险优先级排序。

PA-SRank 使用漏洞函数 fd、修复函数 fp 和候选函数。冻结向量器由 Python 3.8 cloudpickle-by-value 导出，Python 3.12 直接加载存在 ABI 不兼容，因此没有重新序列化资产，而是实现内部 Python 3.8 FastAPI runtime。runtime 启动加载对象并连续两次执行固定 Smoke Test；主后端通过 HTTP 调用，保存 score、fd/fp 相似度、方向性差异和 Diff 证据。输入不包含候选 label、CVE、side、kind，从接口边界避免标签泄漏。

数据库保存 Project、SourceFile、Function、ScanTask、StaticFinding、ReferencePatchPair、RankingTask、RankResult 和 AuditEvent。Compose 默认组织 MySQL、backend、frontend 三服务，并用可选 profile 启用 PA-SRank；运行时不映射宿主端口。项目难点是兼容性、安全边界和两类 Ranker 解释语义隔离，而不是追求复杂基础设施。
