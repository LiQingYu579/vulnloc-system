# PA-SRank MegaVul 1.0.0 集成说明

## 部署资产与边界

正式部署包位于 `backend/pipeline_bundles/pa_srank/1.0.0`，profile 为 MegaVul，包含 manifest、固定任务配置、三个冻结向量器、公共 token、审计信息和固定 Smoke Test。部署前已执行外部与内部 SHA-256 校验。冻结 pkl 不得修改、重新序列化、重新拟合或替换。

运行时不依赖 PyTorch、`.pt` 或 GPU，也不读取候选 label、CVE、side、kind。候选输入仅包含 `candidate_id`、代码、函数名和相对文件路径。

## Python 3.8 隔离原因

向量器由 Python 3.8 使用 cloudpickle-by-value 导出。Python 3.12 直接加载会出现代码对象 ABI 不兼容。为保持资产原样，主后端继续使用 Python 3.12，独立 `pasrank-runtime` 使用 `python:3.8-slim` 和部署包参考科学计算依赖。主后端不 import pkl 或 `ranking_engine`。

## Runtime API

- `GET /health/live`：进程存活；
- `GET /health/ready`：对象加载与固定 Smoke Test 均通过；
- `GET /metadata`：版本、profile、协议、分数语义和自检状态；
- `POST /rank`：执行冻结 `rank()`。

运行时只在 Docker 内部网络开放 8090。重复 ID、空候选、超量候选和超长代码会被拒绝；日志不记录源码全文；异常响应不包含 traceback。

## 协议与数据流

主后端从 ReferencePatchPair 读取漏洞函数 fd 和修复函数 fp，从项目 Function 表读取候选函数，过滤空代码与不兼容语言后构造 `pa-srank-input-v1`。`vulnerability` 以 fd 为目标状态，`patch` 以 fp 为目标状态。输出遵循 `pa-srank-output-v1`，保存最终排序分数、fd/fp 相似度、方向性差异、删除片段证据和新增片段证据。

方向性差异反映候选相对于目标状态和相反状态的匹配差；Diff 证据反映候选与 fd→fp 删除/新增 token 片段的重合。它们用于解释排序方向，不是漏洞概率。

## 自检与真实性

容器启动时加载冻结对象，对固定输入连续执行两次，要求输出完全一致且等于 `expected_output.json`；失败则 readiness 返回 503。主后端将 runtime 不可用统一映射为 503，并保存失败任务与 AuditEvent。该流程不重新搜索参数或改变评分公式。

