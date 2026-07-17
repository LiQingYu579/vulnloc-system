# 系统设计

## 阶段十体验聚合层

`workflow_service` 从现有项目计数、最新扫描、最新排序和 PA 输入验证审计计算流程，不持久化重复状态。`demo_service` 将镜像内受控 C/C++ 文本打包后复用源码替换、函数提取、Semgrep 与 SimpleRiskRanker 服务，不直接写分析结果。前端共享 RiskExplanation 与 PA-SRank 状态组件。

## 阶段九模块

Dashboard 聚合全局计数，Report Service 聚合项目既有结果，Audit Service 对业务写操作进行最佳努力记录。未引入任务队列、搜索引擎或图表库，也不改变 Semgrep 规则和 SimpleRiskRanker 公式。

## 第三阶段范围

第三阶段在文件级索引之上形成“选择项目 → Tree-sitter 解析 → 构建函数候选集合 → 事务替换函数索引 → 前端分页查询”的同步闭环。安全扫描和风险排序不在本阶段范围。

## 模块职责

- 项目管理模块：API 层处理项目创建、列表、详情和文件查询；
- ZIP 安全解压模块：限制上传及展开规模，逐成员验证路径和文件类型，逐块安全写出；
- 源文件预处理模块：跳过版本控制、依赖、构建和 IDE 目录，识别 C/C++ 扩展名，读取多种常见编码并计算元数据；
- 持久化模块：在一次数据库事务中替换项目源文件记录和统计；文件系统使用 staging/backup 目录减少重复上传失败造成的不完整状态；
- 前端展示模块：项目列表负责创建和导航，项目详情负责上传进度、warning、统计和源文件表格。
- Tree-sitter 代码解析模块：按文件扩展名选择 C/C++ grammar，沿 declarator 节点恢复函数名，结合 namespace/class 祖先生成 best-effort 限定名；
- 函数候选池模块：只接受带函数体的 `function_definition`，通过原始 byte range 保存代码、位置和哈希；
- 函数查询模块：提供项目内分页、关键词、语言和文件筛选，并将完整源码限制在详情接口返回。

## 数据与失败流程

上传文件以随机服务端文件名写入 `storage/uploads`，处理完成后始终清理。ZIP 先解压到项目 staging 目录，验证和文件发现成功后才替换正式 `source` 目录。数据库失败时回滚，并尽可能恢复旧源码目录；安全校验失败返回 400，不运行上传内容。

函数解析先在内存形成完整候选集合，随后在一次数据库事务中删除旧记录、批量插入新记录并更新项目计数。解析器初始化或数据库写入等致命错误发生在事务提交前，不会留下半套函数索引。单文件读取、路径或局部语法错误记录为 warning，不阻断其他文件；含 ERROR 节点的文件仍保留可可靠识别且自身无错误的函数。重复提取采用整体替换语义，结果幂等。

本地允许 `localhost:5173` 与 `127.0.0.1:5173` 跨域访问。Docker Compose 继续通过环境变量连接 MySQL。

## Semgrep 静态分析模块

Runner 只接受经过 `resolve` 验证的 `storage/projects/{id}/source`，用参数数组和 `shell=False` 调用固定 CLI/规则，关闭指标、版本检查并设置资源上限。JSON 原文受大小限制保存在项目 scans 目录；数据库只保存规范化字段和筛选 metadata。

解析器容忍单条缺失字段，跳过无效 finding 并记录 warning；根结构或 JSON 无效则任务失败。映射器统一路径分隔符，先精确关联 `SourceFile.file_path`，再在同文件内选择包含 finding 且跨度最小的函数。无法可靠映射时保留 finding 且函数为空。任务状态为 `pending → running → succeeded|failed`，失败不会删除既有成功任务及证据。

## 最小验收

pytest 覆盖上传安全、Tree-sitter C/C++ smoke、常见函数定义、原型排除、源码位置和哈希、局部语法错误、危险磁盘路径、幂等提取、分页和详情；前端以 `npm run build` 验证页面和 API 封装可生产编译。
## 函数风险排序模块

Ranker Adapter 以领域 DTO 接收全部函数和按 function ID 分组的选定扫描证据，输出确定性排序结果。Registry 集中声明 `simple-risk` 可用，并动态读取 `pa-srank` PipelineStatus；PA-SRank 适配器在 Full 流水线未冻结时抛出受控不可用错误。

SimpleRiskRanker 将静态证据、危险 API、轻量复杂度和函数规模归一化后按 `0.55/0.20/0.20/0.05` 融合。代码扫描先清除注释与字符串，再使用 token 边界识别调用和控制结构，不构建 CFG。结果 evidence 保留 finding 摘要、API 命中、复杂度计数与公式，便于前端解释和论文复现。Top-K 不参与候选裁剪，所有已提取函数都评分，最后按确定性 tie-break 排序。

PA-SRank Adapter 将 ReferencePatchPair 和数据库 Function 转为版本化输入协议，并通过内部 HTTP 调用 Python 3.8 隔离运行时。运行时加载 PA-SRank MegaVul 1.0.0 冻结资产并执行固定 Smoke Test，不接收候选真实标签，不依赖 `.pt` 或 GPU；SimpleRiskRanker 继续承担无参考补丁对场景的通用风险初筛。
