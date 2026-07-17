# VulnLoc 1.0.0 用户指南

## 1. 启动系统

复制 `.env.docker.example` 为 `.env.docker` 并修改示例密码。在仓库根目录执行：

```powershell
docker compose --env-file .env.docker up -d
docker compose --env-file .env.docker ps
```

默认三个服务就绪后访问 <http://localhost:8080>。系统信息页应显示 VulnLoc 1.0.0；未安装公开版不附带的冻结资产时，PA-SRank 应显示 `not_installed` / `unavailable`，不得显示 `ready`。

## 2. 未知风险初筛

1. 进入“项目管理”，创建项目并填写名称。
2. 在项目详情选择 C/C++ ZIP。系统只接收受限 ZIP，不会运行其中程序。
3. 点击“提取函数”，确认函数数量和文件位置。
4. 点击“执行静态分析”，查看 Semgrep 规则、严重级别、相对路径、行号和代码片段。命中可能误报或漏报。
5. 点击“生成风险排序”，选择 SimpleRiskRanker、可选成功的 Semgrep 扫描和 Top-K。
6. 结果页展示启发式相对风险分数及静态证据、危险 API、复杂度和规模贡献。分数不是漏洞概率。

## 3. 创建参考补丁对

进入“参考补丁对”，填写名称、语言、漏洞函数名与代码 fd、修复函数名与代码 fp、来源和说明。fd/fp 应是同一功能修复前后的函数，语言须与候选项目兼容。系统保存 SHA-256，不允许删除已被排名任务引用的补丁对。

## 4. PA-SRank 漏洞函数定位

在项目详情点击“生成风险排序”，选择 PA-SRank，选择参考补丁对，将任务类型设为“漏洞函数定位”，设置 Top-K。先点击输入验证，确认兼容候选数量；再开始排序。结果中的 score、fd/fp 相似度、方向性差异和 Diff 证据均用于相对排序，不代表确认漏洞。

## 5. PA-SRank 补丁函数定位

操作与漏洞定位相同，将任务类型改为“补丁函数定位”。此时排序目标是更接近修复状态 fp 的候选函数。不要把补丁定位结果解释为自动修复建议。

## 6. 报告与导出

项目详情点击“查看分析报告”。报告聚合最近扫描与最近排名任务，并按 Ranker 展示对应证据。可下载 JSON、静态发现 CSV 或打开打印视图。导出只包含已持久化的裁剪数据，不包含数据库凭据或内部 traceback。

## 7. 常见错误

- 后端或数据库未就绪：运行 `docker compose ... ps`，检查 healthy 状态和日志。
- PA-SRank unavailable：等待 runtime healthcheck；检查 `/api/system/info`，不要尝试在 Python 3.12 直接加载 pkl。
- 没有兼容候选：确认项目已提取函数，ReferencePatchPair 与候选均为 C 或均为 C++。
- Semgrep 失败：检查 backend 日志、规则路径、超时和资源限制；“无命中”不等于失败。
- ZIP 被拒绝：检查扩展名、大小、成员数、路径穿越或超大解压内容。
- 排名为空：确认项目存在非空函数且 Top-K 合法。

停止服务可使用 `docker compose --env-file .env.docker down`，该命令保留数据卷。不要执行 `down -v`。
