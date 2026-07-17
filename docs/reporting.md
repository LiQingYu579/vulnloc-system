# 可解释分析报告

阶段十报告和排名页复用 `RiskExplanation.vue`，不再直接渲染 explanation JSON。界面显示相对风险总分、四类子分数、危险 API 标签、静态规则列表和真实复杂度字段；详细 JSON 仍保留在导出 API 中供机器处理。

项目报告聚合已有项目、最新扫描、最新排序和参考补丁对数据，不重新执行 Semgrep 或排序。`risk_score` 是 SimpleRiskRanker 的相对风险优先级，不是漏洞概率，也不表示函数已确认存在漏洞。

- `GET /api/projects/{id}/report`：结构化综合报告；无扫描或排序时仍返回完整结构。
- `GET /api/projects/{id}/report/export.json`：UTF-8 JSON 附件。
- `GET /api/projects/{id}/findings/export.csv`：带 UTF-8 BOM 的 CSV；文本字段防公式注入。
- `GET /api/projects/{id}/report/print`：无外部 CDN 的打印 HTML，可由浏览器另存为 PDF。

报告不包含完整源码、完整 fd/fp 或内部 traceback。PA-SRank 状态从真实 runtime PipelineStatus 读取；ready 时按 PA-SRank 证据字段展示，不混用 SimpleRiskRanker 解释组件。
