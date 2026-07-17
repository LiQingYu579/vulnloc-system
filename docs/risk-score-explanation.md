# 风险分数解释

SimpleRiskRanker 保持既有确定性公式，不在阶段十调整权重。结果界面读取持久化的真实字段：

- `static_evidence_score`：Semgrep 规则严重级别与置信度形成的有界证据分；
- `dangerous_api_score`：源码中实际出现的已配置危险 API；
- `complexity_score`：分支和逻辑运算符形成的有限复杂度代理；
- `size_score`：函数行数形成的有界规模信号；
- `risk_score`：上述分量按配置权重合成的相对排序分数。

界面用标签展示 `dangerous_apis`，用列表展示 `static_findings`，并允许展开子分数和复杂度字段。无规则证据时明确显示“未发现显式静态规则证据”。这些文字由字段和固定模板生成，不使用大模型自由文本。

高分只表示应优先人工审计，不表示漏洞概率或确定性漏洞结论。
