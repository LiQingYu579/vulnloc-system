# PA-SRank Pipeline 输出协议 v1

协议版本固定为 `pa-srank-output-v1`。这是未来 Full 流水线的冻结响应结构；当前系统不生成 PA-SRank 结果或虚假分数。

```json
{"protocol_version":"pa-srank-output-v1","pipeline_version":"...","task_type":"vulnerability_localization","candidate_count":100,"top_k":10,"results":[{"candidate_id":"...","rank":1,"score":0.823,"target_similarity":0.761,"opposite_similarity":0.512,"directional_difference":0.249,"removed_fragment_evidence":0.083,"added_fragment_evidence":0.014,"semantic_rerank_score":null}],"warnings":[]}
```

`score` 是用于确定性排序的相对分数，不是漏洞概率。漏洞定位时 target 为 fd、opposite 为 fp；补丁定位时二者相反。结果不得包含候选的真实 fd/fp 标签、CVE、pair 或 side。语义重排第一版关闭，因此 `semantic_rerank_score` 默认为 null。
