# PA-SRank Pipeline 输入协议 v1

协议版本固定为 `pa-srank-input-v1`。输入由参考漏洞函数 `fd`、参考修复函数 `fp` 和目标项目全部候选函数组成。候选数据只能从数据库 `Function` 记录构造，API 不接受用户伪造的候选代码。

```json
{
  "protocol_version": "pa-srank-input-v1",
  "task_type": "vulnerability_localization",
  "reference_pair": {
    "pair_id": 1,
    "language": "C",
    "vulnerable_code": "void copy(char *d, char *s) { strcpy(d, s); }",
    "patched_code": "void copy(char *d, char *s) { snprintf(d, 16, \"%s\", s); }",
    "vulnerable_code_sha256": "...",
    "patched_code_sha256": "..."
  },
  "candidates": [{
    "function_id": 1,
    "project_id": 1,
    "language": "C",
    "file_path": "src/main.c",
    "name": "vulnerable_copy",
    "qualified_name": "vulnerable_copy",
    "start_line": 4,
    "end_line": 8,
    "code": "...",
    "code_sha256": "..."
  }]
}
```

`task_type` 只允许 `vulnerability_localization` 和 `patch_localization`。前者定义方向分数为 `s_fd - s_fp`，后者为 `s_fp - s_fd`。本阶段只定义这些输出语义，不生成 similarity 或 margin 数值。

校验规则：补丁对与所有候选语言一致；候选属于目标 Project；代码和 SHA-256 非空且匹配；候选按 function ID 升序；文件路径使用数据库相对路径和正斜杠，不包含服务器绝对路径。`serialize_pa_srank_input()` 可用于受控调试导出，但不得把内容解释为脚本、路径或可执行配置。

该协议可以在 Full 流水线 unavailable 时独立完成 dry-run 验证。验证成功只表示数据库候选满足输入契约，不表示流水线已经部署或能够执行。对应输出契约见 `pa-srank-output-protocol.md`。
