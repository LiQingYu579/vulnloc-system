# 阶段九一键演示

## 页面一键演示

阶段十可直接在仪表盘点击“一键创建演示项目”。前端调用 `POST /api/demo/seed`；后端使用镜像内 `backend/demo_assets` 受控资源并复用现有服务。重复点击返回同名已有项目，不无限创建，不生成 PA-SRank 假结果。命令行脚本仍可使用。

演示项目只包含用于 Tree-sitter 提取和 Semgrep 静态扫描的无害 C/C++ 文本，不编译或执行源码。

```powershell
.\scripts\create-demo-zip.ps1
.\scripts\seed-demo.ps1
.\scripts\seed-demo.ps1 -RunSemgrep -RunRanking
```

脚本通过 REST API 创建或复用演示项目、上传 ZIP 并提取函数，不直接写数据库，不生成 PA-SRank 假结果。访问 `http://localhost:8080/dashboard`，再从项目详情进入分析报告。也可只生成 ZIP 后手工上传。
