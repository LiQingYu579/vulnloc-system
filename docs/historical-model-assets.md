# PA-SRank 历史实验资产说明

- `best_pa_tscmn_v3.pt`：CVEfixes、D=20 的早期 PA-TSCMN 实验资产，不进入正式系统。
- `pairaware_neural_ranker_d500_v1/best_model.pt`：MegaVul 神经 Pair-Aware 实验分支，验证效果未达到正式接入要求，不进入正式系统。
- learned state classifier：AUC 与 Balanced Accuracy 接近随机，不进入正式系统。
- CodeBERT：仅保留为可选的任务相关实验插件，第一版默认关闭。

这些记录用于区分历史实验与正式部署边界，不代表系统已集成相关资产。最终部署包将在 PA-SRank Full 配置和同源消融冻结后生成。
