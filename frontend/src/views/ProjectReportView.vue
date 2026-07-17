<script setup>
import { onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { fetchProjectReport, findingsCsvUrl, reportJsonUrl, reportPrintUrl } from '../api/reports'
import RiskExplanation from '../components/RiskExplanation.vue'
import PASRankStatus from '../components/PASRankStatus.vue'

const route = useRoute(); const projectId = route.params.id
const loading = ref(false); const error = ref(''); const report = ref(null)
const open = (url) => window.open(url, '_blank', 'noopener')
async function load() { loading.value = true; error.value = ''; try { report.value = await fetchProjectReport(projectId) } catch (e) { error.value = e.message } finally { loading.value = false } }
onMounted(load)
</script>

<template>
  <section v-loading="loading">
    <el-breadcrumb separator="/"><el-breadcrumb-item :to="`/projects/${projectId}`">项目详情</el-breadcrumb-item><el-breadcrumb-item>分析报告</el-breadcrumb-item></el-breadcrumb>
    <div class="page-heading"><div><h1>{{ report?.project.name || '项目分析报告' }}</h1><p>可解释静态分析与函数风险排序汇总</p></div><div class="heading-actions"><el-button @click="open(reportJsonUrl(projectId))">下载 JSON</el-button><el-button @click="open(findingsCsvUrl(projectId))">下载发现 CSV</el-button><el-button type="primary" @click="open(reportPrintUrl(projectId))">打印报告</el-button></div></div>
    <el-alert v-if="error" type="error" :title="error" show-icon :closable="false" />
    <template v-if="report">
      <el-alert type="info" :closable="false" title="score 是排序分数，不是漏洞概率；报告用于辅助安全审计，不能替代人工确认。" />
      <el-row :gutter="16" class="dashboard-grid"><el-col :span="8"><el-card shadow="never"><el-statistic title="源文件" :value="report.source_summary.source_file_count" /></el-card></el-col><el-col :span="8"><el-card shadow="never"><el-statistic title="函数" :value="report.function_summary.function_count" /></el-card></el-col><el-col :span="8"><el-card shadow="never"><el-statistic title="静态发现" :value="report.scan_summary?.finding_count || 0" /></el-card></el-col></el-row>
      <el-card shadow="never" class="section-card" header="严重级别统计"><el-tag v-for="(value,key) in report.severity_summary" :key="key" class="severity-tag">{{ key }}：{{ value }}</el-tag><el-empty v-if="!Object.keys(report.severity_summary).length" description="暂无静态发现" /></el-card>
      <el-card shadow="never" class="section-card" header="Top 风险发现"><el-table v-if="report.top_findings.length" :data="report.top_findings"><el-table-column prop="severity" label="级别" width="100"/><el-table-column prop="rule_id" label="规则" min-width="180"/><el-table-column prop="message" label="说明" min-width="260"/><el-table-column prop="file_path" label="文件" min-width="180"/><el-table-column label="位置" width="100"><template #default="s">{{s.row.start_line}}–{{s.row.end_line}}</template></el-table-column></el-table><el-empty v-else description="暂无静态发现"/></el-card>
      <el-card shadow="never" class="section-card report-ranking" header="Top-K 函数排序"><el-table v-if="report.top_ranked_functions.length" :data="report.top_ranked_functions"><el-table-column prop="rank" label="排名" width="70"/><el-table-column prop="function_name" label="函数" min-width="140"/><el-table-column prop="file_path" label="文件" min-width="160" show-overflow-tooltip/><template v-if="report.ranking_summary?.ranker_type === 'pa-srank'"><el-table-column prop="risk_score" label="排序分数 score" width="130"/><el-table-column label="fd_similarity" width="120"><template #default="s">{{s.row.explanation.fd_similarity}}</template></el-table-column><el-table-column label="fp_similarity" width="120"><template #default="s">{{s.row.explanation.fp_similarity}}</template></el-table-column><el-table-column label="directional_difference" width="170"><template #default="s">{{s.row.explanation.directional_difference}}</template></el-table-column><el-table-column label="removed_fragment_evidence" width="200"><template #default="s">{{s.row.explanation.removed_fragment_evidence}}</template></el-table-column><el-table-column label="added_fragment_evidence" width="190"><template #default="s">{{s.row.explanation.added_fragment_evidence}}</template></el-table-column></template><el-table-column v-else label="解释" min-width="390"><template #default="s"><RiskExplanation :result="s.row" compact /></template></el-table-column></el-table><el-empty v-else description="暂无排序结果，报告结构仍然有效"/></el-card>
      <el-card shadow="never" class="section-card" header="PA-SRank 与局限性"><PASRankStatus :status="report.pa_srank_pipeline_status"/><ul><li v-for="item in report.limitations" :key="item">{{item}}</li></ul><p class="muted">生成时间：{{new Date(report.generated_at).toLocaleString('zh-CN')}} · 版本：{{report.app_version}}</p></el-card>
    </template>
  </section>
</template>
