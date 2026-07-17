<script setup>
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { fetchDashboardSummary, fetchRecentActivities } from '../api/dashboard'
import { seedDemo } from '../api/demo'
import PASRankStatus from '../components/PASRankStatus.vue'

const router = useRouter()
const loading = ref(false)
const error = ref('')
const summary = ref(null)
const activities = ref([])
const seeding = ref(false)
const guideDismissed = ref(localStorage.getItem('vulnloc_guide_dismissed') === 'true')
const metrics = [
  ['project_count', '项目数量'], ['source_file_count', '源文件数量'], ['function_count', '函数数量'],
  ['scan_count', '扫描数量'], ['finding_count', '风险发现数量'], ['high_risk_finding_count', '高风险发现'],
  ['ranking_task_count', '排序任务'], ['reference_patch_pair_count', '参考补丁对'],
]
const formatDate = (value) => value ? new Date(value).toLocaleString('zh-CN') : '—'
async function load() {
  loading.value = true; error.value = ''
  try { [summary.value, activities.value] = await Promise.all([fetchDashboardSummary(), fetchRecentActivities({ limit: 20 })]) }
  catch (e) { error.value = e.message }
  finally { loading.value = false }
}
function dismissGuide() { guideDismissed.value = true; localStorage.setItem('vulnloc_guide_dismissed', 'true') }
async function createDemo() {
  seeding.value = true
  try {
    const result = await seedDemo({ run_semgrep: true, run_ranking: true })
    ElMessage.success(result.created ? '演示项目已创建并完成可用分析步骤' : '演示项目已存在，已打开现有项目')
    router.push(result.ranking_completed ? result.report_url : `/projects/${result.project_id}`)
  } catch (e) { ElMessage.error(e.message) }
  finally { seeding.value = false }
}
onMounted(load)
</script>

<template>
  <section v-loading="loading">
    <div class="page-heading"><div><h1>系统仪表盘</h1><p>系统数据概览与最近业务操作</p></div><div class="heading-actions"><el-button @click="router.push('/guide')">查看使用说明</el-button><el-button type="primary" :loading="seeding" @click="createDemo">一键创建演示项目</el-button><el-button @click="load">刷新</el-button></div></div>
    <el-alert v-if="error" type="error" :title="error" show-icon :closable="false" />
    <el-card v-if="summary?.project_count === 0 && !guideDismissed" shadow="never" class="welcome-card">
      <div><h2>第一次使用 VulnLoc？</h2><p>上传源码 → 提取函数 → 静态分析 → 风险排序 → 查看报告</p></div>
      <div class="heading-actions"><el-button @click="router.push('/projects')">创建空白项目</el-button><el-button type="primary" :loading="seeding" @click="createDemo">一键创建演示项目</el-button><el-button link @click="dismissGuide">暂不提示</el-button></div>
    </el-card>
    <el-row v-if="summary" :gutter="16" class="dashboard-grid">
      <el-col v-for="metric in metrics" :key="metric[0]" :xs="12" :sm="8" :md="6">
        <el-card shadow="never"><el-statistic :title="metric[1]" :value="summary[metric[0]]" /></el-card>
      </el-col>
    </el-row>
    <el-card v-if="summary" shadow="never" class="section-card"><PASRankStatus :status="summary.pa_srank" /></el-card>
    <el-card shadow="never" class="section-card" header="最近操作">
      <el-table v-if="activities.length" :data="activities" @row-click="row => row.project_id && router.push(`/projects/${row.project_id}`)">
        <el-table-column label="时间" width="180"><template #default="s">{{ formatDate(s.row.created_at) }}</template></el-table-column>
        <el-table-column prop="event_type" label="事件类型" width="150" />
        <el-table-column prop="action" label="操作" width="150" />
        <el-table-column label="状态" width="110"><template #default="s"><el-tag :type="s.row.status === 'failed' ? 'danger' : s.row.status === 'succeeded' ? 'success' : 'warning'">{{ s.row.status }}</el-tag></template></el-table-column>
        <el-table-column prop="summary" label="摘要" min-width="240" />
        <el-table-column label="项目" min-width="140"><template #default="s">{{ s.row.project_name || (s.row.project_id ? `#${s.row.project_id}` : '系统') }}</template></el-table-column>
        <el-table-column label="Request ID" width="130"><template #default="s"><code>{{ s.row.request_id ? `${s.row.request_id.slice(0, 10)}…` : '—' }}</code></template></el-table-column>
      </el-table>
      <el-empty v-else-if="!loading" description="暂无操作记录" />
    </el-card>
  </section>
</template>
