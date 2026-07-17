<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { extractProjectFunctions, fetchFunctionDetail, fetchProjectFunctions } from '../api/functions'
import { fetchProject, fetchProjectFiles, uploadProjectArchive } from '../api/projects'
import { fetchProjectScans, runSemgrepScan } from '../api/scans'
import { createPASRanking, createSimpleRanking, fetchProjectRankings, fetchRankers, fetchPASRankStatus, validatePASRankInput } from '../api/rankings'
import { fetchReferencePairs } from '../api/referencePairs'
import { fetchWorkflowStatus } from '../api/workflow'
import PASRankStatus from '../components/PASRankStatus.vue'

const route = useRoute()
const router = useRouter()
const projectId = computed(() => route.params.projectId)
const project = ref(null)
const sourceFiles = ref([])
const loading = ref(false)
const uploading = ref(false)
const uploadProgress = ref(0)
const uploadResult = ref(null)
const selectedFile = ref(null)

const extracting = ref(false)
const extractionResult = ref(null)
const functionLoading = ref(false)
const functions = ref([])
const functionTotal = ref(0)
const functionQuery = reactive({ keyword: '', language: '', page: 1, limit: 20 })
const drawerVisible = ref(false)
const detailLoading = ref(false)
const functionDetail = ref(null)
const scanning = ref(false)
const scans = ref([])
const scanLoading = ref(false)
const rankingDialog = ref(false)
const ranking = ref(false)
const rankings = ref([])
const rankingLoading = ref(false)
const rankers = ref([])
const rankingForm = reactive({ ranker_type: 'simple-risk', scan_task_id: null, use_static_scan: true, top_k: 20 })
const paStatus = ref(null)
const referencePairs = ref([])
const paValidation = ref(null)
const validatingPA = ref(false)
const paForm = reactive({ reference_patch_pair_id: null, task_type: 'vulnerability', top_k: 20 })
const workflow = ref(null)
const workflowLoading = ref(false)

const formatDate = (value) => (value ? new Date(value).toLocaleString('zh-CN') : '—')
const formatBytes = (value) => {
  if (value < 1024) return `${value} B`
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`
  return `${(value / 1024 / 1024).toFixed(1)} MB`
}

async function loadProject() {
  loading.value = true
  try {
    const [detail, files] = await Promise.all([
      fetchProject(projectId.value),
      fetchProjectFiles(projectId.value),
    ])
    project.value = detail
    sourceFiles.value = files
  } catch (error) {
    ElMessage.error(error.message)
  } finally {
    loading.value = false
  }
}
async function loadWorkflow() { workflowLoading.value = true; try { workflow.value = await fetchWorkflowStatus(projectId.value) } catch (error) { ElMessage.error(error.message) } finally { workflowLoading.value = false } }
function runRecommended() {
  const key = workflow.value?.recommended_action?.key
  if (key === 'view_report') return router.push(workflow.value.recommended_action.route)
  if (key === 'extract_functions') return submitExtraction()
  if (key === 'run_scan') return submitScan()
  if (key === 'run_ranking') return openRankingDialog()
  document.getElementById('upload-source')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
}

async function loadFunctions() {
  functionLoading.value = true
  try {
    const result = await fetchProjectFunctions(projectId.value, {
      skip: (functionQuery.page - 1) * functionQuery.limit,
      limit: functionQuery.limit,
      keyword: functionQuery.keyword || undefined,
      language: functionQuery.language || undefined,
    })
    functions.value = result.items
    functionTotal.value = result.total
  } catch (error) {
    ElMessage.error(error.message)
  } finally {
    functionLoading.value = false
  }
}

function applyFunctionFilters() {
  functionQuery.page = 1
  loadFunctions()
}

function selectArchive(uploadFile) {
  selectedFile.value = uploadFile.raw
  uploadResult.value = null
}

async function submitUpload() {
  if (!selectedFile.value) {
    ElMessage.warning('请先选择 ZIP 文件')
    return
  }
  uploading.value = true
  uploadProgress.value = 0
  try {
    uploadResult.value = await uploadProjectArchive(projectId.value, selectedFile.value, (value) => {
      uploadProgress.value = value
    })
    extractionResult.value = null
    selectedFile.value = null
    ElMessage.success('源码包上传并入库成功')
    await Promise.all([loadProject(), loadFunctions(), loadWorkflow()])
  } catch (error) {
    ElMessage.error(error.message)
  } finally {
    uploading.value = false
  }
}

async function submitExtraction() {
  extracting.value = true
  try {
    extractionResult.value = await extractProjectFunctions(projectId.value)
    ElMessage.success(`已提取 ${extractionResult.value.function_count} 个函数`)
    functionQuery.page = 1
    await Promise.all([loadProject(), loadFunctions(), loadWorkflow()])
  } catch (error) {
    ElMessage.error(error.message)
  } finally {
    extracting.value = false
  }
}

async function openFunction(row) {
  drawerVisible.value = true
  detailLoading.value = true
  functionDetail.value = null
  try {
    functionDetail.value = await fetchFunctionDetail(row.id)
  } catch (error) {
    ElMessage.error(error.message)
    drawerVisible.value = false
  } finally {
    detailLoading.value = false
  }
}

async function loadScans() {
  scanLoading.value = true
  try { scans.value = (await fetchProjectScans(projectId.value, { limit: 20 })).items }
  catch (error) { ElMessage.error(error.message) }
  finally { scanLoading.value = false }
}

async function submitScan() {
  scanning.value = true
  try {
    const task = await runSemgrepScan(projectId.value)
    ElMessage.success('Semgrep 静态分析完成')
    router.push(`/scans/${task.id}/results`)
  } catch (error) {
    if (error.message.includes('Semgrep')) ElMessage.error('当前环境未安装或未启用 Semgrep')
    else if (error.message.includes('正在运行')) ElMessage.warning('该项目已有扫描任务正在运行')
    else ElMessage.error(error.message)
    await loadScans()
  } finally { scanning.value = false }
}

async function loadRankings() {
  rankingLoading.value = true
  try { rankings.value = (await fetchProjectRankings(projectId.value, { limit: 20 })).items }
  catch (error) { ElMessage.error(error.message) }
  finally { rankingLoading.value = false }
}

async function openRankingDialog() {
  try {
    const [rankerData,status,pairs] = await Promise.all([fetchRankers(),fetchPASRankStatus(),fetchReferencePairs({limit:200})])
    rankers.value = rankerData
    paStatus.value = status
    referencePairs.value = pairs.items
    paValidation.value = null
    rankingForm.scan_task_id = null
    rankingForm.use_static_scan = true
    rankingDialog.value = true
  } catch (error) { ElMessage.error(error.message) }
}

async function validatePAInput() {
  if (!paForm.reference_patch_pair_id) { ElMessage.warning('请选择参考补丁函数对'); return }
  validatingPA.value = true
  try { paValidation.value = await validatePASRankInput(projectId.value, paForm); ElMessage.success('PA-SRank 输入协议验证成功'); await loadWorkflow() }
  catch (error) { ElMessage.error(error.message) }
  finally { validatingPA.value = false }
}

async function submitRanking() {
  ranking.value = true
  try {
    const response = rankingForm.ranker_type === 'pa-srank'
      ? await createPASRanking(projectId.value, paForm)
      : await createSimpleRanking(projectId.value, {
          scan_task_id: rankingForm.use_static_scan ? rankingForm.scan_task_id : null,
          use_static_scan: rankingForm.use_static_scan,
          top_k: rankingForm.top_k,
        })
    ElMessage.success('函数风险排序计算完成')
    rankingDialog.value = false
    router.push(`/rankings/${response.task.id}/results`)
  } catch (error) { ElMessage.error(error.message); await loadRankings() }
  finally { ranking.value = false }
}

onMounted(() => Promise.all([loadProject(), loadFunctions(), loadScans(), loadRankings(), loadWorkflow()]))
</script>

<template>
  <section v-loading="loading">
    <el-breadcrumb separator="/">
      <el-breadcrumb-item :to="{ name: 'projects' }">项目列表</el-breadcrumb-item>
      <el-breadcrumb-item>项目详情</el-breadcrumb-item>
    </el-breadcrumb>

    <template v-if="project">
      <div class="page-heading">
        <div>
          <h1>{{ project.name }}</h1>
          <p>{{ project.description || '暂无项目描述' }}</p>
        </div>
        <div class="heading-actions">
          <el-button @click="router.push(`/projects/${projectId}/report`)">查看分析报告</el-button>
          <el-button
            type="primary"
            :disabled="project.source_file_count === 0 || extracting"
            :loading="extracting"
            @click="submitExtraction"
          >提取函数</el-button>
          <el-button :disabled="project.source_file_count === 0 || scanning" :loading="scanning" @click="submitScan">
            {{ scanning ? '正在执行 Semgrep 静态分析，请稍候' : '执行静态分析' }}
          </el-button>
          <el-button type="success" :disabled="project.function_count === 0 || ranking" :loading="ranking" @click="openRankingDialog">生成风险排序</el-button>
        </div>
      </div>

      <el-row :gutter="16" class="summary-row">
        <el-col :span="8"><el-card shadow="never"><el-statistic title="源文件数量" :value="project.source_file_count" /></el-card></el-col>
        <el-col :span="8"><el-card shadow="never"><el-statistic title="函数数量" :value="project.function_count" /></el-card></el-col>
        <el-col :span="8"><el-card shadow="never"><div class="meta-title">创建时间</div><div class="meta-value">{{ formatDate(project.created_at) }}</div></el-card></el-col>
      </el-row>

      <el-alert class="stage-alert" title="Semgrep 规则命中仅作为辅助证据；SimpleRiskRanker 输出启发式风险分数，不代表已确认漏洞" type="info" :closable="false" show-icon />

      <el-card v-loading="workflowLoading" shadow="never" class="section-card workflow-card" header="项目分析流程">
        <div v-if="workflow" class="workflow-steps"><div v-for="step in workflow.steps" :key="step.key" class="workflow-step" :class="[`is-${step.status}`, { current: step.key === workflow.current_step }]"><span class="workflow-dot"></span><div><strong>{{step.label}}</strong><small>{{step.status}}</small></div></div></div>
        <div v-if="workflow" class="workflow-footer"><div><el-progress :percentage="workflow.progress_percent" :stroke-width="10"/><p class="muted">{{workflow.note}}</p></div><el-button type="primary" @click="runRecommended">{{workflow.recommended_action.label}}</el-button></div>
      </el-card>

      <el-alert
        v-if="extractionResult"
        class="extraction-result"
        type="success"
        :closable="false"
        :title="`函数提取完成：解析 ${extractionResult.parsed_file_count} 个文件，跳过 ${extractionResult.skipped_file_count} 个，提取 ${extractionResult.function_count} 个函数`"
      >
        <div>warning：{{ extractionResult.warning_count }}，耗时：{{ extractionResult.duration_ms }} ms</div>
        <div v-for="warning in extractionResult.warnings" :key="warning">{{ warning }}</div>
      </el-alert>

      <el-card id="upload-source" shadow="never" header="上传 C/C++ 源码 ZIP" class="section-card">
        <el-upload accept=".zip" :auto-upload="false" :limit="1" :on-change="selectArchive" :on-remove="() => (selectedFile = null)">
          <el-button>选择 ZIP 文件</el-button>
          <template #tip><div class="el-upload__tip">仅支持 ZIP，最大 50 MB；重复上传将替换源码并清空旧函数索引。</div></template>
        </el-upload>
        <el-button type="primary" :loading="uploading" class="upload-button" @click="submitUpload">上传并解析文件</el-button>
        <el-progress v-if="uploading" :percentage="uploadProgress" class="upload-progress" />
        <el-alert v-if="uploadResult" class="upload-result" type="success" :closable="false" :title="`已入库 ${uploadResult.source_file_count} 个源文件`">
          <template v-if="uploadResult.warnings.length" #default><div v-for="warning in uploadResult.warnings" :key="warning">{{ warning }}</div></template>
        </el-alert>
      </el-card>

      <el-card shadow="never" header="源文件列表" class="section-card">
        <el-table v-if="sourceFiles.length" :data="sourceFiles">
          <el-table-column prop="file_path" label="相对路径" min-width="300" show-overflow-tooltip />
          <el-table-column prop="language" label="语言" width="100" />
          <el-table-column label="文件大小" width="120"><template #default="scope">{{ formatBytes(scope.row.size_bytes) }}</template></el-table-column>
          <el-table-column prop="line_count" label="行数" width="90" />
          <el-table-column label="SHA-256" min-width="180"><template #default="scope"><code>{{ scope.row.sha256.slice(0, 16) }}…</code></template></el-table-column>
        </el-table>
        <el-empty v-else description="尚未上传源码 ZIP" />
      </el-card>

      <el-card shadow="never" header="函数级索引" class="section-card">
        <div class="function-toolbar">
          <el-input v-model="functionQuery.keyword" clearable placeholder="搜索函数名或限定名" @keyup.enter="applyFunctionFilters" />
          <el-select v-model="functionQuery.language" clearable placeholder="全部语言">
            <el-option label="C" value="C" />
            <el-option label="C++" value="C++" />
          </el-select>
          <el-button type="primary" @click="applyFunctionFilters">查询</el-button>
        </div>
        <el-table v-if="functions.length" v-loading="functionLoading" :data="functions" @row-click="openFunction">
          <el-table-column prop="name" label="函数名" min-width="140" show-overflow-tooltip />
          <el-table-column prop="qualified_name" label="限定名" min-width="180" show-overflow-tooltip />
          <el-table-column prop="signature" label="签名" min-width="260" show-overflow-tooltip />
          <el-table-column prop="file_path" label="文件路径" min-width="180" show-overflow-tooltip />
          <el-table-column prop="language" label="语言" width="80" />
          <el-table-column label="行号" width="110"><template #default="scope">{{ scope.row.start_line }}–{{ scope.row.end_line }}</template></el-table-column>
          <el-table-column prop="line_count" label="行数" width="75" />
          <el-table-column label="SHA-256" width="150"><template #default="scope"><code>{{ scope.row.code_sha256.slice(0, 12) }}…</code></template></el-table-column>
          <el-table-column label="操作" width="80"><template #default="scope"><el-button link type="primary" @click.stop="openFunction(scope.row)">查看</el-button></template></el-table-column>
        </el-table>
        <el-empty v-else-if="!functionLoading" description="暂无函数，请先上传源码并执行函数提取" />
        <div v-else class="table-loading">正在加载函数……</div>
        <el-pagination
          v-if="functionTotal"
          v-model:current-page="functionQuery.page"
          v-model:page-size="functionQuery.limit"
          class="function-pagination"
          layout="total, prev, pager, next"
          :total="functionTotal"
          @current-change="loadFunctions"
        />
      </el-card>

      <el-card shadow="never" header="扫描历史" class="section-card">
        <el-table v-if="scans.length" v-loading="scanLoading" :data="scans">
          <el-table-column prop="id" label="任务 ID" width="90" />
          <el-table-column prop="scan_type" label="类型" width="100" />
          <el-table-column label="状态" width="100"><template #default="scope"><el-tag :type="scope.row.status === 'succeeded' ? 'success' : scope.row.status === 'failed' ? 'danger' : 'warning'">{{ scope.row.status }}</el-tag></template></el-table-column>
          <el-table-column prop="finding_count" label="发现数量" width="110" />
          <el-table-column prop="mapped_function_count" label="关联函数" width="110" />
          <el-table-column label="开始时间" min-width="180"><template #default="scope">{{ formatDate(scope.row.started_at) }}</template></el-table-column>
          <el-table-column label="耗时" width="100"><template #default="scope">{{ scope.row.duration_ms ?? '—' }} ms</template></el-table-column>
          <el-table-column label="操作" width="100"><template #default="scope"><el-button link type="primary" @click="router.push(`/scans/${scope.row.id}/results`)">查看结果</el-button></template></el-table-column>
        </el-table>
        <el-empty v-else-if="!scanLoading" description="暂无扫描任务" />
      </el-card>
      <el-card shadow="never" header="排名历史" class="section-card">
        <el-table v-if="rankings.length" v-loading="rankingLoading" :data="rankings">
          <el-table-column prop="id" label="任务 ID" width="90"/>
          <el-table-column prop="ranker_type" label="Ranker" width="130"/>
          <el-table-column prop="ranker_version" label="Version" width="90"/>
          <el-table-column label="任务类型" width="120"><template #default="s">{{s.row.task_type==='vulnerability'?'漏洞函数定位':s.row.task_type==='patch'?'补丁函数定位':'通用风险排序'}}</template></el-table-column>
          <el-table-column label="参考补丁对" min-width="160" show-overflow-tooltip><template #default="s">{{s.row.reference_patch_pair || '—'}}</template></el-table-column>
          <el-table-column prop="candidate_count" label="候选函数" width="100"/>
          <el-table-column prop="top_k" label="Top-K" width="80"/>
          <el-table-column label="关联扫描" width="100"><template #default="s">{{s.row.ranker_type==='pa-srank'?'不适用':(s.row.scan_task_id || '未关联')}}</template></el-table-column>
          <el-table-column label="状态" width="100"><template #default="s"><el-tag :type="s.row.status==='succeeded'?'success':s.row.status==='failed'?'danger':'warning'">{{s.row.status}}</el-tag></template></el-table-column>
          <el-table-column label="耗时" width="100"><template #default="s">{{s.row.duration_ms??'—'}} ms</template></el-table-column>
          <el-table-column label="创建时间" min-width="180"><template #default="s">{{formatDate(s.row.created_at)}}</template></el-table-column>
          <el-table-column label="操作" width="100"><template #default="s"><el-button link type="primary" @click="router.push(`/rankings/${s.row.id}/results`)">查看结果</el-button></template></el-table-column>
        </el-table><el-empty v-else-if="!rankingLoading" description="暂无排名任务"/>
      </el-card>
    </template>

    <el-dialog v-model="rankingDialog" title="生成函数风险排序" width="560px">
      <el-form label-width="110px">
        <el-form-item label="Ranker"><el-select v-model="rankingForm.ranker_type" style="width:100%"><el-option v-for="item in rankers" :key="item.ranker_type" :label="item.available?item.display_name:`${item.display_name}（不可执行）`" :value="item.ranker_type" :disabled="!item.available"/></el-select></el-form-item>
        <template v-if="rankingForm.ranker_type === 'simple-risk'">
          <el-form-item label="Semgrep 扫描"><el-select v-model="rankingForm.scan_task_id" :disabled="!rankingForm.use_static_scan" clearable placeholder="默认最新成功扫描" style="width:100%"><el-option v-for="scan in scans.filter(s=>s.status==='succeeded')" :key="scan.id" :label="`扫描 #${scan.id}（${scan.finding_count} 条发现）`" :value="scan.id"/></el-select></el-form-item>
          <el-form-item label="使用静态扫描"><el-switch v-model="rankingForm.use_static_scan" active-text="使用" inactive-text="不使用静态扫描"/></el-form-item>
          <el-form-item label="Top-K"><el-input-number v-model="rankingForm.top_k" :min="1" :max="200"/></el-form-item>
        </template>
        <template v-else>
          <PASRankStatus :status="paStatus || undefined" />
          <el-form-item label="参考补丁对"><el-select v-model="paForm.reference_patch_pair_id" filterable placeholder="选择 fd/fp 补丁对" style="width:100%"><el-option v-for="pair in referencePairs" :key="pair.id" :label="`${pair.name}（${pair.language}）`" :value="pair.id"/></el-select></el-form-item>
          <el-form-item label="任务类型"><el-select v-model="paForm.task_type" style="width:100%"><el-option label="漏洞函数定位" value="vulnerability"/><el-option label="补丁函数定位" value="patch"/></el-select></el-form-item>
          <el-form-item label="Top-K"><el-input-number v-model="paForm.top_k" :min="1" :max="200"/></el-form-item>
          <el-form-item><el-button :loading="validatingPA" @click="validatePAInput">验证 PA-SRank 输入</el-button></el-form-item>
        </template>
      </el-form>
      <el-alert v-if="paValidation" type="success" :closable="false" title="PA-SRank 输入协议验证成功">
        <el-descriptions :column="2" border size="small" class="section-card">
          <el-descriptions-item label="项目函数总数">{{paValidation.total_function_count}}</el-descriptions-item>
          <el-descriptions-item label="兼容候选函数">{{paValidation.compatible_candidate_count}}</el-descriptions-item>
          <el-descriptions-item label="跳过的不兼容函数">{{paValidation.skipped_incompatible_count}}</el-descriptions-item>
          <el-descriptions-item label="跳过的空代码函数">{{paValidation.skipped_empty_code_count}}</el-descriptions-item>
          <el-descriptions-item label="跳过函数总数">{{paValidation.skipped_incompatible_count + paValidation.skipped_empty_code_count}}</el-descriptions-item>
          <el-descriptions-item label="输入协议版本">{{paValidation.input_protocol_version}}</el-descriptions-item>
          <el-descriptions-item label="流水线执行状态">{{paValidation.pipeline_status.execution_enabled?'可执行':'不可用'}}</el-descriptions-item>
          <el-descriptions-item label="原因" :span="2">{{paValidation.pipeline_status.unavailable_reason}}</el-descriptions-item>
        </el-descriptions>
        <div v-for="warning in paValidation.validation_warnings" :key="warning">警告：{{warning}}</div>
      </el-alert>
      <template #footer><el-button @click="rankingDialog=false">取消</el-button><el-button type="primary" :loading="ranking" @click="submitRanking">{{ranking?'正在计算函数风险排序，请稍候':'开始排序'}}</el-button></template>
    </el-dialog>

    <el-drawer v-model="drawerVisible" title="函数详情" size="58%">
      <div v-loading="detailLoading">
        <template v-if="functionDetail">
          <el-descriptions :column="2" border>
            <el-descriptions-item label="函数名">{{ functionDetail.name }}</el-descriptions-item>
            <el-descriptions-item label="限定名">{{ functionDetail.qualified_name }}</el-descriptions-item>
            <el-descriptions-item label="返回类型">{{ functionDetail.return_type || '—' }}</el-descriptions-item>
            <el-descriptions-item label="语言">{{ functionDetail.language }}</el-descriptions-item>
            <el-descriptions-item label="文件">{{ functionDetail.file_path }}</el-descriptions-item>
            <el-descriptions-item label="位置">{{ functionDetail.start_line }}:{{ functionDetail.start_column }} – {{ functionDetail.end_line }}:{{ functionDetail.end_column }}</el-descriptions-item>
            <el-descriptions-item label="签名" :span="2">{{ functionDetail.signature }}</el-descriptions-item>
            <el-descriptions-item label="SHA-256" :span="2"><code>{{ functionDetail.code_sha256 }}</code></el-descriptions-item>
          </el-descriptions>
          <h3>完整函数源码</h3>
          <pre class="function-code"><code>{{ functionDetail.code }}</code></pre>
        </template>
      </div>
    </el-drawer>
  </section>
</template>
