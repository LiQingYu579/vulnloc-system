<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { fetchFindingDetail, fetchFindings, fetchScan } from '../api/scans'

const route=useRoute(); const scanId=computed(()=>route.params.scanId)
const task=ref(null), findings=ref([]), total=ref(0), loading=ref(false), detail=ref(null), drawer=ref(false), detailLoading=ref(false)
const query=reactive({severity:'',rule_id:'',mapped_only:false,keyword:'',page:1,limit:20})
const noScannedFilesError=computed(()=>task.value?.status==='failed' && /源码目录为空|未选择任何目标文件/.test(task.value?.error_message||''))
const tagType=(s)=>s==='ERROR'?'danger':s==='WARNING'?'warning':'info'
const remediation=computed(()=>{
  const text=`${detail.value?.rule_id||''} ${detail.value?.message||''}`.toLowerCase()
  if(text.includes('strcpy')) return 'strcpy 不会检查目标缓冲区容量，可能导致缓冲区越界写入。建议人工确认目标缓冲区大小，并使用带长度限制的替代方案。'
  if(text.includes('gets')) return 'gets 无法限制输入长度，建议使用可指定缓冲区容量的输入函数，并人工检查边界处理。'
  if(text.includes('sprintf')) return 'sprintf 可能写出目标缓冲区边界，建议人工确认格式化结果长度并使用有长度限制的替代方案。'
  return '请结合调用上下文、输入来源和边界检查进行人工复核；规则命中本身不是漏洞确认结论。'
})
async function load(){loading.value=true;try{const [t,r]=await Promise.all([fetchScan(scanId.value),fetchFindings(scanId.value,{skip:(query.page-1)*query.limit,limit:query.limit,severity:query.severity||undefined,rule_id:query.rule_id||undefined,mapped_only:query.mapped_only,keyword:query.keyword||undefined})]);task.value=t;findings.value=r.items;total.value=r.total}catch(e){ElMessage.error(e.message)}finally{loading.value=false}}
function search(){query.page=1;load()}
async function open(row){drawer.value=true;detailLoading.value=true;try{detail.value=await fetchFindingDetail(row.id)}catch(e){ElMessage.error(e.message)}finally{detailLoading.value=false}}
onMounted(load)
</script>

<template><section v-loading="loading">
  <el-breadcrumb separator="/"><el-breadcrumb-item :to="{name:'projects'}">项目列表</el-breadcrumb-item><el-breadcrumb-item>扫描结果</el-breadcrumb-item></el-breadcrumb>
  <div class="page-heading"><div><h1>Semgrep 静态分析结果</h1><p>任务 ID：{{ scanId }} · 静态规则命中仅作为辅助风险证据</p></div><el-tag v-if="task" :type="task.status==='succeeded'?'success':task.status==='failed'?'danger':'warning'">{{ task.status }}</el-tag></div>
  <el-alert v-if="noScannedFilesError" class="section-card" type="error" :closable="false" title="未扫描到可分析的源码文件，请检查源码目录或扫描配置。" />
  <el-row v-if="task" :gutter="12" class="summary-row">
    <el-col v-for="item in [['扫描文件',task.files_scanned],['发现数量',task.finding_count],['关联函数',task.mapped_function_count],['Warning',task.warning_count]]" :key="item[0]" :span="6"><el-card shadow="never"><el-statistic :title="item[0]" :value="item[1]" /></el-card></el-col>
  </el-row>
  <el-descriptions v-if="task" :column="3" border><el-descriptions-item label="Semgrep 版本">{{ task.semgrep_version||'—' }}</el-descriptions-item><el-descriptions-item label="规则来源">{{ task.rule_source }}</el-descriptions-item><el-descriptions-item label="耗时">{{ task.duration_ms??'—' }} ms</el-descriptions-item><el-descriptions-item v-if="task.error_message" label="失败原因" :span="3">{{ task.error_message }}</el-descriptions-item></el-descriptions>
  <el-card shadow="never" header="静态分析证据" class="section-card">
    <div class="finding-toolbar"><el-select v-model="query.severity" clearable placeholder="全部级别"><el-option label="ERROR" value="ERROR"/><el-option label="WARNING" value="WARNING"/><el-option label="INFO" value="INFO"/></el-select><el-input v-model="query.rule_id" clearable placeholder="规则 ID"/><el-input v-model="query.keyword" clearable placeholder="消息、规则、路径或函数" @keyup.enter="search"/><el-checkbox v-model="query.mapped_only">仅已关联函数</el-checkbox><el-button type="primary" @click="search">查询</el-button></div>
    <el-table v-if="findings.length" :data="findings" @row-click="open"><el-table-column label="级别" width="100"><template #default="s"><el-tag :type="tagType(s.row.severity)">{{ s.row.severity }}</el-tag></template></el-table-column><el-table-column prop="rule_id" label="规则" min-width="220" show-overflow-tooltip/><el-table-column prop="message" label="消息" min-width="260" show-overflow-tooltip/><el-table-column prop="file_path" label="文件" min-width="180" show-overflow-tooltip/><el-table-column prop="function_name" label="函数" width="140"><template #default="s">{{ s.row.function_name||'未关联' }}</template></el-table-column><el-table-column label="行号" width="100"><template #default="s">{{ s.row.start_line }}–{{ s.row.end_line }}</template></el-table-column><el-table-column prop="category" label="类别" width="100"/><el-table-column prop="confidence" label="置信度" width="100"/><el-table-column label="操作" width="80"><template #default="s"><el-button link type="primary" @click.stop="open(s.row)">详情</el-button></template></el-table-column></el-table>
    <el-empty v-else description="当前筛选条件下没有静态规则命中"/><el-pagination v-if="total" v-model:current-page="query.page" class="function-pagination" layout="total,prev,pager,next" :page-size="query.limit" :total="total" @current-change="load"/>
  </el-card>
  <el-drawer v-model="drawer" title="静态证据详情" size="58%"><div v-loading="detailLoading"><template v-if="detail"><el-alert title="静态规则命中仅作为风险证据，需结合程序上下文进一步人工确认。" type="warning" :closable="false"/><el-descriptions :column="2" border class="section-card"><el-descriptions-item label="规则 ID">{{detail.rule_id}}</el-descriptions-item><el-descriptions-item label="严重级别"><el-tag :type="tagType(detail.severity)">{{detail.severity}}</el-tag></el-descriptions-item><el-descriptions-item label="风险说明" :span="2">{{detail.message}}</el-descriptions-item><el-descriptions-item label="文件路径">{{detail.file_path}}</el-descriptions-item><el-descriptions-item label="行号">{{detail.start_line}}:{{detail.start_column}}–{{detail.end_line}}:{{detail.end_column}}</el-descriptions-item><el-descriptions-item label="关联函数">{{detail.function_name||'未关联到函数'}}</el-descriptions-item><el-descriptions-item label="置信度">{{detail.confidence||'未提供'}}</el-descriptions-item><el-descriptions-item label="CWE">{{detail.cwe||'—'}}</el-descriptions-item><el-descriptions-item label="类别">{{detail.category||'—'}}</el-descriptions-item></el-descriptions><el-card shadow="never" class="section-card" header="处置建议"><p>{{remediation}}</p></el-card><h3>有限代码位置摘要</h3><pre class="function-code finding-snippet"><code>{{detail.code_snippet||'无代码片段'}}</code></pre></template></div></el-drawer>
</section></template>
