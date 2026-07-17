<script setup>
import { computed, ref } from 'vue'

const props = defineProps({ result: { type: Object, required: true }, compact: { type: Boolean, default: false } })
const expanded = ref(false)
const evidence = computed(() => props.result.evidence || props.result.explanation || {})
const findings = computed(() => evidence.value.static_findings || [])
const dangerousApis = computed(() => evidence.value.dangerous_apis || [])
const percent = (value) => `${(Number(value || 0) * 100).toFixed(1)}%`
const summary = computed(() => {
  const items = []
  if (findings.value.length) items.push(`命中 ${findings.value.length} 条静态规则证据`)
  if (dangerousApis.value.length) items.push(`危险 API：${dangerousApis.value.map(item => item.name).join('、')}`)
  if (!items.length) items.push('未发现显式静态规则证据')
  return items
})
</script>

<template>
  <div class="risk-explanation" :class="{ compact }">
    <div class="risk-score-line"><strong>相对风险分数 {{ percent(result.risk_score ?? result.score) }}</strong><el-tag type="info" size="small">不是漏洞概率</el-tag></div>
    <ul class="explanation-summary"><li v-for="item in summary" :key="item">{{ item }}</li></ul>
    <div v-if="dangerousApis.length" class="evidence-tags"><el-tag v-for="api in dangerousApis" :key="api.name" type="danger" effect="plain">{{ api.name }} × {{ api.count }}</el-tag></div>
    <el-button link type="primary" @click.stop="expanded = !expanded">{{ expanded ? '收起详细计算' : '查看详细计算' }}</el-button>
    <div v-if="expanded" class="explanation-detail" @click.stop>
      <el-descriptions :column="2" border size="small">
        <el-descriptions-item label="静态分析证据">{{ percent(result.static_evidence_score) }}</el-descriptions-item>
        <el-descriptions-item label="危险 API">{{ percent(result.dangerous_api_score) }}</el-descriptions-item>
        <el-descriptions-item label="复杂度">{{ percent(result.complexity_score) }}</el-descriptions-item>
        <el-descriptions-item label="函数规模">{{ percent(result.size_score) }}</el-descriptions-item>
      </el-descriptions>
      <el-table v-if="findings.length" :data="findings" size="small" class="explanation-table">
        <el-table-column prop="severity" label="级别" width="80"/><el-table-column prop="rule_id" label="规则" min-width="150"/><el-table-column prop="message" label="证据说明" min-width="180"/>
      </el-table>
      <p v-else class="muted">未发现显式静态规则证据，分数仅来自可解释代码特征。</p>
      <el-descriptions v-if="evidence.complexity" :column="2" border size="small" class="explanation-table"><el-descriptions-item label="分支数量">{{evidence.complexity.branch_count ?? 0}}</el-descriptions-item><el-descriptions-item label="逻辑运算符">{{evidence.complexity.logical_operator_count ?? 0}}</el-descriptions-item></el-descriptions>
    </div>
  </div>
</template>
