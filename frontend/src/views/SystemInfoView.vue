<script setup>
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { fetchSystemInfo } from '../api/system'

const loading = ref(false)
const info = ref(null)
const pa = computed(() => info.value?.services.pa_srank)
const statusType = (status) => status === 'ready' ? 'success' : status === 'disabled' ? 'warning' : 'danger'
async function load() {
  loading.value = true
  try { info.value = await fetchSystemInfo() }
  catch (error) { ElMessage.error(error.message) }
  finally { loading.value = false }
}
onMounted(load)
</script>

<template>
  <section v-loading="loading">
    <el-breadcrumb separator="/"><el-breadcrumb-item :to="{name:'dashboard'}">仪表盘</el-breadcrumb-item><el-breadcrumb-item>系统信息</el-breadcrumb-item></el-breadcrumb>
    <div class="page-heading"><div><h1>{{info?.system_name || 'VulnLoc'}} {{info?.system_version}}</h1><p>{{info?.description}}</p></div><el-tag type="success" size="large">正式交付版本</el-tag></div>
    <el-alert type="warning" :closable="false" :title="info?.score_notice || '所有结果均需人工复核。'"/>

    <el-card shadow="never" class="section-card" header="核心服务状态">
      <el-row v-if="info" :gutter="12" class="dashboard-grid">
        <el-col v-for="(service,key) in info.services" :key="key" :md="8" :lg="6">
          <el-card shadow="never"><div class="service-heading"><strong>{{service.name || service.framework || service.type}}</strong><el-tag :type="statusType(service.status)">{{service.status}}</el-tag></div><p class="muted">{{key}}</p></el-card>
        </el-col>
      </el-row>
    </el-card>

    <el-row :gutter="16">
      <el-col :span="12"><el-card shadow="never" class="section-card" header="未知风险初筛"><p>源码项目 → 函数提取 → Semgrep 静态规则扫描 → SimpleRiskRanker 风险排序 → 分析报告</p><p class="muted">Semgrep 提供静态规则证据；SimpleRiskRanker 输出启发式相对风险分数。</p></el-card></el-col>
      <el-col :span="12"><el-card shadow="never" class="section-card" header="已知漏洞追踪"><p>参考漏洞函数 fd + 修复函数 fp + 候选函数 → PA-SRank → Top-K 定位结果与分项证据</p><p class="muted">支持漏洞函数定位与补丁函数定位。</p></el-card></el-col>
    </el-row>

    <el-card v-if="pa" shadow="never" class="section-card" header="PA-SRank 模块">
      <el-descriptions :column="2" border>
        <el-descriptions-item label="名称">{{pa.name}}</el-descriptions-item><el-descriptions-item label="版本">{{pa.version || '—'}}</el-descriptions-item>
        <el-descriptions-item label="状态"><el-tag :type="statusType(pa.status)">{{pa.status}}</el-tag></el-descriptions-item><el-descriptions-item label="任务">漏洞函数定位、补丁函数定位</el-descriptions-item>
        <el-descriptions-item label="运行方式">Python 3.8 隔离容器</el-descriptions-item><el-descriptions-item label="分数类型">排序分数，不是漏洞概率</el-descriptions-item>
        <el-descriptions-item label="语义重排">未启用</el-descriptions-item><el-descriptions-item label="GPU">不需要</el-descriptions-item>
        <el-descriptions-item label="Smoke Test">{{pa.smoke_test_passed ? '通过' : '不可用'}}</el-descriptions-item><el-descriptions-item label="发布日期">{{info.release_date}}</el-descriptions-item>
      </el-descriptions>
    </el-card>

    <el-card shadow="never" class="section-card" header="系统局限性"><ul><li>当前重点支持 C/C++，静态规则可能误报或漏报。</li><li>PA-SRank 依赖语言兼容的 fd/fp 参考补丁对。</li><li>系统不动态执行、不自动修复上传项目，所有结果都需要人工复核。</li><li>论文评测指标不代表任意用户项目的固定准确率。</li></ul></el-card>
  </section>
</template>
