<script setup>
defineProps({ status: { type: Object, default: () => ({ lifecycle_state: 'not_installed', execution_enabled: false }) }, compact: Boolean })
</script>

<template>
  <div class="pa-status">
    <div><strong>PA-SRank MegaVul</strong><el-tag :type="status.execution_enabled ? 'success' : 'danger'" class="pa-tag">{{ status.lifecycle_state }}</el-tag></div>
    <p v-if="status.lifecycle_state === 'ready' && status.execution_enabled" class="muted">PA-SRank MegaVul {{ status.pipeline_version }}已就绪，可执行漏洞函数定位和补丁函数定位。</p>
    <p v-else class="muted">{{ status.lifecycle_state === 'research_not_frozen' ? 'PA-SRank 尚未冻结，当前不可执行正式排序。' : 'PA-SRank 运行时当前不可用，正式排序暂不可执行。' }}</p>
    <el-descriptions v-if="!compact" :column="1" border size="small" class="section-card">
      <el-descriptions-item label="名称">PA-SRank MegaVul</el-descriptions-item>
      <el-descriptions-item label="版本">{{ status.pipeline_version || '—' }}</el-descriptions-item>
      <el-descriptions-item label="状态">{{ status.lifecycle_state }}</el-descriptions-item>
      <el-descriptions-item label="可执行">{{ status.execution_enabled ? '是' : '否' }}</el-descriptions-item>
      <el-descriptions-item label="运行时">Python 3.8 隔离容器</el-descriptions-item>
      <el-descriptions-item label="分数含义">排序分数，不是漏洞概率</el-descriptions-item>
      <el-descriptions-item v-if="status.unavailable_reason" label="不可用原因">{{ status.unavailable_reason }}</el-descriptions-item>
    </el-descriptions>
  </div>
</template>
