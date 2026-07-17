<script setup>
import { onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { createProject, fetchProjects } from '../api/projects'

const router = useRouter()
const projects = ref([])
const loading = ref(false)
const creating = ref(false)
const dialogVisible = ref(false)
const form = reactive({ name: '', description: '' })

const formatDate = (value) => (value ? new Date(value).toLocaleString('zh-CN') : '—')

async function loadProjects() {
  loading.value = true
  try {
    projects.value = await fetchProjects()
  } catch (error) {
    ElMessage.error(error.message)
  } finally {
    loading.value = false
  }
}

async function submitProject() {
  if (!form.name.trim()) {
    ElMessage.warning('请输入项目名称')
    return
  }
  creating.value = true
  try {
    await createProject({ name: form.name, description: form.description || null })
    dialogVisible.value = false
    form.name = ''
    form.description = ''
    ElMessage.success('项目创建成功')
    await loadProjects()
  } catch (error) {
    ElMessage.error(error.message)
  } finally {
    creating.value = false
  }
}

onMounted(loadProjects)
</script>

<template>
  <section>
    <div class="page-heading">
      <div>
        <h1>项目列表</h1>
        <p>创建 C/C++ 代码分析项目，并进入详情页上传源码 ZIP。</p>
      </div>
      <el-button type="primary" @click="dialogVisible = true">新建项目</el-button>
    </div>

    <el-card v-loading="loading" shadow="never">
      <el-table v-if="projects.length" :data="projects" @row-click="(row) => router.push(`/projects/${row.id}`)">
        <el-table-column prop="name" label="项目名称" min-width="180" />
        <el-table-column prop="description" label="项目描述" min-width="260" show-overflow-tooltip>
          <template #default="scope">{{ scope.row.description || '—' }}</template>
        </el-table-column>
        <el-table-column prop="source_file_count" label="源文件数" width="110" />
        <el-table-column prop="function_count" label="函数数" width="100" />
        <el-table-column label="创建时间" width="190">
          <template #default="scope">{{ formatDate(scope.row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="100">
          <template #default="scope">
            <el-button link type="primary" @click.stop="router.push(`/projects/${scope.row.id}`)">查看</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-empty v-else-if="!loading" description="暂无项目，请先新建项目" />
    </el-card>

    <el-dialog v-model="dialogVisible" title="新建项目" width="520px">
      <el-form label-position="top">
        <el-form-item label="项目名称" required>
          <el-input v-model="form.name" maxlength="255" placeholder="例如：C 语言安全样例" />
        </el-form-item>
        <el-form-item label="项目描述">
          <el-input v-model="form.description" type="textarea" :rows="3" placeholder="简要说明源码用途" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="creating" @click="submitProject">创建</el-button>
      </template>
    </el-dialog>
  </section>
</template>
