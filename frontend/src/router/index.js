import { createRouter, createWebHistory } from 'vue-router'

import ProjectDetailView from '../views/ProjectDetailView.vue'
import ProjectListView from '../views/ProjectListView.vue'
import ScanResultView from '../views/ScanResultView.vue'
import RankingResultView from '../views/RankingResultView.vue'
import ReferencePairListView from '../views/ReferencePairListView.vue'
import ReferencePairDetailView from '../views/ReferencePairDetailView.vue'
import DashboardView from '../views/DashboardView.vue'
import ProjectReportView from '../views/ProjectReportView.vue'
import GuideView from '../views/GuideView.vue'
import SystemInfoView from '../views/SystemInfoView.vue'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', redirect: '/projects' },
    { path: '/projects', name: 'projects', component: ProjectListView },
    { path: '/dashboard', name: 'dashboard', component: DashboardView },
    { path: '/guide', name: 'guide', component: GuideView },
    { path: '/system-info', name: 'system-info', component: SystemInfoView },
    { path: '/projects/:projectId', name: 'project-detail', component: ProjectDetailView },
    { path: '/projects/:id/report', name: 'project-report', component: ProjectReportView },
    { path: '/scans/:scanId/results', name: 'scan-results', component: ScanResultView },
    { path: '/rankings/:rankingId/results', name: 'ranking-results', component: RankingResultView },
    { path: '/reference-pairs', name: 'reference-pairs', component: ReferencePairListView },
    { path: '/reference-pairs/:pairId', name: 'reference-pair-detail', component: ReferencePairDetailView },
  ],
})

export default router
