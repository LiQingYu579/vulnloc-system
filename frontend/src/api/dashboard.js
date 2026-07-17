import http from './http'

export const fetchDashboardSummary = () => http.get('/dashboard/summary').then(({ data }) => data)
export const fetchRecentActivities = (params = {}) => http.get('/dashboard/recent-activities', { params }).then(({ data }) => data)
