import http from './http'

export const fetchRankers = () => http.get('/rankers').then((r) => r.data)
export const createSimpleRanking = (projectId, data) => http.post(`/projects/${projectId}/rankings/simple`, data).then((r) => r.data)
export const fetchProjectRankings = (projectId, params = {}) => http.get(`/projects/${projectId}/rankings`, { params }).then((r) => r.data)
export const fetchRanking = (rankingId) => http.get(`/rankings/${rankingId}`).then((r) => r.data)
export const fetchRankingResults = (rankingId, params = {}) => http.get(`/rankings/${rankingId}/results`, { params }).then((r) => r.data)
export const fetchRankResultDetail = (resultId) => http.get(`/rank-results/${resultId}`).then((r) => r.data)
export const fetchPASRankStatus = () => http.get('/pipelines/pa-srank/status').then((r) => r.data)
export const validatePASRankInput = (projectId, data) => http.post(`/projects/${projectId}/rankings/pa-srank/validate`, data).then((r) => r.data)
export const createPASRanking = (projectId, data) => http.post(`/projects/${projectId}/rankings/pa-srank`, data).then((r) => r.data)
