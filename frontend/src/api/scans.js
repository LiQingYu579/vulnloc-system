import http from './http'

export const runSemgrepScan = (projectId) => http.post(`/projects/${projectId}/scans/semgrep`, null, { timeout: 180000 }).then(({ data }) => data)
export const fetchProjectScans = (projectId, params = {}) => http.get(`/projects/${projectId}/scans`, { params }).then(({ data }) => data)
export const fetchScan = (scanId) => http.get(`/scans/${scanId}`).then(({ data }) => data)
export const fetchFindings = (scanId, params) => http.get(`/scans/${scanId}/findings`, { params }).then(({ data }) => data)
export const fetchFindingDetail = (findingId) => http.get(`/findings/${findingId}`).then(({ data }) => data)
