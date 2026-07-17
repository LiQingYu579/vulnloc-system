import http from './http'

export const fetchProjectReport = (projectId) => http.get(`/projects/${projectId}/report`).then(({ data }) => data)
export const reportJsonUrl = (projectId) => `/api/projects/${projectId}/report/export.json`
export const findingsCsvUrl = (projectId) => `/api/projects/${projectId}/findings/export.csv`
export const reportPrintUrl = (projectId) => `/api/projects/${projectId}/report/print`
