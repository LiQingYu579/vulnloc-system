import http from './http'

export const extractProjectFunctions = (projectId) =>
  http.post(`/projects/${projectId}/functions/extract`, null, { timeout: 120000 }).then(({ data }) => data)

export const fetchProjectFunctions = (projectId, params) =>
  http.get(`/projects/${projectId}/functions`, { params }).then(({ data }) => data)

export const fetchFunctionDetail = (functionId) =>
  http.get(`/functions/${functionId}`).then(({ data }) => data)
