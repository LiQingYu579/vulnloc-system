import http from './http'

export const fetchWorkflowStatus = (projectId) => http.get(`/projects/${projectId}/workflow-status`).then(({ data }) => data)
