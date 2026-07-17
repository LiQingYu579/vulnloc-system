import http from './http'

export const fetchProjects = () => http.get('/projects').then(({ data }) => data)

export const createProject = (payload) => http.post('/projects', payload).then(({ data }) => data)

export const fetchProject = (projectId) => http.get(`/projects/${projectId}`).then(({ data }) => data)

export const fetchProjectFiles = (projectId) =>
  http.get(`/projects/${projectId}/files`).then(({ data }) => data)

export const uploadProjectArchive = (projectId, file, onProgress) => {
  const formData = new FormData()
  formData.append('file', file)
  return http
    .post(`/projects/${projectId}/upload`, formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 120000,
      onUploadProgress: (event) => {
        if (event.total) onProgress(Math.round((event.loaded * 100) / event.total))
      },
    })
    .then(({ data }) => data)
}
