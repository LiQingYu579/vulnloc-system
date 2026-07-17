import http from './http'

export const seedDemo = (params = {}) => http.post('/demo/seed', null, { params, timeout: 240000 }).then(({ data }) => data)
