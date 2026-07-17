import http from './http'

export const fetchSystemInfo = () => http.get('/system/info').then(({ data }) => data)
