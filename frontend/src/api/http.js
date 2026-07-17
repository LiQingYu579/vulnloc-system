import axios from 'axios'

const http = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || '/api',
  timeout: 10000,
})

http.interceptors.response.use(
  (response) => response,
  (error) => {
    const message = error.response?.data?.error?.message || error.response?.data?.detail || (error.request && !error.response ? '无法连接后端服务' : error.message) || '请求失败'
    return Promise.reject(new Error(typeof message === 'string' ? message : '请求参数错误'))
  },
)

export default http
