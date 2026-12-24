import axios from 'axios'
import { ElMessage } from 'element-plus'

export const http = axios.create({ baseURL: '/api/v1', withCredentials: true, timeout: 30000 })

let csrf = sessionStorage.getItem('hg_csrf') || ''
export function setCsrf(t: string) {
  csrf = t
  sessionStorage.setItem('hg_csrf', t)
}

http.interceptors.request.use((c) => {
  if (c.method && c.method.toLowerCase() !== 'get' && csrf) c.headers['X-CSRF-Token'] = csrf
  return c
})

http.interceptors.response.use(
  (r) => r,
  (e) => {
    const s = e.response?.status
    const d = e.response?.data
    const silent = !!e.config?.headers?.['X-HG-Silent']
    if (s === 401 && !location.hash.includes('/login')) {
      location.hash = '#/login'
    } else if (s === 403 && d?.error?.code === 'mfa_setup_required') {
      if (!location.hash.includes('tab=mfa')) location.hash = '#/settings?tab=mfa'
    } else if (!silent) {
      const msg = d?.error?.message || d?.error || e.message
      ElMessage.error(`${msg}${d?.request_id ? ' (' + d.request_id + ')' : ''}`)
    }
    return Promise.reject(e)
  },
)
