import { defineStore } from 'pinia'
import { http, setCsrf } from '../api/http'

export interface Me {
  id: string
  username: string
  display_name?: string
  roles: string[]
  permissions: string[]
  must_change_password?: boolean
  csrf_token?: string
}

export const useSession = defineStore('session', {
  state: () => ({ me: null as Me | null }),
  actions: {
    async load() {
      try {
        const r = await http.get('/auth/me', { headers: { 'X-HG-Silent': '1' } })
        this.me = r.data.user || r.data
        if (r.data.csrf_token) setCsrf(r.data.csrf_token)
      } catch {
        this.me = null
      }
      return this.me
    },
    async login(username: string, pw: string, captcha_id = '', captcha_code = '', otp_code = '') {
      const r = await http.post('/auth/login', { username, password: pw, captcha_id, captcha_code, otp_code })
      setCsrf(r.data.csrf_token)
      this.me = r.data.user
    },
    async logout() {
      await http.post('/auth/logout').catch(() => undefined)
      this.me = null
    },
    can(p: string) {
      return !!this.me?.permissions?.includes(p)
    },
  },
})
