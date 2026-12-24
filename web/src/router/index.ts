import { createRouter, createWebHashHistory } from 'vue-router'
import { useSession } from '../stores/session'
import Layout from '../views/Layout.vue'

const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: '/login', component: () => import('../views/Login.vue') },
    { path: '/password', component: () => import('../views/Password.vue') },
    {
      path: '/',
      component: Layout,
      redirect: '/dashboard',
      children: [
        { path: 'dashboard', component: () => import('../views/Dashboard.vue'), meta: { title: '总览' } },
        { path: 'agents', component: () => import('../views/Agents.vue'), meta: { title: '主机', perm: 'agent:read' } },
        { path: 'alerts', component: () => import('../views/Alerts.vue'), meta: { title: '告警', perm: 'alert:read' } },
        { path: 'alerts/:id', component: () => import('../views/AlertDetail.vue'), meta: { title: '告警详情', perm: 'alert:read' } },
        { path: 'incidents', component: () => import('../views/Incidents.vue'), meta: { title: '攻击链', perm: 'alert:read' } },
        { path: 'iocs', component: () => import('../views/Iocs.vue'), meta: { title: 'IOC 情报', perm: 'ioc:read' } },
        { path: 'rules', component: () => import('../views/Rules.vue'), meta: { title: '规则', perm: 'rule:read' } },
        { path: 'allowlists', component: () => import('../views/Allowlists.vue'), meta: { title: '白名单', perm: 'allowlist:read' } },
        { path: 'notifications', component: () => import('../views/Notifications.vue'), meta: { title: '告警通知', perm: 'notification:read' } },
        { path: 'settings', component: () => import('../views/Settings.vue'), meta: { title: '用户设置' } },
        { path: 'users', component: () => import('../views/Users.vue'), meta: { title: '用户与权限', perm: 'user:demo-admin' } },
        { path: 'audit', component: () => import('../views/Audit.vue'), meta: { title: '审计', perm: 'audit:read' } },
      ],
    },
  ],
})

router.beforeEach(async (to) => {
  if (to.path === '/login') return true
  const s = useSession()
  if (!s.me && !(await s.load())) return '/login'
  if (s.me?.must_change_password && to.path !== '/password') return '/password'
  if (to.path === '/password') return true
  const p = to.meta.perm as string | undefined
  if (p && !s.can(p)) return '/dashboard'
  return true
})

export default router
