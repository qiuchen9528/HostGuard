<template>
  <div class="shell" :class="{ collapsed }">
    <aside class="side" aria-label="主导航">
      <div class="brand">
        <span class="logo" aria-hidden="true"><el-icon :size="20"><Lock /></el-icon></span>
        <span v-if="!collapsed" class="name">HostGuard</span>
      </div>
      <nav class="menu">
        <el-tooltip v-for="m in menus" :key="m.path" :content="m.title" placement="right" :disabled="!collapsed">
          <router-link :to="m.path" class="item" :class="{ active: isActive(m.path) }" :aria-label="m.title">
            <el-icon :size="19"><component :is="m.icon" /></el-icon>
            <span v-if="!collapsed" class="label">{{ m.title }}</span>
            <span v-if="m.path === '/alerts' && openAlerts > 0" class="badge" :aria-label="`未处理告警 ${openAlerts}`">{{ openAlerts > 99 ? '99+' : openAlerts }}</span>
          </router-link>
        </el-tooltip>
      </nav>
      <div class="foot">
        <div v-if="!collapsed" class="ver">HostGuard v{{ version }}</div>
        <div class="conn" :title="connected ? '中心端连接正常' : '中心端连接异常'">
          <i :class="connected ? 'ok' : 'bad'" aria-hidden="true" /><span v-if="!collapsed">{{ connected ? '中心端已连接' : '中心端连接异常' }}</span>
        </div>
        <button class="fold" :aria-label="collapsed ? '展开侧边栏' : '收起侧边栏'" @click="toggle">
          <el-icon :size="16"><component :is="collapsed ? Expand : Fold" /></el-icon>
        </button>
      </div>
    </aside>
    <div class="body">
      <header class="top">
        <div class="crumb">
          <el-breadcrumb separator="/">
            <el-breadcrumb-item :to="{ path: '/dashboard' }">HostGuard</el-breadcrumb-item>
            <el-breadcrumb-item v-if="parent" :to="{ path: parent.path }">{{ parent.title }}</el-breadcrumb-item>
            <el-breadcrumb-item>{{ title }}</el-breadcrumb-item>
          </el-breadcrumb>
        </div>
        <div class="right">
          <el-input v-if="s.can('alert:read')" v-model="kw" class="search" placeholder="搜索告警：规则/主机/进程/命令行" :prefix-icon="Search" clearable aria-label="全局搜索" @keyup.enter="search" />
          <span class="upd" v-if="lastPing">更新于 {{ lastPing }}</span>
          <el-tooltip content="刷新当前页面"><el-button circle :icon="Refresh" aria-label="刷新当前页面" @click="reload" /></el-tooltip>
          <el-dropdown trigger="click" @command="onCmd">
            <button class="user" aria-label="用户菜单">
              <span class="avatar">{{ initial }}</span>
              <span class="uinfo"><b>{{ s.me?.display_name || s.me?.username }}</b><small>{{ roleText }}</small></span>
              <el-icon><ArrowDown /></el-icon>
            </button>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item command="profile" :icon="User">用户设置</el-dropdown-item>
                <el-dropdown-item command="logout" :icon="SwitchButton" divided>退出登录</el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </header>
      <main class="main"><router-view :key="viewKey" /></main>
    </div>
  </div>
</template>
<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Lock, Odometer, Monitor, Bell, Document, CircleCheck, Tickets, Fold, Expand, Search, Refresh, ArrowDown, User, SwitchButton, Connection, Aim, UserFilled, Message } from '@element-plus/icons-vue'
import { useSession } from '../stores/session'
import { http } from '../api/http'
const s = useSession()
const route = useRoute()
const router = useRouter()
const version = __APP_VERSION__
const all = [
  { path: '/dashboard', title: '总览', perm: '', icon: Odometer },
  { path: '/agents', title: '主机管理', perm: 'agent:read', icon: Monitor },
  { path: '/alerts', title: '告警中心', perm: 'alert:read', icon: Bell },
  { path: '/incidents', title: '攻击链', perm: 'alert:read', icon: Connection },
  { path: '/iocs', title: 'IOC 情报', perm: 'ioc:read', icon: Aim },
  { path: '/rules', title: '规则管理', perm: 'rule:read', icon: Document },
  { path: '/allowlists', title: '白名单', perm: 'allowlist:read', icon: CircleCheck },
  { path: '/notifications', title: '告警通知', perm: 'notification:read', icon: Message },
  { path: '/users', title: '用户与权限', perm: 'user:demo-admin', icon: UserFilled },
  { path: '/audit', title: '审计日志', perm: 'audit:read', icon: Tickets },
]
const menus = computed(() => all.filter((m) => !m.perm || s.can(m.perm)))
const isActive = (p: string) => route.path === p || route.path.startsWith(p + '/')
const collapsed = ref(localStorage.getItem('hg_side') === '1' || window.innerWidth < 1280)
function toggle() { collapsed.value = !collapsed.value; localStorage.setItem('hg_side', collapsed.value ? '1' : '0') }
const title = computed(() => (route.meta.title as string) || '')
const parent = computed(() => (route.path.startsWith('/alerts/') ? { path: '/alerts', title: '告警中心' } : null))
const roleMap: Record<string, string> = { demo-admin: '管理员', analyst: '安全分析员', operator: '运维', auditor: '审计员', viewer: '只读' }
const roleText = computed(() => (s.me?.roles || []).map((r) => roleMap[r] || r).join('、') || '无角色')
const initial = computed(() => (s.me?.display_name || s.me?.username || '?').slice(0, 1).toUpperCase())
const kw = ref('')
function search() { if (kw.value.trim()) router.push({ path: '/alerts', query: { q: kw.value.trim() } }) }
const viewKey = ref(0)
function reload() { viewKey.value++; ping() }
async function onCmd(c: string) {
  if (c === 'profile') { router.push('/settings'); return }
  if (c === 'logout') { await s.logout(); router.push('/login') }
}
const openAlerts = ref(0)
const connected = ref(true)
const lastPing = ref('')
async function ping() {
  try {
    const r = await http.get('/dashboard/overview', { params: { range: '24h' }, headers: { 'X-HG-Silent': '1' } })
    openAlerts.value = r.data?.alerts?.open || 0
    connected.value = true
    const d = new Date()
    lastPing.value = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
  } catch { connected.value = false }
}
let timer: number | undefined
onMounted(() => { ping(); timer = window.setInterval(ping, 60000) })
onUnmounted(() => clearInterval(timer))
watch(() => route.fullPath, () => { if (route.path === '/alerts') kw.value = (route.query.q as string) || '' })
</script>
<style scoped>
.shell { display: flex; height: 100vh; overflow: hidden; }
.side { width: var(--hg-sidebar-width); flex: none; background: linear-gradient(180deg, #13223a 0%, var(--hg-sidebar-bg) 100%); color: var(--hg-sidebar-text); display: flex; flex-direction: column; transition: width .2s; }
.collapsed .side { width: var(--hg-sidebar-collapsed); }
.brand { height: var(--hg-header-height); display: flex; align-items: center; gap: 10px; padding: 0 20px; border-bottom: 1px solid rgba(255,255,255,.06); }
.collapsed .brand { padding: 0; justify-content: center; }
.logo { width: 34px; height: 34px; border-radius: 10px; background: linear-gradient(135deg, #5b8cff, #3b6ef6 60%, #2a4fd6); box-shadow: 0 4px 12px rgba(59,110,246,.4); color: #fff; display: grid; place-items: center; flex: none; }
.name { color: #fff; font-weight: 700; font-size: 17px; letter-spacing: .3px; }
.menu { flex: 1; padding: 12px 10px; display: flex; flex-direction: column; gap: 4px; overflow-y: auto; }
.item { position: relative; height: 44px; display: flex; align-items: center; gap: 12px; padding: 0 14px; border-radius: 8px; color: var(--hg-sidebar-text); text-decoration: none; font-size: 14px; }
.collapsed .item { justify-content: center; padding: 0; }
.item:hover { background: var(--hg-sidebar-hover); color: #fff; }
.item.active { background: var(--hg-sidebar-active); color: #fff; font-weight: 600; box-shadow: 0 6px 16px rgba(59,110,246,.35); }

.label { flex: 1; }
.badge { min-width: 20px; height: 18px; padding: 0 6px; border-radius: 9px; background: var(--hg-danger); color: #fff; font-size: 11px; line-height: 18px; text-align: center; font-weight: 600; }
.collapsed .badge { position: absolute; top: 4px; right: 6px; min-width: 16px; height: 16px; line-height: 16px; padding: 0 4px; font-size: 10px; }
.foot { padding: 12px 16px; border-top: 1px solid rgba(255,255,255,.06); font-size: 12px; display: flex; flex-direction: column; gap: 8px; }
.collapsed .foot { align-items: center; padding: 12px 0; }
.ver { color: #8796ab; }
.conn { display: flex; align-items: center; gap: 6px; }
.conn i { width: 8px; height: 8px; border-radius: 50%; }
.conn .ok { background: #22c55e; } .conn .bad { background: #ef4444; }
.fold { background: transparent; border: 1px solid rgba(255,255,255,.12); color: var(--hg-sidebar-text); border-radius: 6px; height: 28px; cursor: pointer; display: grid; place-items: center; }
.fold:hover { color: #fff; background: var(--hg-sidebar-hover); }
.body { flex: 1; min-width: 0; display: flex; flex-direction: column; }
.top { height: var(--hg-header-height); flex: none; background: rgba(255,255,255,.72); backdrop-filter: saturate(180%) blur(12px); border-bottom: 1px solid var(--hg-border); display: flex; align-items: center; justify-content: space-between; padding: 0 var(--hg-page-padding); gap: 16px; }
.right { display: flex; align-items: center; gap: 12px; }
.search { width: 280px; }
.upd { font-size: 12px; color: var(--hg-text-tertiary); white-space: nowrap; }
.user { display: flex; align-items: center; gap: 8px; background: none; border: 0; cursor: pointer; padding: 4px 6px; border-radius: 8px; font: inherit; color: inherit; }
.user:hover { background: var(--hg-neutral-soft); }
.avatar { width: 34px; height: 34px; border-radius: 50%; background: linear-gradient(135deg, #5b8cff, #3b6ef6); color: #fff; display: grid; place-items: center; font-weight: 700; }
.uinfo { display: flex; flex-direction: column; line-height: 1.2; text-align: left; }
.uinfo b { font-size: 13px; } .uinfo small { font-size: 11px; color: var(--hg-text-secondary); }
.main { flex: 1; overflow: auto; padding: 24px var(--hg-page-padding) 32px; }
@media (max-width: 1440px) { .search { width: 220px; } .upd { display: none; } }
</style>
