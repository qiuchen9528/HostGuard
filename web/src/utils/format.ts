export type Tone = 'success' | 'warning' | 'danger' | 'neutral' | 'primary'

export const CATEGORY: Record<string, { label: string; color: string }> = {
  reverse_shell: { label: '反弹 Shell', color: '#dc2626' },
  malicious_script: { label: '恶意脚本', color: '#d97706' },
  malicious_process: { label: '恶意进程', color: '#7c3aed' },
  webshell: { label: 'WebShell', color: '#db2777' },
  persistence: { label: '持久化行为', color: '#2563eb' },
  file_access: { label: '文件访问', color: '#0891b2' },
  agent_health: { label: 'Agent 健康', color: '#16a34a' },
  custom: { label: '自定义', color: '#475467' },
  unknown: { label: '未知类别', color: '#98a2b3' },
}
export const categoryLabel = (k?: string | null) => (k ? CATEGORY[k]?.label || k : '未知类别')
export const categoryColor = (k?: string | null) => CATEGORY[k || 'unknown']?.color || '#98a2b3'

export const SEVERITY: Record<string, { label: string; tone: Tone; color: string; rank: number }> = {
  CRITICAL: { label: '严重', tone: 'danger', color: '#dc2626', rank: 5 },
  HIGH: { label: '高危', tone: 'warning', color: '#ea580c', rank: 4 },
  MEDIUM: { label: '中危', tone: 'warning', color: '#d97706', rank: 3 },
  LOW: { label: '低危', tone: 'primary', color: '#2563eb', rank: 2 },
  INFO: { label: '提示', tone: 'neutral', color: '#667085', rank: 1 },
}
export const SEVERITIES = Object.keys(SEVERITY)

export const ALERT_STATUS: Record<string, { label: string; tone: Tone }> = {
  new: { label: '未处理', tone: 'danger' },
  investigating: { label: '调查中', tone: 'warning' },
  confirmed: { label: '已确认', tone: 'danger' },
  false_positive: { label: '误报', tone: 'neutral' },
  resolved: { label: '已解决', tone: 'success' },
  ignored: { label: '已忽略', tone: 'neutral' },
}

export const AGENT_STATUS: Record<string, { label: string; tone: Tone }> = {
  online: { label: '在线', tone: 'success' },
  suspect_offline: { label: '疑似离线', tone: 'warning' },
  offline: { label: '离线', tone: 'neutral' },
  degraded: { label: '降级', tone: 'warning' },
  unsupported: { label: '不支持', tone: 'neutral' },
}
export const DETECTION_STATUS: Record<string, { label: string; tone: Tone }> = {
  active: { label: '检测正常', tone: 'success' },
  degraded: { label: '检测降级', tone: 'warning' },
  disabled: { label: '检测停用', tone: 'danger' },
}
export const DRIVER_STATUS: Record<string, { label: string; tone: Tone }> = {
  loaded: { label: '已加载', tone: 'success' },
  failed: { label: '加载失败', tone: 'danger' },
  unsupported: { label: '不支持', tone: 'neutral' },
  not_loaded: { label: '未加载', tone: 'warning' },
}
export const RULE_STATUS: Record<string, { label: string; tone: Tone }> = {
  draft: { label: '草稿', tone: 'neutral' },
  validated: { label: '已校验', tone: 'success' },
  invalid: { label: '校验失败', tone: 'danger' },
  published: { label: '已发布', tone: 'primary' },
}
export const ALLOW_STATUS: Record<string, { label: string; tone: Tone }> = {
  pending: { label: '待审批', tone: 'warning' },
  active: { label: '生效中', tone: 'success' },
  rejected: { label: '已拒绝', tone: 'danger' },
  disabled: { label: '已停用', tone: 'neutral' },
  expired: { label: '已过期', tone: 'neutral' },
}
export const ALLOW_TYPE: Record<string, string> = {
  process: '进程名', parent_process: '父进程', cmdline: '命令行', file_path: '文件路径', remote_ip: '远程 IP', user: '用户', host: '主机', script_sha256: '脚本哈希', script_path: '脚本路径',
}
export const DEPLOY_STAGE: Record<string, string> = { test: '测试', canary: '灰度', full: '全量' }
export const DEPLOY_STATUS: Record<string, { label: string; tone: Tone }> = {
  pending: { label: '待执行', tone: 'neutral' },
  running: { label: '发布中', tone: 'primary' },
  completed: { label: '已完成', tone: 'success' },
  failed: { label: '失败', tone: 'danger' },
  rolled_back: { label: '已回滚', tone: 'warning' },
  timeout: { label: '超时', tone: 'warning' },
}

export function lookup(map: Record<string, { label: string; tone: Tone }>, k?: string | null) {
  if (!k) return { label: '无数据', tone: 'neutral' as Tone }
  return map[k] || { label: k, tone: 'neutral' as Tone }
}

export function empty(v: unknown, fallback = '无数据'): string {
  if (v === null || v === undefined || v === '' || (Array.isArray(v) && v.length === 0)) return fallback
  return String(v)
}

const pad = (n: number) => String(n).padStart(2, '0')
export function fmtTime(v?: string | null, withSec = true): string {
  if (!v) return '无数据'
  const d = new Date(v)
  if (isNaN(d.getTime()) || d.getFullYear() < 1971) return '无数据'
  const s = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
  return withSec ? `${s}:${pad(d.getSeconds())}` : s
}
export function fmtAxis(v: string, bucket: string): string {
  const d = new Date(v)
  if (isNaN(d.getTime())) return v
  return bucket === 'hour' ? `${pad(d.getHours())}:00` : `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}
export function fromNow(v?: string | null): string {
  if (!v) return '无数据'
  const t = new Date(v).getTime()
  if (isNaN(t)) return '无数据'
  const s = Math.round((Date.now() - t) / 1000)
  if (s < 60) return `${Math.max(s, 0)} 秒前`
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`
  if (s < 86400) return `${Math.floor(s / 3600)} 小时前`
  return `${Math.floor(s / 86400)} 天前`
}
export function remaining(v?: string | null): string {
  if (!v) return '永久'
  const ms = new Date(v).getTime() - Date.now()
  if (ms <= 0) return '已过期'
  const h = Math.floor(ms / 3600000)
  return h >= 24 ? `剩余 ${Math.floor(h / 24)} 天` : `剩余 ${h} 小时`
}
export const fmtNum = (n?: number | null) => (n === null || n === undefined ? '—' : n.toLocaleString('zh-CN'))
export const pct = (a: number, b: number) => (b ? `${((a / b) * 100).toFixed(1)}%` : '0%')

export function errMsg(e: any): string {
  const d = e?.response?.data
  const m = d?.error?.message || (typeof d?.error === 'string' ? d.error : '') || e?.message || '未知错误'
  return d?.request_id ? `${m}（request_id: ${d.request_id}）` : m
}
