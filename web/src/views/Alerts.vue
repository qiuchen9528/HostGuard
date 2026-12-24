<template>
  <div>
    <PageHeader title="告警中心" subtitle="调查、处置来自 Falco 运行时检测的安全告警。">
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
      <el-button v-if="s.can('alert:export')" :icon="Download" :loading="exporting" @click="exportCsv">导出 CSV</el-button>
    </PageHeader>

    <div class="hg-grid hg-grid-5">
      <button v-for="c in statCards" :key="c.key" class="hg-card chip" @click="applyQuick(c.f)">
        <span class="hg-muted">{{ c.label }}</span><b :style="{ color: c.color }">{{ statsLoaded ? c.value : '—' }}</b>
      </button>
    </div>

    <section class="hg-card hg-section">
      <div class="quick" role="group" aria-label="快捷筛选">
        <span class="hg-muted">快捷筛选：</span>
        <el-check-tag v-for="x in quick" :key="x.label" :checked="isQuick(x.f)" @change="applyQuick(x.f)">{{ x.label }}</el-check-tag>
      </div>
      <el-form inline class="filters" @submit.prevent="search">
        <el-form-item><el-date-picker v-model="timeRange" type="datetimerange" start-placeholder="开始时间" end-placeholder="结束时间" style="width:340px" aria-label="时间范围" /></el-form-item>
        <el-form-item><el-select v-model="sevArr" multiple collapse-tags placeholder="严重级别" clearable style="width:150px" aria-label="严重级别">
          <el-option v-for="x in SEVERITIES" :key="x" :value="x" :label="SEVERITY[x].label + ' ' + x" /></el-select></el-form-item>
        <el-form-item><el-select v-model="catArr" multiple collapse-tags placeholder="告警类别" clearable style="width:150px" aria-label="告警类别">
          <el-option v-for="(v, k) in CATEGORY" :key="k" :value="k" :label="v.label" /></el-select></el-form-item>
        <el-form-item><el-select v-model="stArr" multiple collapse-tags placeholder="处理状态" clearable style="width:150px" aria-label="处理状态">
          <el-option v-for="(v, k) in ALERT_STATUS" :key="k" :value="k" :label="v.label" /></el-select></el-form-item>
        <el-form-item><el-input v-model="q.hostname" placeholder="主机名" clearable style="width:130px" aria-label="主机名" /></el-form-item>
        <el-form-item><el-input v-model="q.remote_ip" placeholder="远程 IP" clearable style="width:130px" aria-label="远程IP" /></el-form-item>
        <el-form-item><el-input v-model="q.q" placeholder="规则/进程/命令行关键字" clearable style="width:190px" aria-label="关键字" /></el-form-item>
        <el-button type="primary" native-type="submit">查询</el-button>
        <el-button @click="reset">重置</el-button>
      </el-form>
      <div v-if="q.agent_id || q.rule_key" class="extra">
        <el-tag v-if="q.agent_id" closable @close="q.agent_id = ''; search()">主机 ID：{{ q.agent_id.slice(0, 8) }}…</el-tag>
        <el-tag v-if="q.rule_key" closable @close="q.rule_key = ''; search()">规则：{{ q.rule_key }}</el-tag>
      </div>

      <div class="viewbar">
        <el-radio-group v-model="view" size="small" @change="search">
          <el-radio-button value="group">聚合视图</el-radio-button>
          <el-radio-button value="list">明细列表</el-radio-button>
        </el-radio-group>
        <el-checkbox v-model="novelOnly" @change="search">仅首次出现</el-checkbox>
        <el-checkbox v-model="openOnly" @change="search">仅未处理</el-checkbox>
      </div>
      <div v-if="q.group_key" class="extra"><el-tag closable @close="q.group_key = ''; view = 'group'; search()">分组：{{ q.group_key.slice(0, 8) }}…</el-tag></div>
      <ErrorState v-if="error" :message="error" @retry="load" />
      <div v-else-if="view === 'group'" class="hg-table-wrap" v-loading="loading">
        <el-table :data="groups" class="hg-roomy">
          <template #empty><EmptyState title="没有符合条件的告警" desc="尝试调整筛选条件" /></template>
          <el-table-column label="严重级别" width="104"><template #default="{ row }"><SeverityBadge :value="row.severity" /></template></el-table-column>
          <el-table-column label="告警名称" min-width="220" show-overflow-tooltip><template #default="{ row }"><el-tag v-if="row.novel" size="small" type="danger" effect="plain" style="margin-right:6px">首次</el-tag>{{ row.rule_name }}</template></el-table-column>
          <el-table-column label="进程 / 命令行样例" min-width="260" show-overflow-tooltip><template #default="{ row }"><span class="hg-mono">{{ empty(row.process_name) }} · {{ empty(row.cmdline) }}</span></template></el-table-column>
          <el-table-column label="主机数" width="80" align="right" prop="hosts" />
          <el-table-column label="告警数" width="80" align="right" prop="alerts" />
          <el-table-column label="未处理" width="80" align="right"><template #default="{ row }"><b :style="{ color: row.open ? 'var(--hg-danger)' : '' }">{{ row.open }}</b></template></el-table-column>
          <el-table-column label="最近发生" width="160"><template #default="{ row }">{{ fmtTime(row.last_seen_at) }}</template></el-table-column>
          <el-table-column label="操作" width="230" fixed="right"><template #default="{ row }">
            <el-button link type="primary" @click="openGroup(row)">查看明细</el-button>
            <template v-if="s.can('alert:write') && row.open">
              <el-button link type="success" @click="groupStatus(row, 'resolved')">全部解决</el-button>
              <el-button link type="warning" @click="falsePositive(row)">误报并加白</el-button>
            </template>
          </template></el-table-column>
        </el-table>
        <div class="hg-pager"><el-pagination layout="total, sizes, prev, pager, next" :total="total" :page-sizes="[20, 50, 100]" v-model:page-size="size" v-model:current-page="page" @change="load" /></div>
      </div>
      <template v-else>
        <el-skeleton v-if="loading && !loaded" :rows="8" animated />
        <div v-else class="hg-table-wrap" v-loading="loading">
          <el-table :data="sorted" class="hg-clickable-rows hg-roomy" @row-click="(r: any) => $router.push('/alerts/' + r.id)" @sort-change="onSort" :default-sort="{ prop: sort.prop, order: sort.order }">
            <template #empty><EmptyState title="没有符合条件的告警" desc="尝试调整时间范围或筛选条件" /></template>
            <el-table-column label="严重级别" width="104" prop="severity" sortable="custom"><template #default="{ row }"><SeverityBadge :value="row.severity" /></template></el-table-column>
            <el-table-column label="告警名称" min-width="220" show-overflow-tooltip><template #default="{ row }">{{ row.rule_name }}</template></el-table-column>
            <el-table-column label="类别" width="110"><template #default="{ row }"><span class="cat"><i :style="{ background: categoryColor(row.category) }" />{{ categoryLabel(row.category) }}</span></template></el-table-column>
            <el-table-column label="主机" min-width="130" show-overflow-tooltip><template #default="{ row }">{{ empty(row.hostname) }}</template></el-table-column>
            <el-table-column label="进程" width="120" show-overflow-tooltip><template #default="{ row }"><span class="hg-mono">{{ empty(row.process_name) }}</span></template></el-table-column>
            <el-table-column label="用户" width="90"><template #default="{ row }">{{ empty(row.user_name) }}</template></el-table-column>
            <el-table-column label="发生时间" width="160" prop="last_seen_at" sortable="custom"><template #default="{ row }">{{ fmtTime(row.last_seen_at) }}</template></el-table-column>
            <el-table-column label="次数" width="80" prop="occurrence_count" sortable="custom" align="right" />
            <el-table-column label="处理状态" width="100"><template #default="{ row }"><StatusBadge v-bind="lookup(ALERT_STATUS, row.status)" /></template></el-table-column>
            <el-table-column label="操作" width="70" fixed="right"><template #default="{ row }"><el-button link type="primary" @click.stop="$router.push('/alerts/' + row.id)">详情</el-button></template></el-table-column>
          </el-table>
        </div>
        <div class="hg-pager">
          <span class="hg-muted" style="margin-right:auto;font-size:12px">排序作用于当前页</span>
          <el-pagination layout="total, sizes, prev, pager, next" :total="total" :page-sizes="[20, 50, 100]" v-model:page-size="size" v-model:current-page="page" @change="load" />
        </div>
      </template>
    </section>
  </div>
</template>
<script setup lang="ts">
import { ref, reactive, computed, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, Download } from '@element-plus/icons-vue'
import { http } from '../api/http'
import { useSession } from '../stores/session'
import PageHeader from '../components/PageHeader.vue'
import StatusBadge from '../components/StatusBadge.vue'
import SeverityBadge from '../components/SeverityBadge.vue'
import EmptyState from '../components/EmptyState.vue'
import ErrorState from '../components/ErrorState.vue'
import { SEVERITY, SEVERITIES, CATEGORY, ALERT_STATUS, categoryLabel, categoryColor, lookup, empty, fmtTime, errMsg } from '../utils/format'

const s = useSession()
const route = useRoute()
const router = useRouter()
const qv = (k: string) => (route.query[k] as string) || ''
const split = (v: string) => (v ? v.split(',').filter(Boolean) : [])
const q = reactive({ q: qv('q'), hostname: qv('hostname'), remote_ip: qv('remote_ip'), agent_id: qv('agent_id'), rule_key: qv('rule_key'), group_key: qv('group_key') })
const view = ref(qv('view') || (qv('group_key') ? 'list' : 'group'))
const novelOnly = ref(qv('novel') === '1')
const openOnly = ref(qv('open') === '1')
const groups = ref<any[]>([])
const sevArr = ref<string[]>(split(qv('severity')))
const catArr = ref<string[]>(split(qv('category')))
const stArr = ref<string[]>(split(qv('status')))
const timeRange = ref<[Date, Date] | null>(qv('from') ? [new Date(qv('from')), qv('to') ? new Date(qv('to')) : new Date()] : null)

const items = ref<any[]>([])
const total = ref(0)
const page = ref(1)
const size = ref(20)
const loading = ref(false)
const loaded = ref(false)
const error = ref('')

function params(): Record<string, string> {
  const p: Record<string, string> = {}
  Object.entries(q).forEach(([k, v]) => { if (v) p[k] = v })
  if (sevArr.value.length) p.severity = sevArr.value.join(',')
  if (catArr.value.length) p.category = catArr.value.join(',')
  if (stArr.value.length) p.status = stArr.value.join(',')
  if (timeRange.value) { p.from = timeRange.value[0].toISOString(); p.to = timeRange.value[1].toISOString() }
  if (novelOnly.value) p.novel = '1'
  if (openOnly.value && !p.status) p.status = 'new,investigating'
  p.view = view.value
  return p
}
async function load() {
  loading.value = true
  try {
    const r = await http.get(view.value === 'group' ? '/alerts/groups' : '/alerts', { params: { ...params(), limit: size.value, offset: (page.value - 1) * size.value }, headers: { 'X-HG-Silent': '1' } })
    if (view.value === 'group') groups.value = r.data.items || []
    else items.value = r.data.items || []
    total.value = r.data.total || 0
    error.value = ''
    loaded.value = true
  } catch (e) { error.value = errMsg(e) } finally { loading.value = false }
}
function search() { page.value = 1; router.replace({ query: params() }); load() }
function reset() {
  Object.keys(q).forEach((k) => ((q as any)[k] = ''))
  sevArr.value = []; catArr.value = []; stArr.value = []; timeRange.value = null; novelOnly.value = false; openOnly.value = false
  search()
}

const sort = reactive<{ prop: string; order: 'ascending' | 'descending' | null }>({ prop: 'last_seen_at', order: 'descending' })
function onSort(e: any) { sort.prop = e.prop; sort.order = e.order }
const sorted = computed(() => {
  if (!sort.order) return items.value
  const dir = sort.order === 'ascending' ? 1 : -1
  const val = (r: any) => (sort.prop === 'severity' ? SEVERITY[r.severity]?.rank || 0 : sort.prop === 'last_seen_at' ? new Date(r.last_seen_at).getTime() : r[sort.prop] || 0)
  return [...items.value].sort((a, b) => (val(a) - val(b)) * dir)
})

type F = { severity?: string[]; category?: string[]; status?: string[]; q?: string; last24?: boolean }
const quick: { label: string; f: F }[] = [
  { label: '全部未处理', f: { status: ['new', 'investigating'] } },
  { label: '严重告警', f: { severity: ['CRITICAL'] } },
  { label: '反弹 Shell', f: { category: ['reverse_shell'] } },
  { label: 'Web 服务派生 Shell', f: { category: ['webshell'] } },
  { label: '持久化行为', f: { category: ['persistence'] } },
  { label: '最近 24 小时', f: { last24: true } },
]
const same = (a: string[], b?: string[]) => a.length === (b || []).length && a.every((x) => (b || []).includes(x))
function isQuick(f: F) {
  const last24 = !!timeRange.value && Math.abs(Date.now() - timeRange.value[1].getTime()) < 120000 && Math.abs(timeRange.value[1].getTime() - timeRange.value[0].getTime() - 86400000) < 120000
  return same(sevArr.value, f.severity) && same(catArr.value, f.category) && same(stArr.value, f.status) && last24 === !!f.last24 && !q.q && !q.hostname && !q.remote_ip
}
function applyQuick(f: F) {
  Object.keys(q).forEach((k) => ((q as any)[k] = ''))
  sevArr.value = [...(f.severity || [])]; catArr.value = [...(f.category || [])]; stArr.value = [...(f.status || [])]
  timeRange.value = f.last24 ? [new Date(Date.now() - 86400000), new Date()] : null
  search()
}

const stats = reactive({ all: 0, open: 0, critical: 0, investigating: 0, resolved: 0 })
const statsLoaded = ref(false)
const statCards = computed(() => [
  { key: 'all', label: '全部告警', value: stats.all, color: 'var(--hg-text-primary)', f: {} as F },
  { key: 'open', label: '未处理', value: stats.open, color: 'var(--hg-danger)', f: { status: ['new'] } as F },
  { key: 'critical', label: '严重', value: stats.critical, color: 'var(--hg-danger)', f: { severity: ['CRITICAL'] } as F },
  { key: 'inv', label: '调查中', value: stats.investigating, color: 'var(--hg-warning)', f: { status: ['investigating'] } as F },
  { key: 'res', label: '已解决', value: stats.resolved, color: 'var(--hg-success)', f: { status: ['resolved'] } as F },
])
async function loadStats() {
  try {
    const one = async (p: Record<string, string>) => (await http.get('/alerts', { params: { ...p, limit: 1 }, headers: { 'X-HG-Silent': '1' } })).data.total || 0
    const [a, o, c, i, r] = await Promise.all([one({}), one({ status: 'new' }), one({ severity: 'CRITICAL' }), one({ status: 'investigating' }), one({ status: 'resolved' })])
    Object.assign(stats, { all: a, open: o, critical: c, investigating: i, resolved: r })
    statsLoaded.value = true
  } catch { statsLoaded.value = false }
}

const exporting = ref(false)
async function exportCsv() {
  exporting.value = true
  try {
    const r = await http.get('/alerts/export', { params: params(), responseType: 'blob' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(r.data)
    a.download = `alerts-${new Date().toISOString().slice(0, 10)}.csv`
    a.click()
    URL.revokeObjectURL(a.href)
    ElMessage.success('已导出')
  } finally { exporting.value = false }
}
function openGroup(g: any) { q.group_key = g.group_key; view.value = 'list'; search() }
async function groupStatus(g: any, status: string, comment = '') {
  if (!comment) {
    const r = await ElMessageBox.prompt(`将该分组下 ${g.open} 条未处理告警标记为「${lookup(ALERT_STATUS, status).label}」`, '批量处置', { inputPlaceholder: '处置说明（可选）' }).catch(() => null)
    if (!r) return
    comment = r.value || ''
  }
  const r = await http.patch(`/alerts/groups/${g.group_key}/status`, { status, comment })
  ElMessage.success(`已更新 ${r.data.updated} 条`)
  load(); loadStats()
}
async function falsePositive(g: any) {
  const r = await ElMessageBox.prompt(`标记 ${g.open} 条为误报，并为规则「${g.rule_name}」+ 进程「${g.process_name || '-'}」创建全局白名单（按白名单审批流程生效）`, '误报并加白', { inputPlaceholder: '误报原因（必填）', inputValidator: (v: string) => !!v?.trim() || '请填写原因' }).catch(() => null)
  if (!r) return
  await groupStatus(g, 'false_positive', r.value)
  if (g.process_name) {
    try {
      await http.post('/allowlists', { name: `${g.rule_name} / ${g.process_name}`.slice(0, 120), type: 'process', rule_key: g.rule_key, value: [g.process_name], scope: { global: true }, reason: r.value })
      ElMessage.success('白名单已提交')
    } catch { /* handled by http interceptor */ }
  }
}
onMounted(() => { load(); loadStats() })
</script>
<style scoped>
.chip { display: flex; flex-direction: column; gap: 6px; font: inherit; text-align: left; cursor: pointer; padding: 14px 18px; }
.chip b { font-size: 24px; }
.chip:hover { border-color: #b2c7f5; }
.quick { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 14px; font-size: 13px; }
.filters :deep(.el-form-item) { margin-right: 10px; margin-bottom: 10px; }
.viewbar { display: flex; align-items: center; gap: 16px; margin-bottom: 12px; }
.extra { display: flex; gap: 8px; margin-bottom: 10px; }
.cat { display: inline-flex; align-items: center; gap: 6px; }
.cat i { width: 8px; height: 8px; border-radius: 2px; }
</style>
