<template>
  <div>
    <PageHeader title="主机管理" subtitle="查看已接入主机的 Agent、Falco 驱动与检测状态。">
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
      <el-button v-if="s.can('agent:write')" type="primary" :icon="Plus" :loading="tokLoading" @click="newToken">生成安装令牌</el-button>
    </PageHeader>

    <div class="hg-grid hg-grid-5">
      <button v-for="c in statCards" :key="c.key" class="hg-card chip" :class="{ on: isChip(c) }" @click="applyChip(c)">
        <span class="hg-muted">{{ c.label }}</span><b :style="{ color: c.color }">{{ statsLoaded ? c.value : '—' }}</b>
      </button>
    </div>

    <section class="hg-card hg-section">
      <el-form inline class="filters" @submit.prevent="search">
        <el-form-item><el-input v-model="q.q" placeholder="主机名/IP" clearable :prefix-icon="Search" aria-label="主机名或IP" style="width:200px" /></el-form-item>
        <el-form-item><el-input v-model="q.os" placeholder="操作系统（如 ubuntu）" clearable aria-label="操作系统" style="width:170px" /></el-form-item>
        <el-form-item><el-select v-model="q.status" placeholder="在线状态" clearable style="width:130px" aria-label="在线状态">
          <el-option v-for="(v, k) in AGENT_STATUS" :key="k" :value="k" :label="v.label" /></el-select></el-form-item>
        <el-form-item><el-select v-model="q.detection_status" placeholder="检测状态" clearable style="width:130px" aria-label="检测状态">
          <el-option v-for="(v, k) in DETECTION_STATUS" :key="k" :value="k" :label="v.label" /></el-select></el-form-item>
        <el-form-item><el-input v-model="q.falco_version" placeholder="Falco 版本" clearable aria-label="Falco 版本" style="width:120px" /></el-form-item>
        <el-form-item><el-input v-model="q.agent_version" placeholder="Agent 版本" clearable aria-label="Agent 版本" style="width:120px" /></el-form-item>
        <el-form-item><el-input v-model="q.tag" placeholder="标签" clearable aria-label="标签" style="width:110px" /></el-form-item>
        <el-button type="primary" native-type="submit">查询</el-button>
        <el-button @click="reset">重置</el-button>
      </el-form>

      <ErrorState v-if="error" :message="error" @retry="load" />
      <template v-else>
        <el-skeleton v-if="loading && !loaded" :rows="6" animated />
        <div v-else class="hg-table-wrap" v-loading="loading">
          <el-table :data="items" class="hg-clickable-rows" @row-click="open">
            <template #empty><EmptyState title="没有符合条件的主机" :desc="hasFilter ? '尝试调整或重置筛选条件' : '生成安装令牌后在主机上执行 install.sh 接入'" /></template>
            <el-table-column label="主机名称" min-width="150" fixed><template #default="{ row }"><b>{{ row.hostname }}</b><div v-if="row.tags?.length" class="tags"><el-tag v-for="t in row.tags" :key="t" size="small" effect="plain">{{ t }}</el-tag></div></template></el-table-column>
            <el-table-column label="风险" width="110"><template #default="{ row }"><span v-if="risk[row.id]" class="rp" :style="{ color: levelColor(risk[row.id].level), borderColor: levelColor(risk[row.id].level) }">{{ risk[row.id].score }} · {{ risk[row.id].verdict }}</span><span v-else class="hg-muted">—</span></template></el-table-column>
            <el-table-column label="IP 地址" width="130"><template #default="{ row }"><span class="hg-mono">{{ empty(row.primary_ip) }}</span></template></el-table-column>
            <el-table-column label="操作系统" min-width="130"><template #default="{ row }">{{ empty([row.os_name, row.os_version].filter(Boolean).join(' ')) }}</template></el-table-column>
            <el-table-column label="内核版本" min-width="140" show-overflow-tooltip><template #default="{ row }">{{ empty(row.kernel_version) }}</template></el-table-column>
            <el-table-column label="Agent" width="80"><template #default="{ row }">{{ empty(row.agent_version) }}</template></el-table-column>
            <el-table-column label="Falco" width="80"><template #default="{ row }">{{ empty(row.falco_version, '未安装') }}</template></el-table-column>
            <el-table-column label="驱动状态" width="130"><template #default="{ row }"><StatusBadge v-bind="lookup(DRIVER_STATUS, row.driver_status)" :title="row.driver_type" /></template></el-table-column>
            <el-table-column label="在线状态" width="110"><template #default="{ row }"><StatusBadge v-bind="lookup(AGENT_STATUS, row.status)" :title="row.status === 'unsupported' ? row.compat_reason : ''" /></template></el-table-column>
            <el-table-column label="检测状态" width="110"><template #default="{ row }"><StatusBadge v-bind="lookup(DETECTION_STATUS, row.detection_status)" /></template></el-table-column>
            <el-table-column label="最近心跳" width="110"><template #default="{ row }"><el-tooltip :content="fmtTime(row.last_seen_at)"><span>{{ fromNow(row.last_seen_at) }}</span></el-tooltip></template></el-table-column>
            <el-table-column label="操作" width="110" fixed="right"><template #default="{ row }">
              <el-button link type="primary" @click.stop="open(row)">详情</el-button>
              <el-button v-if="s.can('agent:write') && !row.revoked" link type="danger" @click.stop="revoke(row)">吊销</el-button>
            </template></el-table-column>
          </el-table>
        </div>
        <div class="hg-pager"><el-pagination layout="total, sizes, prev, pager, next" :total="total" :page-sizes="[20, 50, 100]" v-model:page-size="size" v-model:current-page="page" @change="load" /></div>
      </template>
    </section>

    <el-drawer v-model="drawer" :title="cur?.hostname || '主机详情'" size="640px">
      <template v-if="cur">
        <div class="badges"><StatusBadge v-bind="lookup(AGENT_STATUS, cur.status)" /><StatusBadge v-bind="lookup(DETECTION_STATUS, cur.detection_status)" /></div>
        <h4>基本信息</h4>
        <div v-if="rd" class="riskbox" :style="{ borderColor: levelColor(rd.level) }">
          <div class="rh"><b :style="{ color: levelColor(rd.level) }">{{ rd.verdict }}</b><span>风险分 <b>{{ rd.score }}</b>/100</span><span class="hg-muted">未关闭 {{ rd.open_alerts }} · 严重 {{ rd.critical_alerts }}</span></div>
          <div v-if="rd.stages?.length" class="stg"><el-tag v-for="x in rd.stages" :key="x" size="small" type="danger" effect="plain">{{ STAGES[x] || x }}</el-tag></div>
          <ul class="rs"><li v-for="x in rd.reasons" :key="x">{{ x }}</li></ul>
          <el-table v-if="rd.evidence?.length" :data="rd.evidence.slice(0, 8)" size="small" class="hg-clickable-rows" @row-click="(r: any) => $router.push('/alerts/' + r.alert_id)">
            <el-table-column label="级别" width="90"><template #default="{ row }"><SeverityBadge :value="row.severity" /></template></el-table-column>
            <el-table-column label="证据告警" show-overflow-tooltip><template #default="{ row }">{{ row.rule_name }}<el-tag v-if="row.is_novel" size="small" type="warning" style="margin-left:6px">首次</el-tag></template></el-table-column>
            <el-table-column prop="score" label="贡献" width="64" align="right" />
          </el-table>
        </div>
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="主机 ID" :span="2"><span class="hg-mono">{{ cur.id }}</span></el-descriptions-item>
          <el-descriptions-item label="主 IP">{{ empty(cur.primary_ip) }}</el-descriptions-item>
          <el-descriptions-item label="全部 IP">{{ empty((cur.all_ips || []).join(', ')) }}</el-descriptions-item>
          <el-descriptions-item label="操作系统">{{ empty([cur.os_name, cur.os_version].filter(Boolean).join(' ')) }}</el-descriptions-item>
          <el-descriptions-item label="内核">{{ empty(cur.kernel_version) }}</el-descriptions-item>
          <el-descriptions-item label="架构">{{ empty(cur.architecture) }}</el-descriptions-item>
          <el-descriptions-item label="glibc">{{ empty(cur.glibc_version) }}</el-descriptions-item>
          <el-descriptions-item label="CPU / 内存">{{ cur.cpu_cores || '—' }} 核 / {{ cur.memory_mb ? Math.round(cur.memory_mb / 1024) + ' GB' : '—' }}</el-descriptions-item>
          <el-descriptions-item label="标签">{{ empty((cur.tags || []).join(', ')) }}</el-descriptions-item>
        </el-descriptions>
        <h4>检测状态</h4>
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="Falco 版本">{{ empty(cur.falco_version, '未安装') }}</el-descriptions-item>
          <el-descriptions-item label="Falco 服务">{{ empty(h.falco_service) }}</el-descriptions-item>
          <el-descriptions-item label="驱动类型">{{ empty(cur.driver_type) }}</el-descriptions-item>
          <el-descriptions-item label="驱动加载"><StatusBadge v-bind="lookup(DRIVER_STATUS, cur.driver_status)" /></el-descriptions-item>
          <el-descriptions-item label="syscall 事件源">{{ cur.event_source_status === 'ok' ? '正常' : empty(cur.event_source_status) }}</el-descriptions-item>
          <el-descriptions-item label="兼容级别">{{ empty(cur.compat_level) }}<div class="hg-muted" style="font-size:12px">{{ cur.compat_reason }}</div></el-descriptions-item>
          <el-descriptions-item label="规则加载" :span="2">{{ h.rules_loaded === undefined ? '无数据' : h.rules_loaded ? '成功' : '失败' }}<div v-if="h.rule_error" class="err">{{ h.rule_error }}</div></el-descriptions-item>
          <el-descriptions-item label="最近事件">{{ fmtTime(h.last_event_time) }}</el-descriptions-item>
          <el-descriptions-item label="Falco 重启次数">{{ h.falco_restarts ?? '无数据' }}</el-descriptions-item>
        </el-descriptions>
        <h4>规则版本与 Agent 状态</h4>
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="规则版本">{{ empty(cur.rule_version, '未下发') }}</el-descriptions-item>
          <el-descriptions-item label="Agent 版本">{{ empty(cur.agent_version) }}</el-descriptions-item>
          <el-descriptions-item label="最近心跳">{{ fmtTime(cur.last_seen_at) }}</el-descriptions-item>
          <el-descriptions-item label="证书到期">{{ fmtTime(cur.cert_expires_at) }}</el-descriptions-item>
          <el-descriptions-item label="本地队列">{{ h.pending_event_count ?? '无数据' }} 条待上传</el-descriptions-item>
          <el-descriptions-item label="本地缓存">{{ h.local_spool_size !== undefined ? (h.local_spool_size / 1024).toFixed(1) + ' KB' : '无数据' }}</el-descriptions-item>
          <el-descriptions-item label="丢弃事件">{{ h.dropped_event_count ?? '无数据' }}</el-descriptions-item>
          <el-descriptions-item label="上传失败">{{ h.upload_failure_count ?? '无数据' }}</el-descriptions-item>
          <el-descriptions-item label="时钟偏差">{{ h.clock_skew_seconds !== undefined ? h.clock_skew_seconds + ' 秒' : '无数据' }}</el-descriptions-item>
          <el-descriptions-item label="注册时间">{{ fmtTime(cur.created_at) }}</el-descriptions-item>
        </el-descriptions>
        <template v-if="s.can('maintenance:read')">
          <h4>维护窗口 <el-button v-if="s.can('maintenance:write')" link type="primary" @click="openMw">设置维护窗口</el-button></h4>
          <div class="hg-muted" style="font-size:12px;margin-bottom:6px">窗口内仅抑制该主机的 Agent 自身健康类告警（Falco/Agent 停止、规则变更等），其他告警不受影响。</div>
          <el-table :data="mwList" size="small" max-height="220">
            <template #empty><EmptyState title="暂无维护窗口" /></template>
            <el-table-column label="状态" width="80"><template #default="{ row }"><el-tag size="small" :type="row.state === 'active' ? 'warning' : 'info'">{{ ({ active: '生效中', scheduled: '待生效', expired: '已结束', cancelled: '已取消' } as any)[row.state] || row.state }}</el-tag></template></el-table-column>
            <el-table-column label="时间" min-width="170"><template #default="{ row }">{{ fmtTime(row.starts_at, false) }} ~ {{ fmtTime(row.ends_at, false) }}</template></el-table-column>
            <el-table-column prop="reason" label="原因" show-overflow-tooltip />
            <el-table-column prop="suppressed_count" label="已抑制" width="70" />
            <el-table-column v-if="s.can('maintenance:write')" label="" width="70"><template #default="{ row }"><el-button v-if="row.state === 'active' || row.state === 'scheduled'" link type="danger" @click="cancelMw(row)">取消</el-button></template></el-table-column>
          </el-table>
        </template>
        <h4>基线漂移 <el-button v-if="bl?.reference && s.can('agent:write')" link type="primary" @click="rebase">确认当前为新基线</el-button></h4>
        <div v-if="!bl || !bl.reference" class="hg-muted">尚无基线快照（Agent 启动约 2 分钟后上报，之后每 6 小时一次）</div>
        <template v-else>
          <div class="hg-muted" style="font-size:12px;margin-bottom:6px">参考基线 {{ fmtTime(bl.reference.taken_at) }} · 最新 {{ fmtTime(bl.current?.taken_at) }}</div>
          <el-table :data="[...bl.suspicious, ...bl.changes]" size="small" max-height="300">
            <template #empty><EmptyState title="无漂移、无可疑项" /></template>
            <el-table-column label="变化" width="80"><template #default="{ row }"><el-tag size="small" :type="row.op === 'added' ? 'danger' : row.op === 'existing' ? 'warning' : 'info'">{{ ({ added: '新增', removed: '删除', modified: '修改', existing: '可疑' } as any)[row.op] || row.op }}</el-tag></template></el-table-column>
            <el-table-column label="类别" width="110"><template #default="{ row }">{{ row.item.kind }}</template></el-table-column>
            <el-table-column label="项目" show-overflow-tooltip><template #default="{ row }"><span class="hg-mono">{{ row.item.key }}</span><div v-if="row.suspicious" class="err">{{ row.suspicious }}</div></template></el-table-column>
          </el-table>
        </template>
        <h4>最近告警</h4>
        <ErrorState v-if="recentErr" :message="recentErr" @retry="loadRecent" />
        <el-table v-else :data="recent" size="small" v-loading="recentLoading" class="hg-clickable-rows" @row-click="(r: any) => $router.push('/alerts/' + r.id)">
          <template #empty><EmptyState title="该主机暂无告警" /></template>
          <el-table-column label="级别" width="90"><template #default="{ row }"><SeverityBadge :value="row.severity" /></template></el-table-column>
          <el-table-column prop="rule_name" label="告警" show-overflow-tooltip />
          <el-table-column label="最近发生" width="150"><template #default="{ row }">{{ fmtTime(row.last_seen_at, false) }}</template></el-table-column>
        </el-table>
        <el-button link type="primary" style="margin-top:8px" @click="$router.push({ path: '/alerts', query: { agent_id: cur.id } })">查看全部告警 →</el-button>
      </template>
    </el-drawer>
  </div>
</template>
<script setup lang="ts">
import { ref, reactive, computed, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, Plus, Search } from '@element-plus/icons-vue'
import { http } from '../api/http'
import { useSession } from '../stores/session'
import PageHeader from '../components/PageHeader.vue'
import StatusBadge from '../components/StatusBadge.vue'
import SeverityBadge from '../components/SeverityBadge.vue'
import EmptyState from '../components/EmptyState.vue'
import ErrorState from '../components/ErrorState.vue'
import { levelColor, STAGES } from '../utils/risk'
import { AGENT_STATUS, DETECTION_STATUS, DRIVER_STATUS, lookup, empty, fmtTime, fromNow, errMsg } from '../utils/format'

const s = useSession()
const route = useRoute()
const router = useRouter()
const keys = ['q', 'os', 'status', 'detection_status', 'falco_version', 'agent_version', 'tag'] as const
const q = reactive<Record<string, string>>(Object.fromEntries(keys.map((k) => [k, (route.query[k] as string) || ''])))
const items = ref<any[]>([])
const total = ref(0)
const page = ref(1)
const size = ref(20)
const loading = ref(false)
const loaded = ref(false)
const error = ref('')
const hasFilter = computed(() => keys.some((k) => q[k]))
const params = () => Object.fromEntries(Object.entries(q).filter(([, v]) => v))

const stats = reactive({ all: 0, online: 0, offline: 0, degraded: 0, unsupported: 0 })
const statsLoaded = ref(false)
const statCards = computed(() => [
  { key: 'all', label: '全部', value: stats.all, color: 'var(--hg-text-primary)', f: {} },
  { key: 'online', label: '在线', value: stats.online, color: 'var(--hg-success)', f: { status: 'online' } },
  { key: 'offline', label: '离线', value: stats.offline, color: '#475467', f: { status: 'offline' } },
  { key: 'degraded', label: '检测降级', value: stats.degraded, color: 'var(--hg-warning)', f: { detection_status: 'degraded' } },
  { key: 'unsupported', label: '不支持运行时检测', value: stats.unsupported, color: '#475467', f: { status: 'unsupported' } },
])
const isChip = (c: any) => keys.every((k) => (q[k] || '') === ((c.f as any)[k] || ''))
function applyChip(c: any) { keys.forEach((k) => (q[k] = (c.f as any)[k] || '')); search() }
async function loadStats() {
  try {
    const one = async (p: Record<string, string>) => (await http.get('/agents', { params: { ...p, limit: 1 }, headers: { 'X-HG-Silent': '1' } })).data.total || 0
    const [a, on, off, dg, un] = await Promise.all([one({}), one({ status: 'online' }), one({ status: 'offline' }), one({ detection_status: 'degraded' }), one({ status: 'unsupported' })])
    Object.assign(stats, { all: a, online: on, offline: off, degraded: dg, unsupported: un })
    statsLoaded.value = true
  } catch { statsLoaded.value = false }
}

async function load() {
  loading.value = true
  try {
    const r = await http.get('/agents', { params: { ...params(), limit: size.value, offset: (page.value - 1) * size.value }, headers: { 'X-HG-Silent': '1' } })
    items.value = r.data.items || []
    total.value = r.data.total || 0
    error.value = ''
    loaded.value = true
  } catch (e) { error.value = errMsg(e) } finally { loading.value = false }
}
function search() { page.value = 1; router.replace({ query: params() }); load() }
function reset() { keys.forEach((k) => (q[k] = '')); search() }

const risk = ref<Record<string, any>>({})
async function loadRisk() {
  try { const r = (await http.get('/risk/hosts', { params: { limit: 500 }, headers: { 'X-HG-Silent': '1' } })).data; risk.value = Object.fromEntries((r.items || []).map((x: any) => [x.agent_id, x])) } catch { /* ignore */ }
}
const rd = ref<any>(null)
const bl = ref<any>(null)
async function loadBaseline(id: string) { bl.value = null; try { bl.value = (await http.get(`/agents/${id}/baseline`, { headers: { 'X-HG-Silent': '1' } })).data } catch { /* ignore */ } }
async function rebase() {
  await ElMessageBox.confirm('确认已核查漂移项，将最新快照设为参考基线？', '更新基线', { type: 'warning' })
  await http.post(`/agents/${cur.value.id}/baseline/rebase`); ElMessage.success('已更新基线'); loadBaseline(cur.value.id)
}
const mwList = ref<any[]>([])
async function loadMw(id: string) {
  mwList.value = []
  if (!s.can('maintenance:read')) return
  try { mwList.value = ((await http.get('/maintenance-windows', { headers: { 'X-HG-Silent': '1' } })).data.items || []).filter((x: any) => x.agent_id === id) } catch { /* ignore */ }
}
async function openMw() {
  const { value: reason } = await ElMessageBox.prompt('请输入维护原因（至少 4 个字）', '设置维护窗口', { inputPattern: /^.{4,}$/, inputErrorMessage: '原因至少 4 个字' })
  const { value: mins } = await ElMessageBox.prompt('维护时长（分钟，1~240）', '设置维护窗口', { inputValue: '30', inputPattern: /^\d{1,3}$/, inputErrorMessage: '请输入整数分钟数' })
  await http.post('/maintenance-windows', { agent_id: cur.value.id, reason, minutes: Number(mins) })
  ElMessage.success('维护窗口已创建')
  loadMw(cur.value.id)
}
async function cancelMw(row: any) {
  await ElMessageBox.confirm('确认取消该维护窗口？', '取消维护窗口', { type: 'warning' })
  await http.post(`/maintenance-windows/${row.id}/cancel`)
  ElMessage.success('已取消')
  loadMw(cur.value.id)
}
const drawer = ref(false)
const cur = ref<any>(null)
const h = computed<any>(() => { const v = cur.value?.health; if (!v) return {}; return typeof v === 'string' ? JSON.parse(v) : v })
const recent = ref<any[]>([])
const recentLoading = ref(false)
const recentErr = ref('')
async function open(row: any) {
  cur.value = row
  drawer.value = true
  rd.value = null
  loadBaseline(row.id)
  loadMw(row.id)
  http.get(`/risk/hosts/${row.id}`, { headers: { 'X-HG-Silent': '1' } }).then((r) => { rd.value = r.data }).catch(() => {})
  try { const r = (await http.get(`/agents/${row.id}`, { headers: { 'X-HG-Silent': '1' } })).data; cur.value = r.agent || r } catch { /* keep row */ }
  loadRecent()
}
async function loadRecent() {
  if (!cur.value || !s.can('alert:read')) return
  recentLoading.value = true
  try { recent.value = (await http.get('/alerts', { params: { agent_id: cur.value.id, limit: 5 }, headers: { 'X-HG-Silent': '1' } })).data.items || []; recentErr.value = '' }
  catch (e) { recentErr.value = errMsg(e) } finally { recentLoading.value = false }
}
async function revoke(row: any) {
  await ElMessageBox.confirm(`吊销后主机 ${row.hostname} 的证书立即失效，Agent 将无法上报。确认吊销？`, '吊销主机', { type: 'warning', confirmButtonText: '确认吊销', confirmButtonClass: 'el-button--danger' })
  await http.post(`/agents/${row.id}/revoke`)
  ElMessage.success('已吊销')
  load(); loadStats()
}
const tokLoading = ref(false)
async function newToken() {
  tokLoading.value = true
  try {
    const r = await http.post('/install-tokens', { description: 'web', max_uses: 10, ttl_hours: 24 })
    await ElMessageBox.alert(`<p>令牌仅显示一次，有效 24 小时，最多使用 10 次：</p><pre style="white-space:pre-wrap;word-break:break-all;background:#f5f7fa;padding:8px;border-radius:6px">${r.data.token}</pre><p style="font-size:12px;color:#667085">安装：sudo ./install.sh --server https://&lt;中心端&gt;:8443 --token &lt;令牌&gt; --ca &lt;CA 文件&gt;</p>`, '安装令牌', { dangerouslyUseHTMLString: true })
  } finally { tokLoading.value = false }
}
onMounted(() => { load(); loadStats(); loadRisk(); if (route.query.risk) open({ id: route.query.risk as string, hostname: (route.query.q as string) || '' }) })
</script>
<style scoped>
.chip { display: flex; flex-direction: column; gap: 6px; font: inherit; text-align: left; cursor: pointer; padding: 14px 18px; }
.chip b { font-size: 24px; }
.chip:hover { box-shadow: var(--hg-shadow-hover); }
.chip.on { border-color: var(--hg-primary); box-shadow: 0 0 0 2px rgba(59,110,246,.18); }
.filters { margin-bottom: 8px; }
.filters :deep(.el-form-item) { margin-right: 10px; margin-bottom: 10px; }
.tags { display: flex; gap: 4px; flex-wrap: wrap; margin-top: 4px; }
.badges { display: flex; gap: 8px; margin-bottom: 8px; }
h4 { margin: 20px 0 10px; font-size: 14px; }
.rp { border: 1px solid; border-radius: 999px; padding: 1px 8px; font-size: 12px; font-weight: 600; white-space: nowrap; }
.riskbox { border: 1px solid; border-left-width: 4px; border-radius: 12px; padding: 12px 14px; margin-bottom: 16px; }
.rh { display: flex; gap: 14px; align-items: baseline; font-size: 14px; }
.rh > b { font-size: 18px; }
.stg { display: flex; gap: 6px; margin-top: 8px; flex-wrap: wrap; }
.rs { margin: 8px 0; padding-left: 18px; font-size: 13px; }
.err { color: var(--hg-danger); font-size: 12px; white-space: pre-wrap; }
</style>
