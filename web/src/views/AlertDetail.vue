<template>
  <div>
    <ErrorState v-if="error && !d" :message="error" @retry="load" />
    <el-skeleton v-else-if="!d" :rows="10" animated />
    <template v-else>
      <PageHeader :title="a.rule_name" :subtitle="a.summary || ''">
        <el-button :icon="Back" @click="$router.push('/alerts')">返回列表</el-button>
        <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
      </PageHeader>
      <div class="badges">
        <SeverityBadge :value="a.severity" show-code />
        <StatusBadge v-bind="lookup(ALERT_STATUS, a.status)" />
        <span class="cat"><i :style="{ background: categoryColor(a.category) }" />{{ categoryLabel(a.category) }}</span>
        <span class="hg-muted">共 {{ a.occurrence_count }} 次 · 首次 {{ fmtTime(a.first_seen_at) }} · 最近 {{ fmtTime(a.last_seen_at) }}</span>
      </div>

      <div class="layout">
        <div class="col">
          <section class="hg-card">
            <h3 class="hg-card-title">告警摘要与规则说明</h3>
            <el-descriptions :column="2" border size="small" class="mt">
              <el-descriptions-item label="规则">{{ a.rule_name }}</el-descriptions-item>
              <el-descriptions-item label="规则 Key"><span class="hg-mono">{{ empty(a.rule_key) }}</span></el-descriptions-item>
              <el-descriptions-item label="规则版本">{{ empty(a.rule_version) }}</el-descriptions-item>
              <el-descriptions-item label="事件源">{{ empty(n.source) }}</el-descriptions-item>
              <el-descriptions-item label="Falco 输出" :span="2"><span class="hg-mono wrap">{{ empty(raw.output) }}</span></el-descriptions-item>
              <el-descriptions-item label="标签" :span="2"><el-tag v-for="t in raw.tags || []" :key="t" size="small" effect="plain" style="margin:2px">{{ t }}</el-tag><span v-if="!(raw.tags || []).length">无数据</span></el-descriptions-item>
            </el-descriptions>
          </section>

          <section class="hg-card hg-section pb">
            <h3 class="hg-card-title">处理建议 · {{ pb.title }}</h3>
            <p class="risk">{{ f(pb.risk) }}</p>
            <el-collapse v-model="pbOpen" class="mt">
              <el-collapse-item title="1. 研判要点" name="triage"><ol><li v-for="(x, i) in pb.triage" :key="i">{{ f(x) }}</li></ol></el-collapse-item>
              <el-collapse-item title="2. 遏制措施" name="contain"><ol><li v-for="(x, i) in pb.contain" :key="i">{{ f(x) }}</li></ol></el-collapse-item>
              <el-collapse-item title="3. 排查命令（已按告警字段填充，执行前请核对）" name="inv">
                <div v-for="(c, i) in pb.investigate" :key="i" class="cmd">
                  <div class="cmd-h"><span>{{ c.label }}</span><el-button link size="small" :icon="CopyDocument" @click="copyText(f(c.cmd))">复制</el-button></div>
                  <pre class="code">{{ f(c.cmd) }}</pre>
                </div>
              </el-collapse-item>
              <el-collapse-item title="4. 清除与恢复" name="erad"><ol><li v-for="(x, i) in pb.eradicate" :key="i">{{ f(x) }}</li></ol></el-collapse-item>
              <el-collapse-item title="5. 误报判断" name="fp"><ol><li v-for="(x, i) in pb.falsePositive" :key="i">{{ f(x) }}</li></ol></el-collapse-item>
            </el-collapse>
            <p class="hg-muted note">&lt;xxx&gt; 表示告警未携带该字段，需手工替换。结束进程、封禁 IP 等操作请在确认后执行。</p>
          </section>

          <section class="hg-card hg-section">
            <h3 class="hg-card-title">进程信息与进程链</h3>
            <el-descriptions :column="2" border size="small" class="mt">
              <el-descriptions-item label="进程名">{{ empty(p.name || a.process_name) }}</el-descriptions-item>
              <el-descriptions-item label="PID / PPID">{{ empty(p.pid) }} / {{ empty(p.ppid) }}</el-descriptions-item>
              <el-descriptions-item label="可执行文件" :span="2"><span class="hg-mono">{{ empty(p.exe) }}</span></el-descriptions-item>
              <el-descriptions-item label="用户">{{ empty(a.user_name) }}<span v-if="u.uid !== undefined && u.uid !== null" class="hg-muted">（uid {{ u.uid }}）</span></el-descriptions-item>
              <el-descriptions-item label="容器">{{ empty(of['container.name'] || of['container.id'], '不适用（宿主机）') }}</el-descriptions-item>
            </el-descriptions>
            <div v-if="sc" class="mt">
              <h3 class="hg-card-title">脚本内容检查</h3>
              <el-descriptions :column="2" border size="small" class="mt">
                <el-descriptions-item label="脚本路径" :span="2"><span class="hg-mono">{{ sc.path }}</span></el-descriptions-item>
                <el-descriptions-item label="SHA256" :span="2"><span class="hg-mono">{{ empty(sc.sha256) }}</span></el-descriptions-item>
                <el-descriptions-item label="大小 / 权限">{{ sc.size }} B / {{ sc.mode }}（属主 uid {{ sc.owner_uid }}）</el-descriptions-item>
                <el-descriptions-item label="检查结果">{{ sc.hits?.length ? `命中 ${sc.hits.length} 条高危特征（${(sc.categories || []).join('、')}）` : '未发现高危特征' }}</el-descriptions-item>
              </el-descriptions>
              <el-table v-if="sc.hits?.length" :data="sc.hits" size="small" class="mt">
                <el-table-column prop="id" label="特征" width="200" />
                <el-table-column prop="line" label="行" width="60" />
                <el-table-column prop="snippet" label="片段" show-overflow-tooltip />
              </el-table>
              <el-button v-if="sc.sha256 && s.can('allowlist:write')" size="small" class="mt" @click="allowScriptHash">将此脚本（按哈希）加入白名单</el-button>
            </div>
            <div class="chain" aria-label="进程链">
              <span class="node">{{ empty(a.parent_process, '未知父进程') }}</span><el-icon><Right /></el-icon><span class="node cur">{{ empty(p.name || a.process_name) }}</span>
              <span class="hg-muted" style="font-size:12px;margin-left:8px">祖先进程链：当前事件未采集 proc.aname 字段</span>
            </div>
            <h4>命令行</h4>
            <pre class="code">{{ empty(a.cmdline) }}</pre>
            <p class="hg-muted note">敏感参数（密码、令牌、URL 凭据等）已在中心端脱敏；无 sensitive:read 权限时命令行会被遮盖。</p>
          </section>

          <section class="hg-card hg-section">
            <h3 class="hg-card-title">文件与网络行为</h3>
            <el-descriptions :column="2" border size="small" class="mt">
              <el-descriptions-item label="文件路径" :span="2"><span class="hg-mono">{{ empty(n.file?.path, '不适用') }}</span></el-descriptions-item>
              <el-descriptions-item label="文件操作">{{ empty(n.file?.operation, '不适用') }}</el-descriptions-item>
              <el-descriptions-item label="协议">{{ empty(n.network?.protocol, '不适用') }}</el-descriptions-item>
              <el-descriptions-item label="远程地址" :span="2"><span class="hg-mono">{{ a.remote_ip ? a.remote_ip + (a.remote_port ? ':' + a.remote_port : '') : '不适用' }}</span></el-descriptions-item>
            </el-descriptions>
          </section>

          <section class="hg-card hg-section">
            <div class="hg-card-head" style="margin-bottom:8px"><h3 class="hg-card-title">原始 Falco JSON</h3>
              <el-button size="small" :icon="CopyDocument" :disabled="!a.last_sample" @click="copy">复制</el-button></div>
            <pre v-if="a.last_sample" class="code json">{{ JSON.stringify(raw && Object.keys(raw).length ? raw : a.last_sample, null, 2) }}</pre>
            <EmptyState v-else title="原始样本不可见" desc="需要 sensitive:read 权限" />
          </section>
        </div>

        <div class="col side">
          <section v-if="s.can('alert:write')" class="hg-card">
            <h3 class="hg-card-title">处置</h3>
            <el-form label-position="top" class="mt" @submit.prevent>
              <el-form-item label="处理状态"><el-select v-model="st" style="width:100%"><el-option v-for="(v, k) in ALERT_STATUS" :key="k" :value="k" :label="v.label" /></el-select></el-form-item>
              <el-form-item label="说明" :error="commentErr"><el-input v-model="comment" type="textarea" :rows="3" placeholder="误报/忽略时必填" /></el-form-item>
              <div style="display:flex;gap:8px">
                <el-button type="primary" :loading="saving" :disabled="st === a.status && !comment" @click="update">更新状态</el-button>
                <el-button :loading="noting" :disabled="!comment.trim()" @click="note">仅添加备注</el-button>
              </div>
            </el-form>
          </section>

          <section class="hg-card" :class="{ 'hg-section': s.can('alert:write') }">
            <h3 class="hg-card-title">主机信息</h3>
            <el-descriptions :column="1" border size="small" class="mt">
              <el-descriptions-item label="主机名">{{ empty(host.hostname || a.hostname) }}</el-descriptions-item>
              <el-descriptions-item label="IP">{{ empty(host.primary_ip) }}</el-descriptions-item>
              <el-descriptions-item label="系统">{{ empty(host.os) }}</el-descriptions-item>
              <el-descriptions-item label="内核">{{ empty(host.kernel_version) }}</el-descriptions-item>
              <el-descriptions-item label="Falco">{{ empty(host.falco_version || n.falco_version) }}</el-descriptions-item>
            </el-descriptions>
            <el-button v-if="s.can('agent:read')" link type="primary" class="mt" @click="$router.push({ path: '/agents', query: { q: a.hostname } })">查看主机 →</el-button>
          </section>

          <section class="hg-card hg-section">
            <h3 class="hg-card-title">IOC 与取证</h3>
            <div v-if="(a.ioc_hits || []).length" class="mt"><el-tag v-for="h in a.ioc_hits" :key="h.ioc_id + h.field" type="danger" style="margin:0 4px 4px 0">IOC {{ h.ioc_type }}: {{ h.value }}</el-tag></div>
            <div v-else class="hg-muted mt" style="font-size:12px">未命中 IOC</div>
            <div v-if="s.can('forensics:run')" class="mt" style="display:flex;gap:8px">
              <el-button size="small" :loading="fx" @click="runTask('collect', { pid: n.process?.pid })">一键取证</el-button>
              <el-button size="small" :loading="fx" :disabled="!n.process?.exe" @click="runTask('hash_file', { path: n.process?.exe })">计算 exe 哈希</el-button>
            </div>
            <div v-for="t in tasks" :key="t.id" class="mt task">
              <div><b>{{ t.task_type }}</b> · <el-tag size="small" :type="t.status === 'completed' ? 'success' : t.status === 'failed' ? 'danger' : 'info'">{{ t.status }}</el-tag> <span class="hg-muted">{{ fmtTime(t.created_at, false) }}</span></div>
              <div v-if="t.error" style="color:var(--hg-danger);font-size:12px">{{ t.error }}</div>
              <pre v-if="t.result" class="tres">{{ JSON.stringify(t.result, null, 2) }}</pre>
            </div>
          </section>

          <section class="hg-card hg-section">
            <h3 class="hg-card-title">关联告警</h3>
            <p class="hg-muted note">同主机同规则的其他告警</p>
            <ErrorState v-if="relErr" :message="relErr" @retry="loadRelated" />
            <EmptyState v-else-if="!related.length" title="无关联告警" />
            <ul v-else class="rel">
              <li v-for="r in related" :key="r.id"><router-link :to="'/alerts/' + r.id" class="hg-link">{{ fmtTime(r.last_seen_at) }}</router-link>
                <span>×{{ r.occurrence_count }}</span><StatusBadge v-bind="lookup(ALERT_STATUS, r.status)" /></li>
            </ul>
          </section>

          <section class="hg-card hg-section">
            <h3 class="hg-card-title">调查备注与状态流转</h3>
            <EmptyState v-if="!d.notes?.length" title="暂无记录" />
            <el-timeline v-else class="mt">
              <el-timeline-item v-for="x in d.notes" :key="x.id" :timestamp="fmtTime(x.created_at)">
                <b>{{ x.username || x.user_id }}</b>：{{ x.content }}
              </el-timeline-item>
            </el-timeline>
          </section>
        </div>
      </div>
    </template>
  </div>
</template>
<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Back, Refresh, Right, CopyDocument } from '@element-plus/icons-vue'
import { http } from '../api/http'
import { useSession } from '../stores/session'
import PageHeader from '../components/PageHeader.vue'
import StatusBadge from '../components/StatusBadge.vue'
import SeverityBadge from '../components/SeverityBadge.vue'
import EmptyState from '../components/EmptyState.vue'
import ErrorState from '../components/ErrorState.vue'
import { getPlaybook, fill, type PlaybookVars } from '../utils/playbook'
import { ALERT_STATUS, categoryLabel, categoryColor, lookup, empty, fmtTime, errMsg } from '../utils/format'

const s = useSession()
const tasks = ref<any[]>([])
const fx = ref(false)
let timer: any = null
async function loadTasks() {
  if (!s.can('forensics:read')) return
  try { tasks.value = (await http.get('/forensics/tasks', { params: { alert_id: id }, headers: { 'X-HG-Silent': '1' } })).data.items || [] } catch { /* ignore */ }
  clearTimeout(timer)
  if (tasks.value.some((t) => t.status === 'pending' || t.status === 'running')) timer = setTimeout(loadTasks, 5000)
}
async function runTask(type: string, params: any) {
  fx.value = true
  try { await http.post('/forensics/tasks', { alert_id: id, task_type: type, params }); ElMessage.success('任务已下发，Agent 约 30 秒内执行'); loadTasks() } finally { fx.value = false }
}
onUnmounted(() => clearTimeout(timer))
const id = useRoute().params.id as string
const d = ref<any>(null)
const loading = ref(false)
const error = ref('')
const a = computed<any>(() => d.value?.alert || {})
const host = computed<any>(() => d.value?.host || {})
const n = computed<any>(() => a.value.normalized || {})
const raw = computed<any>(() => n.value.raw || a.value.last_sample?.raw || {})
const of = computed<any>(() => raw.value.output_fields || {})
const p = computed<any>(() => n.value.process || {})
const sc = computed<any>(() => n.value.script || null)
async function allowScriptHash() {
  try {
    await http.post('/allowlists', { name: `脚本 ${sc.value.path}`.slice(0, 120), type: 'script_sha256', rule_key: a.value.rule_key, value: [sc.value.sha256], scope: { global: true }, reason: '人工研判为正常脚本（按内容哈希）' })
    ElMessage.success('已提交白名单，待审批后生效')
  } catch { /* handled globally */ }
}
const u = computed<any>(() => n.value.user || {})
const pbOpen = ref(['triage', 'contain', 'inv'])
const pb = computed(() => getPlaybook(a.value.rule_name, a.value.category))
const vars = computed<PlaybookVars>(() => ({
  pid: p.value.pid, ppid: p.value.ppid, exe: p.value.exe || of.value['proc.exepath'] || of.value['proc.exe'],
  proc: p.value.name || a.value.process_name, parent: a.value.parent_process || of.value['proc.pname'],
  user: a.value.user_name, file: n.value.file?.path || of.value['fd.name'], rip: a.value.remote_ip, rport: a.value.remote_port,
  cmdline: a.value.cmdline, container: of.value['container.name'], host: host.value.hostname || a.value.hostname,
}))
const f = (x: string) => fill(x, vars.value)
async function copyText(t: string) {
  try { await navigator.clipboard.writeText(t); ElMessage.success('已复制') }
  catch { ElMessage.error('复制失败：浏览器不允许访问剪贴板') }
}
const st = ref('')
const comment = ref('')
const commentErr = ref('')
const saving = ref(false)
const noting = ref(false)

async function load() {
  loading.value = true
  try {
    d.value = (await http.get(`/alerts/${id}`, { headers: { 'X-HG-Silent': '1' } })).data
    st.value = d.value.alert.status
    error.value = ''
    loadRelated()
  } catch (e) { error.value = errMsg(e) } finally { loading.value = false }
}
const related = ref<any[]>([])
const relErr = ref('')
async function loadRelated() {
  try {
    const r = await http.get('/alerts', { params: { agent_id: a.value.agent_id, rule_key: a.value.rule_key, limit: 6 }, headers: { 'X-HG-Silent': '1' } })
    related.value = (r.data.items || []).filter((x: any) => x.id !== id).slice(0, 5)
    relErr.value = ''
  } catch (e) { relErr.value = errMsg(e) }
}
async function update() {
  commentErr.value = ''
  if (['false_positive', 'ignored'].includes(st.value) && !comment.value.trim()) { commentErr.value = '标记为误报或忽略时必须填写说明'; return }
  saving.value = true
  try {
    await http.patch(`/alerts/${id}/status`, { status: st.value, comment: comment.value })
    ElMessage.success('状态已更新'); comment.value = ''; load()
  } finally { saving.value = false }
}
async function note() {
  noting.value = true
  try { await http.post(`/alerts/${id}/notes`, { content: comment.value }); ElMessage.success('备注已添加'); comment.value = ''; load() }
  finally { noting.value = false }
}
async function copy() {
  try { await navigator.clipboard.writeText(JSON.stringify(raw.value, null, 2)); ElMessage.success('已复制') }
  catch { ElMessage.error('复制失败：浏览器不允许访问剪贴板') }
}
onMounted(load)
</script>
<style scoped>
.badges { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin: -8px 0 20px; }
.cat { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; }
.cat i { width: 8px; height: 8px; border-radius: 2px; }
.layout { display: grid; grid-template-columns: minmax(0, 1fr) 360px; gap: var(--hg-gap-card); align-items: start; }
@media (max-width: 1280px) { .layout { grid-template-columns: minmax(0, 1fr); } }
.mt { margin-top: 12px; }
h4 { margin: 16px 0 8px; font-size: 13px; }
.code { background: #0f172a; color: #e2e8f0; padding: 12px 14px; border-radius: 8px; font-family: var(--hg-font-mono); font-size: 12px; white-space: pre-wrap; word-break: break-all; margin: 0; }
.json { max-height: 420px; overflow: auto; }
.wrap { white-space: pre-wrap; word-break: break-all; }
.note { font-size: 12px; margin: 6px 0 0; }
.chain { display: flex; align-items: center; gap: 8px; margin-top: 14px; flex-wrap: wrap; }
.node { padding: 4px 10px; border: 1px solid var(--hg-border); border-radius: 6px; font-family: var(--hg-font-mono); font-size: 12px; background: #f8fafc; }
.node.cur { border-color: var(--hg-danger); color: var(--hg-danger); background: var(--hg-danger-soft); }
.rel { list-style: none; padding: 0; margin: 8px 0 0; display: flex; flex-direction: column; gap: 8px; }
.risk { margin: 8px 0 0; padding: 10px 12px; background: var(--hg-danger-soft); border-left: 3px solid var(--hg-danger); border-radius: 6px; font-size: 13px; line-height: 1.6; }
.pb ol { margin: 0; padding-left: 20px; line-height: 1.8; font-size: 13px; }
.cmd { margin-bottom: 10px; }
.cmd-h { display: flex; justify-content: space-between; align-items: center; font-size: 12.5px; margin-bottom: 4px; }
.rel li { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 13px; }
</style>
