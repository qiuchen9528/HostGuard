<template>
  <div>
    <PageHeader title="白名单" subtitle="对已确认的正常行为抑制告警，新建条目需审批后生效。">
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
      <el-button v-if="s.can('allowlist:write')" type="primary" :icon="Plus" @click="dlg = true">新建白名单</el-button>
    </PageHeader>

    <div class="hg-grid hg-grid-4">
      <button v-for="c in cards" :key="c.k" class="hg-card stat" :class="{ on: st === c.k }" @click="st = st === c.k ? '' : c.k; load()">
        <span class="hg-muted">{{ c.label }}</span><b :style="{ color: c.color }">{{ c.value }}</b>
      </button>
    </div>

    <section class="hg-card hg-section">
      <div class="bar">
        <el-input v-model="kw" placeholder="搜索名称 / 值 / 原因" clearable :prefix-icon="Search" style="width:240px" />
        <el-select v-model="st" placeholder="状态" clearable style="width:130px" @change="load"><el-option v-for="(v, k) in ALLOW_STATUS" :key="k" :value="k" :label="v.label" /></el-select>
        <el-select v-model="tp" placeholder="类型" clearable style="width:130px"><el-option v-for="(v, k) in ALLOW_TYPE" :key="k" :value="k" :label="v" /></el-select>
      </div>
      <ErrorState v-if="error" :message="error" @retry="load" />
      <div v-else class="hg-table-wrap" v-loading="loading">
        <el-table :data="paged">
          <template #empty><EmptyState title="暂无白名单" /></template>
          <el-table-column label="名称" min-width="180"><template #default="{ row }"><b>{{ row.name }}</b><div class="hg-muted sm" :title="row.reason">{{ empty(row.reason, '未填写原因') }}</div></template></el-table-column>
          <el-table-column label="类型" width="100"><template #default="{ row }"><el-tag effect="plain" size="small">{{ ALLOW_TYPE[row.type] || row.type }}</el-tag></template></el-table-column>
          <el-table-column label="匹配值" min-width="200"><template #default="{ row }"><div class="vals"><code v-for="v in row.value || []" :key="v">{{ v }}</code></div></template></el-table-column>
          <el-table-column label="规则" min-width="150"><template #default="{ row }"><span class="hg-mono sm">{{ empty(row.rule_key, '全部规则') }}</span></template></el-table-column>
          <el-table-column label="状态" width="100"><template #default="{ row }"><StatusBadge v-bind="lookup(ALLOW_STATUS, row.status)" /></template></el-table-column>
          <el-table-column label="命中" width="80" align="right"><template #default="{ row }"><span class="num">{{ fmtNum(row.hit_count || 0) }}</span></template></el-table-column>
          <el-table-column label="过期时间" width="150"><template #default="{ row }">{{ row.expires_at ? fmtTime(row.expires_at, false) : '永久' }}</template></el-table-column>
          <el-table-column label="操作" width="130" fixed="right"><template #default="{ row }">
            <template v-if="row.status === 'pending' && s.can('allowlist:approve')"><el-button link type="success" @click="act(row, 'approve')">批准</el-button><el-button link type="danger" @click="act(row, 'reject')">拒绝</el-button></template>
            <el-button v-if="row.status === 'active' && s.can('allowlist:write')" link type="warning" @click="act(row, 'disable')">停用</el-button>
            <el-button v-if="(row.status === 'disabled' || row.status === 'rejected') && s.can('allowlist:write')" link type="danger" @click="del(row)">删除</el-button>
          </template></el-table-column>
        </el-table>
        <div class="hg-pager"><el-pagination layout="total, sizes, prev, pager, next" :total="filtered.length" :page-sizes="[20, 50, 100]" v-model:page-size="alSize" v-model:current-page="alPage" /></div>
      </div>
    </section>

    <el-dialog v-model="dlg" title="新建白名单" width="580px">
      <el-form label-width="90px">
        <el-form-item label="名称" required><el-input v-model="f.name" /></el-form-item>
        <el-form-item label="类型"><el-select v-model="f.type"><el-option v-for="(v, k) in ALLOW_TYPE" :key="k" :value="k" :label="v" /></el-select></el-form-item>
        <el-form-item label="规则 Key"><el-input v-model="f.rule_key" placeholder="空为全部规则" /></el-form-item>
        <el-form-item label="值" required><el-input v-model="val" placeholder="逗号分隔，支持通配，不允许单独 *" /></el-form-item>
        <el-form-item label="范围"><el-input v-model="agents" placeholder="主机 ID，逗号分隔；空为全局" /></el-form-item>
        <el-form-item label="原因" required><el-input v-model="f.reason" type="textarea" :rows="3" /></el-form-item>
        <el-form-item label="过期时间"><el-date-picker v-model="f.expires_at" type="datetime" placeholder="不填为永久" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="dlg = false">取消</el-button><el-button type="primary" :loading="saving" @click="create">提交审批</el-button></template>
    </el-dialog>
  </div>
</template>
<script setup lang="ts">
import { ref, reactive, computed, onMounted, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, Plus, Search } from '@element-plus/icons-vue'
import { http } from '../api/http'
import { useSession } from '../stores/session'
import PageHeader from '../components/PageHeader.vue'
import StatusBadge from '../components/StatusBadge.vue'
import EmptyState from '../components/EmptyState.vue'
import ErrorState from '../components/ErrorState.vue'
import { ALLOW_STATUS, ALLOW_TYPE, lookup, empty, fmtTime, fmtNum, errMsg } from '../utils/format'

const s = useSession()
const items = ref<any[]>([])
const all = ref<any[]>([])
const st = ref('')
const tp = ref('')
const kw = ref('')
const loading = ref(false)
const error = ref('')
const alPage = ref(1)
const alSize = ref(20)
const paged = computed(() => filtered.value.slice((alPage.value - 1) * alSize.value, alPage.value * alSize.value))
watch([kw, tp, st], () => { alPage.value = 1 })
const filtered = computed(() => items.value.filter((r) => (!tp.value || r.type === tp.value) &&
  (!kw.value || `${r.name} ${(r.value || []).join(' ')} ${r.reason || ''}`.toLowerCase().includes(kw.value.toLowerCase()))))
const cnt = (k: string) => all.value.filter((r) => r.status === k).length
const cards = computed(() => [
  { k: '', label: '全部', value: all.value.length, color: 'var(--hg-text-primary)' },
  { k: 'pending', label: '待审批', value: cnt('pending'), color: 'var(--hg-warning)' },
  { k: 'active', label: '生效中', value: cnt('active'), color: 'var(--hg-success)' },
  { k: 'disabled', label: '已停用', value: cnt('disabled'), color: '#475467' },
])
async function load() {
  loading.value = true
  try {
    all.value = (await http.get('/allowlists', { headers: { 'X-HG-Silent': '1' } })).data.items || []
    items.value = st.value ? all.value.filter((r) => r.status === st.value) : all.value
    error.value = ''
  } catch (e) { error.value = errMsg(e) } finally { loading.value = false }
}
const dlg = ref(false)
const saving = ref(false)
const val = ref('')
const agents = ref('')
const f = reactive<any>({ name: '', type: 'process', rule_key: '', reason: '', expires_at: null })
async function create() {
  const v = val.value.split(',').map((x) => x.trim()).filter(Boolean)
  if (!f.name || !v.length || !f.reason) return ElMessage.warning('请填写名称、值和原因')
  const ids = agents.value.split(',').map((x) => x.trim()).filter(Boolean)
  saving.value = true
  try {
    await http.post('/allowlists', { ...f, rule_key: f.rule_key || undefined, value: v, scope: ids.length ? { agent_ids: ids } : { global: true } })
    dlg.value = false; ElMessage.success('已提交，等待审批'); load()
  } finally { saving.value = false }
}
const actText: Record<string, string> = { approve: '批准', reject: '拒绝', disable: '停用' }
async function act(r: any, a: string) {
  await ElMessageBox.confirm(`确认${actText[a]}白名单「${r.name}」？`, actText[a], { type: a === 'approve' ? 'info' : 'warning' })
  await http.post(`/allowlists/${r.id}/${a}`); ElMessage.success(`已${actText[a]}`); load()
}
async function del(r: any) {
  await ElMessageBox.confirm(`确认删除白名单「${r.name}」？删除后不可恢复（审计日志会保留记录）。`, '删除', { type: 'warning' })
  await http.delete(`/allowlists/${r.id}`); ElMessage.success('已删除'); load()
}
onMounted(load)
</script>
<style scoped>
.stat { display: flex; flex-direction: column; gap: 6px; font: inherit; text-align: left; cursor: pointer; padding: 16px 20px; }
.stat b { font-size: 24px; font-variant-numeric: tabular-nums; }
.stat.on { border-color: var(--hg-primary); box-shadow: 0 0 0 2px rgba(59,110,246,.18); }
.bar { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }
.sm { font-size: 12px; margin-top: 2px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.vals { display: flex; flex-wrap: wrap; gap: 4px; }
.vals code { font-family: var(--hg-font-mono); font-size: 12px; background: #f2f4f8; color: #344054; padding: 1px 6px; border-radius: 6px; }
.num { font-variant-numeric: tabular-nums; }
</style>
