<template>
  <div>
    <PageHeader title="IOC 情报" subtitle="IP、域名、哈希、路径、命令行情报，入库时自动匹配告警。">
      <el-button v-if="s.can('ioc:write')" @click="retro" :loading="retroing">回溯匹配</el-button>
      <el-button v-if="s.can('ioc:write')" type="primary" :icon="Plus" @click="dlg = true">批量添加</el-button>
    </PageHeader>
    <section class="hg-card">
      <el-form inline class="filters" @submit.prevent="search">
        <el-form-item><el-select v-model="typ" clearable placeholder="全部类型" style="width:140px" @change="search"><el-option v-for="t in TYPES" :key="t" :value="t" :label="t" /></el-select></el-form-item>
        <el-form-item><el-input v-model="q" clearable placeholder="搜索值或描述" @keyup.enter="search" @clear="search" /></el-form-item>
        <el-form-item><el-button @click="search">查询</el-button></el-form-item>
      </el-form>
      <ErrorState v-if="error" :message="error" @retry="load" />
      <el-table v-else :data="items" v-loading="loading" class="hg-roomy">
        <template #empty><EmptyState title="暂无 IOC" /></template>
        <el-table-column prop="ioc_type" label="类型" width="90" />
        <el-table-column label="值" min-width="240" show-overflow-tooltip><template #default="{ row }"><span class="hg-mono">{{ row.value }}</span></template></el-table-column>
        <el-table-column prop="description" label="描述" min-width="160" show-overflow-tooltip />
        <el-table-column label="级别" width="96"><template #default="{ row }"><SeverityBadge :value="row.severity" /></template></el-table-column>
        <el-table-column prop="hits" label="命中" width="70" align="right" />
        <el-table-column label="启用" width="80"><template #default="{ row }"><el-switch :model-value="row.enabled" :disabled="!s.can('ioc:write')" @change="(v: any) => toggle(row, v)" /></template></el-table-column>
        <el-table-column label="创建时间" width="160"><template #default="{ row }">{{ fmtTime(row.created_at, false) }}</template></el-table-column>
        <el-table-column v-if="s.can('ioc:write')" label="操作" width="80"><template #default="{ row }"><el-button link type="danger" @click="del(row)">删除</el-button></template></el-table-column>
      </el-table>
      <el-pagination v-model:current-page="page" v-model:page-size="size" :page-sizes="[20, 50, 100]" :total="total" layout="total, sizes, prev, pager, next" style="margin-top:12px;justify-content:flex-end" @current-change="load" @size-change="search" />
    </section>

    <el-dialog v-model="dlg" title="批量添加 IOC" width="560px">
      <el-form label-width="80px">
        <el-form-item label="类型"><el-select v-model="f.type"><el-option v-for="t in TYPES" :key="t" :value="t" :label="t" /></el-select></el-form-item>
        <el-form-item label="级别"><el-select v-model="f.severity"><el-option v-for="x in ['CRITICAL','HIGH','MEDIUM','LOW']" :key="x" :value="x" :label="x" /></el-select></el-form-item>
        <el-form-item label="描述"><el-input v-model="f.description" placeholder="来源，如 abuse.ch" /></el-form-item>
        <el-form-item label="值"><el-input v-model="f.values" type="textarea" :rows="8" placeholder="每行一个" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="dlg = false">取消</el-button><el-button type="primary" :loading="saving" @click="save">保存</el-button></template>
    </el-dialog>
  </div>
</template>
<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'
import { http } from '../api/http'
import { useSession } from '../stores/session'
import PageHeader from '../components/PageHeader.vue'
import SeverityBadge from '../components/SeverityBadge.vue'
import EmptyState from '../components/EmptyState.vue'
import ErrorState from '../components/ErrorState.vue'
import { fmtTime, errMsg } from '../utils/format'

const TYPES = ['ip', 'domain', 'sha256', 'path', 'cmdline']
const s = useSession()
const items = ref<any[]>([])
const total = ref(0)
const page = ref(1)
const size = ref(20)
const q = ref('')
const typ = ref('')
const loading = ref(false)
const error = ref('')
async function load() {
  loading.value = true
  try {
    const r = (await http.get('/iocs', { params: { q: q.value || undefined, ioc_type: typ.value || undefined, limit: size.value, offset: (page.value - 1) * size.value }, headers: { 'X-HG-Silent': '1' } })).data
    items.value = r.items || []; total.value = r.total || 0; error.value = ''
  } catch (e) { error.value = errMsg(e) } finally { loading.value = false }
}
function search() { page.value = 1; load() }
async function toggle(row: any, v: boolean) { await http.patch(`/iocs/${row.id}`, { enabled: v }); row.enabled = v }
async function del(row: any) {
  await ElMessageBox.confirm(`删除 IOC ${row.value}？`, '删除', { type: 'warning' })
  await http.delete(`/iocs/${row.id}`); ElMessage.success('已删除'); load()
}
const retroing = ref(false)
async function retro() {
  retroing.value = true
  try { const r = (await http.post('/iocs/retro')).data; ElMessage.success(`已扫描 ${r.scanned} 条告警，命中 ${r.matched} 条`) } finally { retroing.value = false }
}
const dlg = ref(false)
const saving = ref(false)
const f = reactive({ type: 'ip', severity: 'HIGH', description: '', values: '' })
async function save() {
  const vals = f.values.split(/\r?\n/).map((x) => x.trim()).filter(Boolean)
  if (!vals.length) return ElMessage.warning('请填写值')
  saving.value = true
  try {
    const r = (await http.post('/iocs', { items: vals.map((v) => ({ ioc_type: f.type, value: v, severity: f.severity, description: f.description, enabled: true })) })).data
    ElMessage.success(`已保存 ${r.saved} 条`); dlg.value = false; f.values = ''; search()
  } finally { saving.value = false }
}
onMounted(load)
</script>
<style scoped>
.filters :deep(.el-form-item) { margin-right: 10px; margin-bottom: 10px; }
</style>
