<template>
  <div>
    <PageHeader title="规则管理" subtitle="维护 Falco 检测规则，打包后按阶段灰度发布到主机。">
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
      <el-button v-if="s.can('rule:write')" type="primary" :icon="Plus" @click="edit({})">新建规则</el-button>
    </PageHeader>

    <div class="hg-grid hg-grid-4">
      <div v-for="c in cards" :key="c.label" class="hg-card stat"><span class="hg-muted">{{ c.label }}</span><b :style="{ color: c.color }">{{ c.value }}</b></div>
    </div>

    <section class="hg-card hg-section">
      <el-tabs v-model="tab">
        <el-tab-pane label="规则列表" name="rules">
          <div class="bar">
            <el-input v-model="kw" placeholder="搜索 Key / 名称" clearable :prefix-icon="Search" style="width:220px" />
            <el-select v-model="cat" placeholder="类别" clearable style="width:150px"><el-option v-for="x in cats" :key="x" :value="x" :label="categoryLabel(x)" /></el-select>
            <el-select v-model="sev" placeholder="级别" clearable style="width:120px"><el-option v-for="x in SEVERITIES" :key="x" :value="x" :label="SEVERITY[x].label" /></el-select>
          </div>
          <ErrorState v-if="error" :message="error" @retry="load" />
          <div v-else class="hg-table-wrap" v-loading="loading">
            <el-table :data="rulesPaged">
              <template #empty><EmptyState title="暂无规则" /></template>
              <el-table-column label="规则" min-width="240"><template #default="{ row }"><b>{{ row.name }}</b><div class="hg-mono hg-muted key">{{ row.rule_key }}</div></template></el-table-column>
              <el-table-column label="类别" width="150"><template #default="{ row }"><span class="cat"><i :style="{ background: categoryColor(row.category) }" />{{ categoryLabel(row.category) }}</span></template></el-table-column>
              <el-table-column label="级别" width="100"><template #default="{ row }"><SeverityBadge :value="row.severity" /></template></el-table-column>
              <el-table-column label="版本" width="80"><template #default="{ row }"><span class="hg-mono">v{{ row.version }}</span></template></el-table-column>
              <el-table-column label="状态" width="110"><template #default="{ row }"><StatusBadge v-bind="lookup(RULE_STATUS, row.status)" /></template></el-table-column>
              <el-table-column label="启用" width="80"><template #default="{ row }"><span :class="['dot', row.enabled ? 'on' : 'off']">{{ row.enabled ? '启用' : '停用' }}</span></template></el-table-column>
              <el-table-column label="更新时间" width="160"><template #default="{ row }">{{ fmtTime(row.updated_at, false) }}</template></el-table-column>
              <el-table-column v-if="s.can('rule:write')" label="操作" width="80" fixed="right"><template #default="{ row }"><el-button link type="primary" @click="edit(row)">编辑</el-button></template></el-table-column>
            </el-table>
            <div class="hg-pager"><el-pagination layout="total, sizes, prev, pager, next" :total="filtered.length" :page-sizes="[20, 50, 100]" v-model:page-size="ruleSize" v-model:current-page="rulePage" /></div>
          </div>
        </el-tab-pane>
        <el-tab-pane label="发布记录" name="deploy">
          <div v-if="s.can('rule:deploy')" class="deploy">
            <span class="hg-muted">新建发布</span>
            <el-select v-model="dep.stage" style="width:110px"><el-option v-for="(v, k) in DEPLOY_STAGE" :key="k" :value="k" :label="v" /></el-select>
            <el-input-number v-model="dep.rollout_percent" :min="1" :max="100" style="width:130px" /><span class="hg-muted">%</span>
            <el-input v-model="tags" placeholder="目标标签，逗号分隔，空为全部" style="width:240px" />
            <el-button type="primary" :loading="deploying" @click="deploy">打包并发布</el-button>
          </div>
          <div class="hg-table-wrap" v-loading="loading">
            <el-table :data="depsPaged">
              <template #empty><EmptyState title="暂无发布记录" /></template>
              <el-table-column label="版本" min-width="150"><template #default="{ row }"><span class="hg-mono">{{ row.rule_version }}</span><div class="hg-muted key">上一版本 {{ empty(row.previous_version, '—') }}</div></template></el-table-column>
              <el-table-column label="阶段" width="90"><template #default="{ row }"><el-tag effect="plain" size="small">{{ DEPLOY_STAGE[row.stage] || row.stage }}</el-tag></template></el-table-column>
              <el-table-column label="状态" width="110"><template #default="{ row }"><StatusBadge v-bind="lookup(DEPLOY_STATUS, row.status)" /></template></el-table-column>
              <el-table-column label="进度" min-width="200"><template #default="{ row }">
                <el-progress :percentage="prog(row)" :status="row.failed_agents ? 'exception' : prog(row) === 100 ? 'success' : undefined" :stroke-width="8" />
                <div class="hg-muted key">成功 {{ row.success_agents ?? 0 }} / 共 {{ row.total_agents ?? 0 }}<span v-if="row.failed_agents" class="fail">，失败 {{ row.failed_agents }}</span></div>
              </template></el-table-column>
              <el-table-column label="创建时间" width="160"><template #default="{ row }">{{ fmtTime(row.created_at, false) }}</template></el-table-column>
              <el-table-column v-if="s.can('rule:deploy')" label="操作" width="80" fixed="right"><template #default="{ row }"><el-button v-if="row.previous_version" link type="danger" @click="rollback(row)">回滚</el-button></template></el-table-column>
            </el-table>
            <div class="hg-pager"><el-pagination layout="total, sizes, prev, pager, next" :total="deps.length" :page-sizes="[20, 50, 100]" v-model:page-size="depSize" v-model:current-page="depPage" /></div>
          </div>
        </el-tab-pane>
      </el-tabs>
    </section>

    <el-dialog v-model="dlg" :title="cur.id ? '编辑规则' : '新建规则'" width="820px">
      <el-form label-width="80px">
        <div class="row2">
          <el-form-item label="Key"><el-input v-model="cur.rule_key" :disabled="!!cur.id" /></el-form-item>
          <el-form-item label="名称"><el-input v-model="cur.name" /></el-form-item>
          <el-form-item label="类别"><el-select v-model="cur.category"><el-option v-for="x in cats" :key="x" :value="x" :label="categoryLabel(x)" /></el-select></el-form-item>
          <el-form-item label="级别"><el-select v-model="cur.severity"><el-option v-for="x in SEVERITIES" :key="x" :value="x" :label="SEVERITY[x].label" /></el-select></el-form-item>
        </div>
        <el-form-item label="启用"><el-switch v-model="cur.enabled" /></el-form-item>
        <el-form-item label="YAML"><el-input v-model="cur.yaml_content" type="textarea" :rows="14" class="yaml" /></el-form-item>
        <el-alert v-if="val" :type="val.valid ? 'success' : 'error'" :title="val.valid ? '校验通过' : (val.errors || []).join('; ')" :description="(val.warnings || []).join('; ')" show-icon :closable="false" />
      </el-form>
      <template #footer><el-button @click="dlg = false">取消</el-button><el-button @click="validate">校验</el-button><el-button type="primary" :loading="saving" @click="save">保存</el-button></template>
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
import SeverityBadge from '../components/SeverityBadge.vue'
import EmptyState from '../components/EmptyState.vue'
import ErrorState from '../components/ErrorState.vue'
import { SEVERITY, SEVERITIES, RULE_STATUS, DEPLOY_STAGE, DEPLOY_STATUS, lookup, empty, fmtTime, categoryLabel, categoryColor, errMsg } from '../utils/format'

const s = useSession()
const cats = ['reverse_shell', 'malicious_script', 'malicious_process', 'webshell', 'persistence', 'agent_health', 'custom']
const tab = ref('rules')
const rules = ref<any[]>([])
const deps = ref<any[]>([])
const loading = ref(false)
const error = ref('')
const kw = ref('')
const cat = ref('')
const sev = ref('')
const rulePage = ref(1)
const ruleSize = ref(20)
const depPage = ref(1)
const depSize = ref(20)
const rulesPaged = computed(() => filtered.value.slice((rulePage.value - 1) * ruleSize.value, rulePage.value * ruleSize.value))
const depsPaged = computed(() => deps.value.slice((depPage.value - 1) * depSize.value, depPage.value * depSize.value))
watch([kw, cat, sev], () => { rulePage.value = 1 })
const filtered = computed(() => rules.value.filter((r) =>
  (!kw.value || `${r.rule_key} ${r.name}`.toLowerCase().includes(kw.value.toLowerCase())) && (!cat.value || r.category === cat.value) && (!sev.value || r.severity === sev.value)))
const cards = computed(() => [
  { label: '规则总数', value: rules.value.length, color: 'var(--hg-text-primary)' },
  { label: '已启用', value: rules.value.filter((r) => r.enabled).length, color: 'var(--hg-success)' },
  { label: '严重 / 高危', value: rules.value.filter((r) => ['CRITICAL', 'HIGH'].includes(r.severity)).length, color: 'var(--hg-danger)' },
  { label: '当前版本', value: deps.value[0]?.rule_version || '—', color: 'var(--hg-primary)' },
])
const prog = (r: any) => (r.total_agents ? Math.round(((r.success_agents || 0) / r.total_agents) * 100) : 0)

async function load() {
  loading.value = true
  try {
    rules.value = (await http.get('/rules', { headers: { 'X-HG-Silent': '1' } })).data.items || []
    deps.value = (await http.get('/rules/deployments', { headers: { 'X-HG-Silent': '1' } }).catch(() => ({ data: { items: [] } }))).data.items || []
    error.value = ''
  } catch (e) { error.value = errMsg(e) } finally { loading.value = false }
}
const dlg = ref(false)
const cur = ref<any>({})
const val = ref<any>(null)
const saving = ref(false)
function edit(r: any) { cur.value = { enabled: true, severity: 'MEDIUM', category: 'custom', ...r }; val.value = null; dlg.value = true }
async function validate() { val.value = (await http.post('/rules/validate', { yaml_content: cur.value.yaml_content })).data }
async function save() {
  saving.value = true
  try {
    const b = { rule_key: cur.value.rule_key, name: cur.value.name, category: cur.value.category, severity: cur.value.severity, enabled: cur.value.enabled, yaml_content: cur.value.yaml_content }
    if (cur.value.id) await http.put(`/rules/${cur.value.id}`, b); else await http.post('/rules', b)
    dlg.value = false; ElMessage.success('已保存'); load()
  } finally { saving.value = false }
}
const tags = ref('')
const dep = reactive({ stage: 'test', rollout_percent: 100 })
const deploying = ref(false)
async function deploy() {
  const t = tags.value.split(',').map((x) => x.trim()).filter(Boolean)
  await ElMessageBox.confirm(`将当前启用规则打包，以「${DEPLOY_STAGE[dep.stage]}」阶段发布到 ${dep.rollout_percent}% 的${t.length ? '标签主机' : '全部主机'}？`, '确认发布', { type: 'warning' })
  deploying.value = true
  try { await http.post('/rules/deployments', { ...dep, target_selector: t.length ? { tags: t } : { all: true } }); ElMessage.success('已创建发布'); load() } finally { deploying.value = false }
}
async function rollback(r: any) {
  await ElMessageBox.confirm(`确认回滚到版本 ${r.previous_version}？`, '回滚发布', { type: 'warning', confirmButtonText: '确认回滚', confirmButtonClass: 'el-button--danger' })
  await http.post(`/rules/deployments/${r.id}/rollback`); ElMessage.success('已回滚'); load()
}
onMounted(load)
</script>
<style scoped>
.stat { display: flex; flex-direction: column; gap: 6px; padding: 16px 20px; }
.stat b { font-size: 24px; font-variant-numeric: tabular-nums; }
.bar, .deploy { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 14px; }
.deploy { padding: 12px 14px; background: #f7f9fc; border-radius: 12px; }
.key { font-size: 12px; margin-top: 2px; }
.cat { display: inline-flex; align-items: center; gap: 6px; }
.cat i { width: 8px; height: 8px; border-radius: 3px; }
.dot { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; }
.dot::before { content: ''; width: 7px; height: 7px; border-radius: 50%; }
.dot.on::before { background: var(--hg-success); }
.dot.off::before { background: #98a2b3; }
.fail { color: var(--hg-danger); }
.row2 { display: grid; grid-template-columns: 1fr 1fr; column-gap: 12px; }
.yaml :deep(textarea) { font-family: var(--hg-font-mono); font-size: 12px; background: #0f1b2d; color: #d3dbe7; }
</style>
