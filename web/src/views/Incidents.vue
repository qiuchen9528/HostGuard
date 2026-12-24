<template>
  <div>
    <PageHeader title="攻击链事件" subtitle="同一主机时间窗口内按进程关系与攻击阶段关联的告警。">
      <el-switch v-model="chained" active-text="仅多阶段链" @change="load" />
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
    </PageHeader>
    <ErrorState v-if="error" :message="error" @retry="load" />
    <section v-else class="hg-card">
      <el-table :data="paged" v-loading="loading" class="hg-clickable-rows hg-roomy" @row-click="open">
        <template #empty><EmptyState title="暂无攻击链事件" /></template>
        <el-table-column label="级别" width="96"><template #default="{ row }"><SeverityBadge :value="row.severity" /></template></el-table-column>
        <el-table-column prop="title" label="事件" min-width="220" show-overflow-tooltip />
        <el-table-column prop="hostname" label="主机" width="150" />
        <el-table-column label="攻击阶段" min-width="220"><template #default="{ row }"><el-tag v-for="x in row.stages" :key="x" size="small" effect="plain" type="danger" style="margin-right:4px">{{ STAGES[x] || x }}</el-tag></template></el-table-column>
        <el-table-column prop="alert_count" label="告警数" width="80" align="right" />
        <el-table-column label="时间" width="220"><template #default="{ row }">{{ fmtTime(row.start, false) }} ~ {{ fmtTime(row.end, false) }}</template></el-table-column>
      </el-table>
      <el-pagination v-model:current-page="page" v-model:page-size="size" :page-sizes="[20, 50, 100]" :total="items.length" layout="total, sizes, prev, pager, next" style="margin-top:12px;justify-content:flex-end" />
    </section>

    <el-drawer v-model="drawer" :title="cur?.title || '事件详情'" size="720px">
      <template v-if="cur">
        <div class="hg-muted" style="margin-bottom:12px">{{ cur.hostname }} · {{ fmtTime(cur.start) }} ~ {{ fmtTime(cur.end) }} · 关联边 {{ cur.edge_count }}</div>
        <el-timeline>
          <el-timeline-item v-for="n in cur.nodes || []" :key="n.alert_id" :timestamp="fmtTime(n.time)" :color="sevColor(n.severity)">
            <div class="node" @click="$router.push('/alerts/' + n.alert_id)">
              <div><SeverityBadge :value="n.severity" /> <b>{{ n.rule_name }}</b> <el-tag size="small" effect="plain">{{ STAGES[n.stage] || n.stage }}</el-tag><el-tag v-if="n.parent_alert_id" size="small" type="info" style="margin-left:4px">进程链</el-tag></div>
              <div class="hg-mono hg-muted">{{ n.parent_process || '?' }} → {{ n.process_name || '?' }} (pid {{ n.pid ?? '—' }}) {{ n.user_name ? '· ' + n.user_name : '' }} {{ n.remote_ip ? '· ' + n.remote_ip : '' }}</div>
              <div v-if="n.cmdline" class="hg-mono cmd">{{ n.cmdline }}</div>
            </div>
          </el-timeline-item>
        </el-timeline>
      </template>
    </el-drawer>
  </div>
</template>
<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { Refresh } from '@element-plus/icons-vue'
import { http } from '../api/http'
import PageHeader from '../components/PageHeader.vue'
import SeverityBadge from '../components/SeverityBadge.vue'
import EmptyState from '../components/EmptyState.vue'
import ErrorState from '../components/ErrorState.vue'
import { STAGES } from '../utils/risk'
import { fmtTime, errMsg } from '../utils/format'

const items = ref<any[]>([])
const loading = ref(false)
const error = ref('')
const chained = ref(true)
const page = ref(1)
const size = ref(20)
const paged = computed(() => items.value.slice((page.value - 1) * size.value, page.value * size.value))
const sevColor = (s: string) => ({ CRITICAL: '#d92d20', HIGH: '#f04438', MEDIUM: '#f79009', LOW: '#3b6ef6' } as Record<string, string>)[s] || '#98a2b3'
async function load() {
  loading.value = true
  try { items.value = (await http.get('/incidents', { params: chained.value ? { chained: 1 } : {}, headers: { 'X-HG-Silent': '1' } })).data.items || []; error.value = ''; page.value = 1 }
  catch (e) { error.value = errMsg(e) } finally { loading.value = false }
}
const drawer = ref(false)
const cur = ref<any>(null)
async function open(row: any) {
  cur.value = row; drawer.value = true
  try { cur.value = (await http.get(`/incidents/${encodeURIComponent(row.id)}`, { headers: { 'X-HG-Silent': '1' } })).data } catch { /* keep */ }
}
onMounted(load)
</script>
<style scoped>
.node { cursor: pointer; display: flex; flex-direction: column; gap: 4px; }
.node:hover b { color: var(--hg-primary); }
.cmd { font-size: 12px; background: #f5f7fa; padding: 4px 8px; border-radius: 6px; word-break: break-all; }
</style>
