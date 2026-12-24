<template>
  <section class="hg-card hg-section">
    <div class="hg-card-head">
      <div><h3 class="hg-card-title">主机风险 Top</h3><span class="hg-card-sub">近 7 天未关闭告警综合评分</span></div>
      <div class="sum">
        <span v-for="l in LEVELS" :key="l.k" class="pill" :style="{ color: l.c, borderColor: l.c }">{{ l.t }} {{ summary[l.k] || 0 }}</span>
      </div>
    </div>
    <el-skeleton v-if="loading && !items.length" :rows="4" animated />
    <EmptyState v-else-if="!items.length" title="暂无风险主机" />
    <el-table v-else :data="items" class="hg-clickable-rows" @row-click="(r: any) => $router.push({ path: '/agents', query: { q: r.hostname, risk: r.agent_id } })">
      <el-table-column label="主机" min-width="150"><template #default="{ row }"><b>{{ row.hostname }}</b><div class="hg-muted hg-mono">{{ row.primary_ip || '—' }}</div></template></el-table-column>
      <el-table-column label="风险分" width="150"><template #default="{ row }"><el-progress :percentage="row.score" :color="levelColor(row.level)" :stroke-width="8" /></template></el-table-column>
      <el-table-column label="判定" width="100"><template #default="{ row }"><span class="pill" :style="{ color: levelColor(row.level), borderColor: levelColor(row.level) }">{{ row.verdict }}</span></template></el-table-column>
      <el-table-column label="依据" min-width="220" show-overflow-tooltip><template #default="{ row }">{{ (row.reasons || []).join('；') }}</template></el-table-column>
      <el-table-column label="未关闭/严重" width="100" align="right"><template #default="{ row }">{{ row.open_alerts }} / <span :style="{ color: row.critical_alerts ? 'var(--hg-danger)' : '' }">{{ row.critical_alerts }}</span></template></el-table-column>
    </el-table>
  </section>
</template>
<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { http } from '../api/http'
import EmptyState from './EmptyState.vue'
import { LEVELS, levelColor } from '../utils/risk'
const items = ref<any[]>([])
const summary = ref<Record<string, number>>({})
const loading = ref(false)
async function load() {
  loading.value = true
  try {
    const r = (await http.get('/risk/hosts', { params: { level: 'compromised,high,medium,low', limit: 8 }, headers: { 'X-HG-Silent': '1' } })).data
    items.value = r.items || []; summary.value = r.summary || {}
  } catch { /* ignore */ } finally { loading.value = false }
}
onMounted(load)
defineExpose({ load })
</script>
<style scoped>
.sum { display: flex; gap: 6px; flex-wrap: wrap; }
.pill { display: inline-block; border: 1px solid; border-radius: 999px; padding: 1px 8px; font-size: 12px; font-weight: 600; }
</style>
