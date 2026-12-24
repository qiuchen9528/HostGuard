<template>
  <div>
    <PageHeader title="审计日志" subtitle="记录登录、配置变更与处置等全部操作，便于追溯。">
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
    </PageHeader>
    <section class="hg-card hg-section">
      <el-form inline class="bar" @submit.prevent="page = 1; load()">
        <el-input v-model="q.action" placeholder="动作，如 auth.login" clearable :prefix-icon="Search" style="width:220px" />
        <el-input v-model="q.username" placeholder="用户" clearable style="width:150px" />
        <el-button type="primary" native-type="submit">查询</el-button>
        <el-button @click="reset">重置</el-button>
      </el-form>
      <ErrorState v-if="error" :message="error" @retry="load" />
      <div v-else class="hg-table-wrap" v-loading="loading">
        <el-table :data="items">
          <template #empty><EmptyState title="暂无审计记录" /></template>
          <el-table-column label="时间" width="170"><template #default="{ row }"><span class="num">{{ fmtTime(row.created_at) }}</span></template></el-table-column>
          <el-table-column label="用户" width="140"><template #default="{ row }"><span class="user"><i>{{ (row.username || '?').slice(0, 1).toUpperCase() }}</i>{{ empty(row.username, '系统') }}</span></template></el-table-column>
          <el-table-column label="动作" min-width="200"><template #default="{ row }"><span :class="['act', tone(row.action)]">{{ row.action }}</span></template></el-table-column>
          <el-table-column label="资源" min-width="220"><template #default="{ row }">{{ empty(row.resource_type, '—') }}<div class="hg-mono hg-muted sm">{{ row.resource_id }}</div></template></el-table-column>
          <el-table-column label="来源 IP" width="140"><template #default="{ row }"><span class="hg-mono">{{ empty(row.source_ip, '—') }}</span></template></el-table-column>
          <el-table-column label="请求 ID" min-width="160" show-overflow-tooltip><template #default="{ row }"><span class="hg-mono hg-muted sm">{{ row.request_id }}</span></template></el-table-column>
        </el-table>
        <div class="hg-pager"><el-pagination layout="total, sizes, prev, pager, next" :total="total" :page-sizes="[20, 50, 100]" v-model:page-size="size" v-model:current-page="page" @change="load" /></div>
      </div>
    </section>
  </div>
</template>
<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { Refresh, Search } from '@element-plus/icons-vue'
import { http } from '../api/http'
import PageHeader from '../components/PageHeader.vue'
import EmptyState from '../components/EmptyState.vue'
import ErrorState from '../components/ErrorState.vue'
import { empty, fmtTime, errMsg } from '../utils/format'

const q = reactive({ action: '', username: '' })
const items = ref<any[]>([])
const loading = ref(false)
const error = ref('')
const page = ref(1)
const size = ref(20)
const total = ref(0)
const tone = (a = '') => /fail|reject|revoke|delete|rollback/.test(a) ? 'danger' : /login|logout/.test(a) ? 'info' : /create|approve|deploy/.test(a) ? 'success' : 'neutral'
async function load() {
  loading.value = true
  try {
    const d = (await http.get('/audit-logs', { params: { ...Object.fromEntries(Object.entries(q).filter(([, v]) => v)), limit: size.value, offset: (page.value - 1) * size.value }, headers: { 'X-HG-Silent': '1' } })).data
    items.value = d.items || []
    total.value = d.total || 0
    error.value = ''
  } catch (e) { error.value = errMsg(e) } finally { loading.value = false }
}
function reset() { q.action = ''; q.username = ''; page.value = 1; load() }
onMounted(load)
</script>
<style scoped>
.bar { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }
.sm { font-size: 12px; }
.num { font-variant-numeric: tabular-nums; }
.user { display: inline-flex; align-items: center; gap: 8px; }
.user i { font-style: normal; width: 24px; height: 24px; border-radius: 50%; display: grid; place-items: center; font-size: 11px; font-weight: 600; background: var(--hg-primary-soft); color: var(--hg-primary); }
.act { font-family: var(--hg-font-mono); font-size: 12px; padding: 2px 8px; border-radius: 6px; }
.act.danger { background: #fef3f2; color: #b42318; }
.act.info { background: #eef3ff; color: #3b6ef6; }
.act.success { background: #ecfdf3; color: #067647; }
.act.neutral { background: #f2f4f8; color: #344054; }
</style>
