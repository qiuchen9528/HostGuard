<template>
  <div>
    <PageHeader title="安全总览" subtitle="实时掌握主机运行状态、检测健康度与安全告警。">
      <el-radio-group v-model="range" @change="load" aria-label="时间范围">
        <el-radio-button value="24h">最近 24 小时</el-radio-button>
        <el-radio-button value="7d">最近 7 天</el-radio-button>
        <el-radio-button value="30d">最近 30 天</el-radio-button>
      </el-radio-group>
      <span class="hg-muted" style="font-size:12px">更新于 {{ updated || '—' }}</span>
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
    </PageHeader>

    <ErrorState v-if="error && !d" :message="error" @retry="load" />
    <template v-else>
      <el-alert v-if="error" type="error" :closable="false" show-icon :title="'刷新失败，显示的是上次成功加载的数据：' + error" style="margin-bottom:16px" />
      <div class="hg-grid hg-grid-6">
        <template v-if="!d"><div v-for="i in 6" :key="i" class="hg-card"><el-skeleton :rows="1" animated /></div></template>
        <template v-else>
          <StatCard label="主机总数" :value="d.agents.total" :icon="Monitor" tone="primary" hint="已注册且未吊销" clickable @click="go('/agents')" />
          <StatCard label="在线主机" :value="d.agents.online" :icon="CircleCheck" tone="success" hint="2 分钟内有心跳" clickable @click="go('/agents', { status: 'online' })" />
          <StatCard label="离线主机" :value="d.agents.offline" :icon="CircleClose" tone="neutral" hint="超过 10 分钟无心跳" clickable @click="go('/agents', { status: 'offline' })" />
          <StatCard label="检测降级" :value="d.agents.detection_degraded" :icon="Warning" tone="warning" hint="Falco/驱动/规则异常" clickable @click="go('/agents', { detection_status: 'degraded' })" />
          <StatCard label="未处理告警" :value="d.alerts.open" :icon="Bell" tone="primary" hint="未处理 + 调查中" clickable @click="go('/alerts', { status: 'new,investigating' })" />
          <StatCard label="未处理严重告警" :value="d.alerts.open_critical" :icon="WarningFilled" tone="danger" hint="CRITICAL 级别" clickable @click="go('/alerts', { status: 'new,investigating', severity: 'CRITICAL' })" />
        </template>
      </div>

      <RiskTop />

      <div class="hg-grid hg-grid-2 hg-section">
        <section class="hg-card">
          <div class="hg-card-head">
            <div><h3 class="hg-card-title">告警趋势</h3><span class="hg-card-sub">按{{ d?.trend_bucket === 'hour' ? '小时' : '天' }}聚合（首次发生时间）</span></div>
            <el-select v-model="sevFilter" multiple collapse-tags placeholder="全部级别" style="width:180px" aria-label="级别筛选" @change="drawTrend">
              <el-option v-for="x in SEVERITIES" :key="x" :value="x" :label="SEVERITY[x].label + ' ' + x" />
            </el-select>
          </div>
          <el-skeleton v-if="!d" :rows="6" animated />
          <EmptyState v-else-if="!trendSeries.length" title="所选范围内无告警" desc="告警产生后将在此展示趋势" />
          <div v-show="d && trendSeries.length" ref="trendEl" class="chart" role="img" aria-label="告警趋势图" />
        </section>
        <section class="hg-card">
          <div class="hg-card-head"><div><h3 class="hg-card-title">告警类别分布</h3><span class="hg-card-sub">点击类别查看对应告警</span></div></div>
          <el-skeleton v-if="!d" :rows="6" animated />
          <EmptyState v-else-if="!catTotal" title="所选范围内无告警" />
          <div v-show="d && catTotal" class="cat">
            <div ref="catEl" class="chart donut" role="img" aria-label="告警类别环形图" />
            <ul class="legend">
              <li v-for="c in d?.by_category || []" :key="c.key"><button class="hg-link lg" @click="go('/alerts', { category: c.key })">
                <i :style="{ background: categoryColor(c.key) }" /><span class="hg-ellipsis">{{ categoryLabel(c.key) }}</span><b>{{ fmtNum(c.count) }}</b><em>{{ pct(c.count, catTotal) }}</em>
              </button></li>
            </ul>
          </div>
        </section>
      </div>

      <div class="hg-grid hg-grid-3 hg-section">
        <section class="hg-card">
          <div class="hg-card-head"><h3 class="hg-card-title">Top 主机</h3><span class="hg-card-sub">按告警数</span></div>
          <el-skeleton v-if="!d" :rows="5" animated />
          <EmptyState v-else-if="!d.top_hosts_detail?.length" title="暂无告警主机" />
          <el-table v-else :data="d.top_hosts_detail" class="hg-clickable-rows" @row-click="(r: any) => go('/alerts', { hostname: r.hostname })">
            <el-table-column label="主机" min-width="140"><template #default="{ row }"><div class="hg-ellipsis"><b>{{ row.hostname }}</b></div><div class="hg-muted hg-mono">{{ row.ip || '无数据' }}</div></template></el-table-column>
            <el-table-column prop="count" label="告警" width="70" align="right" />
            <el-table-column label="严重" width="70" align="right"><template #default="{ row }"><span :style="{ color: row.critical ? 'var(--hg-danger)' : '', fontWeight: row.critical ? 600 : 400 }">{{ row.critical }}</span></template></el-table-column>
          </el-table>
        </section>
        <section class="hg-card">
          <div class="hg-card-head"><h3 class="hg-card-title">Top 规则</h3><span class="hg-card-sub">按告警数</span></div>
          <el-skeleton v-if="!d" :rows="5" animated />
          <EmptyState v-else-if="!d.top_rules_detail?.length" title="暂无命中规则" />
          <el-table v-else :data="d.top_rules_detail" class="hg-clickable-rows" @row-click="(r: any) => go('/alerts', { rule_key: r.rule_key })">
            <el-table-column label="规则" min-width="160" show-overflow-tooltip><template #default="{ row }">{{ row.rule_name }}<div class="hg-muted" style="font-size:12px">{{ categoryLabel(row.category) }}</div></template></el-table-column>
            <el-table-column label="级别" width="86"><template #default="{ row }"><SeverityBadge :value="row.severity" /></template></el-table-column>
            <el-table-column prop="count" label="告警" width="64" align="right" />
          </el-table>
        </section>
        <section class="hg-card">
          <div class="hg-card-head"><h3 class="hg-card-title">Falco 版本分布</h3><span class="hg-card-sub">全部主机</span></div>
          <el-skeleton v-if="!d" :rows="5" animated />
          <EmptyState v-else-if="!d.falco_versions_detail?.length" title="暂无主机" />
          <ul v-else class="ver">
            <li v-for="v in d.falco_versions_detail" :key="v.version">
              <button class="hg-link vrow" @click="v.version !== 'unknown' && go('/agents', { falco_version: v.version })">
                <span class="vname">{{ v.version === 'unknown' ? '未安装/未知' : v.version }}</span>
                <span class="hg-muted">{{ v.count }} 台 · {{ pct(v.count, d.agents.total) }}</span>
              </button>
              <el-progress :percentage="d.agents.total ? Math.round((v.count / d.agents.total) * 100) : 0" :show-text="false" :stroke-width="6" />
              <span v-if="v.abnormal" class="abn">{{ v.abnormal }} 台检测异常</span>
            </li>
          </ul>
        </section>
      </div>

      <section class="hg-card hg-section">
        <div class="hg-card-head"><div><h3 class="hg-card-title">检测健康度</h3><span class="hg-card-sub">基于 Agent 实际上报的 Falco 服务、驱动、规则与事件源状态</span></div></div>
        <el-skeleton v-if="!d" :rows="2" animated />
        <ErrorState v-else-if="!d.health" title="健康度数据不可用" message="后端未返回 health 字段，请升级中心端" @retry="load" />
        <div v-else class="hg-grid hg-grid-5">
          <StatCard label="Falco 正常" :value="d.health.falco_ok" :icon="CircleCheck" tone="success" clickable @click="go('/agents', { detection_status: 'active' })" />
          <StatCard label="驱动异常" :value="d.health.driver_abnormal" :icon="Cpu" :tone="d.health.driver_abnormal ? 'danger' : 'neutral'" clickable @click="go('/agents', { detection_status: 'degraded' })" />
          <StatCard label="规则加载失败" :value="d.health.rules_failed" :icon="Document" :tone="d.health.rules_failed ? 'warning' : 'neutral'" clickable @click="go('/agents', { detection_status: 'degraded' })" />
          <StatCard label="Agent 离线" :value="d.health.agent_offline" :icon="CircleClose" tone="neutral" clickable @click="go('/agents', { status: 'offline' })" />
          <StatCard label="24 小时无事件" :value="d.health.no_events_24h" :icon="Timer" :tone="d.health.no_events_24h ? 'warning' : 'neutral'" hint="在线但 24h 内未上报事件" />
        </div>
      </section>
    </template>
  </div>
</template>
<script setup lang="ts">
import RiskTop from '../components/RiskTop.vue'
import { ref, computed, onMounted, onUnmounted, nextTick } from 'vue'
import { useRouter } from 'vue-router'
import echarts from '../utils/echarts'
import { Refresh, Monitor, CircleCheck, CircleClose, Warning, WarningFilled, Bell, Cpu, Document, Timer } from '@element-plus/icons-vue'
import { http } from '../api/http'
import PageHeader from '../components/PageHeader.vue'
import StatCard from '../components/StatCard.vue'
import SeverityBadge from '../components/SeverityBadge.vue'
import EmptyState from '../components/EmptyState.vue'
import ErrorState from '../components/ErrorState.vue'
import { SEVERITY, SEVERITIES, categoryLabel, categoryColor, fmtNum, pct, fmtAxis, fmtTime, errMsg } from '../utils/format'

const router = useRouter()
const d = ref<any>(null)
const loading = ref(false)
const error = ref('')
const updated = ref('')
const range = ref<'24h' | '7d' | '30d'>((localStorage.getItem('hg_range') as any) || '24h')
const sevFilter = ref<string[]>([])
const trendEl = ref<HTMLElement>()
const catEl = ref<HTMLElement>()
let trendChart: echarts.ECharts | null = null
let catChart: echarts.ECharts | null = null

const catTotal = computed(() => (d.value?.by_category || []).reduce((a: number, c: any) => a + c.count, 0))
const trendSeries = computed(() => (d.value?.trend_by_severity || []).filter((x: any) => !sevFilter.value.length || sevFilter.value.includes(x.severity)))

function go(path: string, query: Record<string, string> = {}) { router.push({ path, query }) }

function buckets(): string[] {
  const out: string[] = []
  const now = new Date()
  if (d.value?.trend_bucket === 'hour') {
    const t = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), now.getUTCHours()))
    for (let i = 23; i >= 0; i--) out.push(new Date(t.getTime() - i * 3600000).toISOString().slice(0, 13) + ':00:00Z')
  } else {
    const days = range.value === '30d' ? 30 : 7
    const t = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()))
    for (let i = days - 1; i >= 0; i--) out.push(new Date(t.getTime() - i * 86400000).toISOString().slice(0, 10) + 'T00:00:00Z')
  }
  return out
}

function drawTrend() {
  if (!trendEl.value || !d.value) return
  trendChart = trendChart || echarts.init(trendEl.value)
  const xs = buckets()
  const sevs = (sevFilter.value.length ? sevFilter.value : SEVERITIES).filter((s) => trendSeries.value.some((x: any) => x.severity === s))
  const series = sevs.map((s) => ({
    name: `${SEVERITY[s].label}`, type: 'line', smooth: true, symbol: 'circle', symbolSize: 5, areaStyle: { opacity: 0.06 },
    itemStyle: { color: SEVERITY[s].color },
    data: xs.map((t) => trendSeries.value.filter((x: any) => x.severity === s && x.time === t).reduce((a: number, x: any) => a + x.count, 0)),
  }))
  trendChart.setOption({
    grid: { left: 40, right: 16, top: 36, bottom: 28 },
    legend: { top: 0, right: 0, icon: 'roundRect', itemWidth: 10, itemHeight: 10 },
    tooltip: { trigger: 'axis', formatter: (ps: any[]) => {
      const sum = ps.reduce((a, p) => a + p.value, 0)
      return `${fmtTime(xs[ps[0].dataIndex], false)}<br/>告警总数：<b>${sum}</b><br/>` + ps.map((p) => `${p.marker}${p.seriesName}：${p.value}`).join('<br/>')
    } },
    xAxis: { type: 'category', boundaryGap: false, data: xs.map((t) => fmtAxis(t, d.value.trend_bucket)), axisLine: { lineStyle: { color: '#e5eaf1' } }, axisLabel: { color: '#667085' } },
    yAxis: { type: 'value', minInterval: 1, splitLine: { lineStyle: { color: '#eef1f6' } }, axisLabel: { color: '#667085' } },
    series,
  }, true)
  trendChart.resize()
}

function drawCat() {
  if (!catEl.value || !d.value) return
  catChart = catChart || echarts.init(catEl.value)
  catChart.setOption({
    tooltip: { trigger: 'item', formatter: (p: any) => `${p.name}<br/>${p.value} 条（${p.percent}%）` },
    title: { text: fmtNum(catTotal.value), subtext: '告警总数', left: 'center', top: '38%', textStyle: { fontSize: 24, fontWeight: 700, color: '#172033' }, subtextStyle: { color: '#667085' } },
    series: [{ type: 'pie', radius: ['58%', '80%'], avoidLabelOverlap: true, label: { show: false }, itemStyle: { borderColor: '#fff', borderWidth: 2 },
      data: (d.value.by_category || []).map((c: any) => ({ name: categoryLabel(c.key), value: c.count, key: c.key, itemStyle: { color: categoryColor(c.key) } })) }],
  }, true)
  catChart.off('click')
  catChart.on('click', (p: any) => go('/alerts', { category: p.data.key }))
  catChart.resize()
}

async function load() {
  loading.value = true
  localStorage.setItem('hg_range', range.value)
  try {
    d.value = (await http.get('/dashboard/overview', { params: { range: range.value }, headers: { 'X-HG-Silent': '1' } })).data
    error.value = ''
    updated.value = fmtTime(d.value.generated_at || new Date().toISOString())
    await nextTick()
    drawTrend()
    drawCat()
  } catch (e) {
    error.value = errMsg(e)
  } finally {
    loading.value = false
  }
}
const onResize = () => { trendChart?.resize(); catChart?.resize() }
let timer: number | undefined
onMounted(() => { load(); window.addEventListener('resize', onResize); timer = window.setInterval(() => { if (!document.hidden) load() }, 120000) })
onUnmounted(() => { window.removeEventListener('resize', onResize); clearInterval(timer); trendChart?.dispose(); catChart?.dispose() })
</script>
<style scoped>
.chart { height: 300px; width: 100%; }
.cat { display: grid; grid-template-columns: minmax(0, 1fr) minmax(180px, 220px); gap: 12px; align-items: center; }
.donut { height: 280px; }
.legend { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 4px; }
.lg { display: grid; grid-template-columns: 10px minmax(0, 1fr) auto 52px; gap: 8px; align-items: center; width: 100%; padding: 6px 8px; border-radius: 6px; color: var(--hg-text-primary); }
.lg:hover { background: var(--hg-neutral-soft); text-decoration: none; }
.lg i { width: 10px; height: 10px; border-radius: 3px; }
.lg em { font-style: normal; color: var(--hg-text-secondary); font-size: 12px; text-align: right; }
.ver { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 14px; }
.vrow { display: flex; justify-content: space-between; width: 100%; color: var(--hg-text-primary); margin-bottom: 6px; }
.vname { font-weight: 600; font-family: var(--hg-font-mono); }
.abn { font-size: 12px; color: var(--hg-warning); }
@media (max-width: 1440px) { .cat { grid-template-columns: minmax(0, 1fr); } }
</style>
