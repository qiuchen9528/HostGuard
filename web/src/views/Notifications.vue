<template>
  <div>
    <PageHeader title="告警通知" subtitle="配置飞书、钉钉、企业微信机器人或 Webhook / 邮件，告警达到最低级别时推送。">
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
      <el-button v-if="canWrite" type="primary" :icon="Plus" @click="openNew">新建通知渠道</el-button>
    </PageHeader>

    <section class="hg-card hg-section">
      <ErrorState v-if="error" :message="error" @retry="load" />
      <div v-else class="hg-table-wrap" v-loading="loading">
        <el-table :data="items">
          <template #empty><EmptyState title="暂无通知渠道" /></template>
          <el-table-column label="名称" min-width="160"><template #default="{ row }"><b>{{ row.name }}</b></template></el-table-column>
          <el-table-column label="类型" width="120"><template #default="{ row }"><el-tag effect="plain" size="small">{{ TYPES[row.type]?.label || row.type }}</el-tag></template></el-table-column>
          <el-table-column label="地址 / 收件人" min-width="260"><template #default="{ row }"><span class="hg-mono sm">{{ row.type === 'email' ? (row.config?.smtp_host ? row.config.smtp_host + ' → ' : '') + (row.config?.to || []).join(', ') : row.config?.url }}</span></template></el-table-column>
          <el-table-column label="加签" width="80"><template #default="{ row }">{{ row.config?.has_secret ? '已配置' : '—' }}</template></el-table-column>
          <el-table-column label="最低级别" width="100"><template #default="{ row }">{{ SEVERITY[row.min_severity]?.label || row.min_severity }}</template></el-table-column>
          <el-table-column label="启用" width="80"><template #default="{ row }"><el-switch :model-value="row.enabled" :disabled="!canWrite" @change="(v: any) => toggle(row, !!v)" /></template></el-table-column>
          <el-table-column v-if="canWrite" label="操作" width="170" fixed="right"><template #default="{ row }">
            <el-button link type="primary" :loading="testing === row.id" @click="test(row)">测试</el-button>
            <el-button link type="primary" @click="openEdit(row)">编辑</el-button>
            <el-button link type="danger" @click="del(row)">删除</el-button>
          </template></el-table-column>
        </el-table>
      </div>
    </section>

    <el-dialog v-model="dlg" :title="f.id ? '编辑通知渠道' : '新建通知渠道'" width="600px">
      <el-form label-width="100px">
        <el-form-item label="名称" required><el-input v-model="f.name" maxlength="64" /></el-form-item>
        <el-form-item label="类型"><el-select v-model="f.type" :disabled="!!f.id"><el-option v-for="(v, k) in TYPES" :key="k" :value="k" :label="v.label" /></el-select></el-form-item>
        <template v-if="f.type === 'feishu_app'">
          <el-form-item label="App ID" required><el-input v-model="f.app_id" placeholder="cli_xxxxxxxx" /></el-form-item>
          <el-form-item label="App Secret" required>
            <el-input v-model="f.app_secret" type="password" show-password autocomplete="new-password" :placeholder="f.has_app_secret ? '已配置，留空不修改' : '飞书开放平台 → 凭证与基础信息'" />
          </el-form-item>
          <el-form-item label="接收类型">
            <el-radio-group v-model="f.receive_id_type">
              <el-radio-button value="chat_id">群 chat_id</el-radio-button>
              <el-radio-button value="email">用户邮箱</el-radio-button>
              <el-radio-button value="open_id">用户 open_id</el-radio-button>
            </el-radio-group>
          </el-form-item>
          <el-form-item label="接收对象" required><el-input v-model="f.receive_ids" placeholder="逗号分隔，最多 20 个；chat_id 形如 oc_xxx" /></el-form-item>
          <el-form-item v-if="f.receive_id_type === 'chat_id'" label="@所有人"><el-switch v-model="f.at_all" /></el-form-item>
          <div class="hg-muted sm hint">卡片带「调查中 / 确认威胁 / 已解决」按钮，通过长连接回调更新告警状态。点击者的飞书邮箱需与 HostGuard 用户邮箱一致，且拥有 alert:write 权限。</div>
        </template>
        <template v-else-if="f.type !== 'email'">
          <el-form-item label="Webhook" required>
            <el-input v-model="f.url" :placeholder="TYPES[f.type]?.ph" />
            <div class="hg-muted sm" v-if="f.id">留空或保持掩码表示不修改</div>
          </el-form-item>
          <el-form-item v-if="f.type === 'dingtalk' || f.type === 'feishu'" label="加签密钥">
            <el-input v-model="f.secret" type="password" show-password :placeholder="f.has_secret ? '已配置，留空不修改' : '机器人安全设置中的签名校验密钥（可选）'" />
          </el-form-item>
          <el-form-item v-if="f.type !== 'webhook'" label="@所有人"><el-switch v-model="f.at_all" /></el-form-item>
          <el-form-item v-if="f.type === 'dingtalk' || f.type === 'wecom'" label="@手机号"><el-input v-model="f.mobiles" placeholder="逗号分隔，可选" /></el-form-item>
        </template>
        <template v-else>
          <el-form-item label="SMTP 服务器" required>
            <div class="smtp-row">
              <el-input v-model="f.smtp_host" placeholder="smtp.qq.com" />
              <el-input-number v-model="f.smtp_port" :min="1" :max="65535" controls-position="right" />
            </div>
          </el-form-item>
          <el-form-item label="加密方式">
            <el-radio-group v-model="f.smtp_tls" @change="onTls">
              <el-radio-button value="ssl">SSL/TLS</el-radio-button>
              <el-radio-button value="starttls">STARTTLS</el-radio-button>
              <el-radio-button value="none">不加密</el-radio-button>
            </el-radio-group>
          </el-form-item>
          <el-form-item label="用户名"><el-input v-model="f.smtp_user" placeholder="通常为完整邮箱地址，内网中继可留空" autocomplete="off" /></el-form-item>
          <el-form-item label="密码/授权码">
            <el-input v-model="f.smtp_pass" type="password" show-password autocomplete="new-password" :placeholder="f.has_smtp_pass ? '已配置，留空不修改' : 'QQ/163 等邮箱请填写授权码'" />
          </el-form-item>
          <el-form-item label="发件人"><el-input v-model="f.smtp_from" placeholder="留空则使用用户名" /></el-form-item>
          <el-form-item label="收件人" required><el-input v-model="f.to" placeholder="邮箱，逗号分隔" /></el-form-item>
        </template>
        <el-form-item label="最低级别"><el-select v-model="f.min_severity"><el-option v-for="k in SEVS" :key="k" :value="k" :label="SEVERITY[k]?.label || k" /></el-select></el-form-item>
        <el-form-item label="启用"><el-switch v-model="f.enabled" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="dlg = false">取消</el-button><el-button type="primary" :loading="saving" @click="save">保存</el-button></template>
    </el-dialog>
  </div>
</template>
<script setup lang="ts">
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, Plus } from '@element-plus/icons-vue'
import { http } from '../api/http'
import { useSession } from '../stores/session'
import PageHeader from '../components/PageHeader.vue'
import EmptyState from '../components/EmptyState.vue'
import ErrorState from '../components/ErrorState.vue'
import { SEVERITY, errMsg } from '../utils/format'

const TYPES: Record<string, { label: string; ph: string }> = {
  feishu_app: { label: '飞书应用机器人', ph: '' },
  feishu: { label: '飞书机器人', ph: 'https://open.feishu.cn/open-apis/bot/v2/hook/xxxx' },
  dingtalk: { label: '钉钉机器人', ph: 'https://oapi.dingtalk.com/robot/send?access_token=xxxx' },
  wecom: { label: '企业微信机器人', ph: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxx' },
  webhook: { label: '通用 Webhook', ph: 'https://example.com/hook' },
  email: { label: '邮件', ph: '' },
}
const SEVS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
const s = useSession()
const canWrite = computed(() => s.can('notification:write'))
const items = ref<any[]>([])
const loading = ref(false)
const error = ref('')
async function load() {
  loading.value = true
  try {
    items.value = (await http.get('/notifications', { headers: { 'X-HG-Silent': '1' } })).data.items || []
    error.value = ''
  } catch (e) { error.value = errMsg(e) } finally { loading.value = false }
}
const split = (v: string) => v.split(/[,，\s]+/).map((x) => x.trim()).filter(Boolean)
const dlg = ref(false)
const saving = ref(false)
const blank = () => ({ id: '', name: '', type: 'feishu', url: '', secret: '', has_secret: false, at_all: false, mobiles: '', to: '', min_severity: 'HIGH', enabled: true, smtp_host: '', smtp_port: 465, smtp_tls: 'ssl', smtp_user: '', smtp_pass: '', has_smtp_pass: false, smtp_from: '', app_id: '', app_secret: '', has_app_secret: false, receive_id_type: 'chat_id', receive_ids: '' })
const f = reactive<any>(blank())
function onTls(v: any) { const d: Record<string, number> = { ssl: 465, starttls: 587, none: 25 }; if ([465, 587, 25].includes(f.smtp_port)) f.smtp_port = d[v] }
function openNew() { Object.assign(f, blank()); dlg.value = true }
function openEdit(r: any) {
  const c = r.config || {}
  Object.assign(f, blank(), { id: r.id, name: r.name, type: r.type, url: c.url || '', has_secret: !!c.has_secret, at_all: !!c.at_all, mobiles: (c.at_mobiles || []).join(','), to: (c.to || []).join(','), smtp_host: c.smtp_host || '', smtp_port: c.smtp_port || 465, smtp_tls: c.smtp_tls || 'ssl', smtp_user: c.smtp_user || '', has_smtp_pass: !!c.has_smtp_pass, smtp_from: c.smtp_from || '', app_id: c.app_id || '', has_app_secret: !!c.has_app_secret, receive_id_type: c.receive_id_type || 'chat_id', receive_ids: (c.receive_ids || []).join(','), min_severity: r.min_severity, enabled: r.enabled })
  dlg.value = true
}
async function save() {
  if (!f.name.trim()) return ElMessage.warning('请填写名称')
  if (f.type === 'email' && !f.smtp_host.trim()) return ElMessage.warning('请填写 SMTP 服务器')
  const config: any = f.type === 'feishu_app' ? { app_id: f.app_id.trim(), app_secret: f.app_secret, has_app_secret: f.has_app_secret, receive_id_type: f.receive_id_type, receive_ids: split(f.receive_ids), at_all: f.at_all } : f.type === 'email' ? { to: split(f.to), smtp_host: f.smtp_host.trim(), smtp_port: f.smtp_port, smtp_tls: f.smtp_tls, smtp_user: f.smtp_user.trim(), smtp_pass: f.smtp_pass, has_smtp_pass: f.has_smtp_pass, smtp_from: f.smtp_from.trim() } : { url: f.url.trim(), secret: f.secret, has_secret: f.has_secret, at_all: f.at_all, at_mobiles: split(f.mobiles) }
  if (f.type === 'feishu_app' && (!config.app_id || !config.receive_ids.length || (!config.app_secret && !f.has_app_secret))) return ElMessage.warning('请填写 App ID、App Secret 和接收对象')
  if (f.type !== 'feishu_app' && (f.type === 'email' ? !config.to.length : !config.url && !f.id)) return ElMessage.warning(f.type === 'email' ? '请填写收件人' : '请填写 Webhook 地址')
  
  const body = { name: f.name, type: f.type, config, min_severity: f.min_severity, enabled: f.enabled }
  saving.value = true
  try {
    if (f.id) await http.put(`/notifications/${f.id}`, body)
    else await http.post('/notifications', body)
    dlg.value = false; ElMessage.success('已保存'); load()
  } finally { saving.value = false }
}
async function toggle(r: any, v: boolean) {
  await http.post(`/notifications/${r.id}/enabled`, { enabled: v }); r.enabled = v; ElMessage.success(v ? '已启用' : '已停用')
}
const testing = ref('')
async function test(r: any) {
  testing.value = r.id
  try {
    const d = (await http.post(`/notifications/${r.id}/test`)).data
    if (d.ok) ElMessage.success('测试消息已发送')
    else ElMessage.error(`发送失败：${d.error}`)
  } finally { testing.value = '' }
}
async function del(r: any) {
  await ElMessageBox.confirm(`确认删除通知渠道「${r.name}」？`, '删除', { type: 'warning' })
  await http.delete(`/notifications/${r.id}`); ElMessage.success('已删除'); load()
}
onMounted(load)
</script>
<style scoped>
.sm { font-size: 12px; }
.smtp-row { display: flex; gap: 8px; width: 100%; }
.smtp-row .el-input { flex: 1; }
</style>
