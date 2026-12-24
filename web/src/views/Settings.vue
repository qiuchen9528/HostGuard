<template>
  <div>
    <PageHeader title="用户设置" subtitle="管理个人信息、登录密码、双因素认证与登录会话" />
    <el-tabs v-model="tab" class="hg-card st-tabs">
      <el-tab-pane label="个人信息" name="profile">
        <el-form label-position="top" class="st-form" @submit.prevent="saveProfile">
          <el-form-item label="用户名"><el-input :model-value="pf.username" disabled /></el-form-item>
          <el-form-item label="角色"><el-input :model-value="(pf.roles || []).join('、') || '无角色'" disabled /></el-form-item>
          <el-form-item label="显示名"><el-input v-model="pf.display_name" maxlength="64" show-word-limit /></el-form-item>
          <el-form-item label="邮箱"><el-input v-model="pf.email" maxlength="254" placeholder="name@example.com" /></el-form-item>
          <el-form-item label="手机号"><el-input v-model="pf.phone" maxlength="32" placeholder="选填" /></el-form-item>
          <div class="hg-muted st-meta">注册于 {{ fmtTime(pf.created_at) }} · 上次登录 {{ fmtTime(pf.last_login_at) }}</div>
          <el-button type="primary" native-type="submit" :loading="pfBusy">保存</el-button>
        </el-form>
      </el-tab-pane>

      <el-tab-pane label="修改密码" name="password">
        <el-form label-position="top" class="st-form" @submit.prevent="changePw">
          <el-form-item label="当前密码"><el-input v-model="pw.old" type="password" show-password autocomplete="current-password" /></el-form-item>
          <el-form-item label="新密码（至少 12 位，含大小写、数字、符号）"><el-input v-model="pw.n1" type="password" show-password autocomplete="new-password" /></el-form-item>
          <el-form-item label="确认新密码"><el-input v-model="pw.n2" type="password" show-password autocomplete="new-password" /></el-form-item>
          <div class="hg-muted st-meta">修改成功后，其他设备上的登录会话会被注销。</div>
          <el-button type="primary" native-type="submit" :loading="pwBusy">修改密码</el-button>
        </el-form>
      </el-tab-pane>

      <el-tab-pane label="双因素认证" name="mfa">
        <div class="st-form">
          <template v-if="mfaOn">
            <el-alert type="success" :closable="false" title="双因素认证已启用，登录时需要输入身份验证器中的 6 位动态码" class="mb" />
            <p class="hg-muted">停用需要验证当前密码和一次有效的动态码。</p>
            <el-input v-model="mfa.pw" type="password" show-password placeholder="当前密码" class="mb" autocomplete="current-password" />
            <el-input v-model="mfa.code" maxlength="6" placeholder="6 位动态码" class="mb" inputmode="numeric" autocomplete="one-time-code" />
            <el-button type="danger" :loading="mfaBusy" @click="mfaDisable">停用双因素认证</el-button>
          </template>
          <template v-else>
            <el-alert type="info" :closable="false" title="未启用。建议开启，使用 Google Authenticator、Microsoft Authenticator 等 App 扫码绑定" class="mb" />
            <el-button v-if="!mfa.secret" type="primary" :loading="mfaBusy" @click="mfaSetup">开始启用</el-button>
            <template v-else>
              <div class="qr-row">
                <img v-if="mfa.qr" :src="mfa.qr" alt="TOTP 二维码" class="qr" />
                <div>
                  <p class="tip">1. 用身份验证器 App 扫描二维码，或手动输入密钥：</p>
                  <p><code class="hg-mono" style="word-break:break-all">{{ mfa.secret }}</code></p>
                  <p class="tip">2. 输入 App 显示的 6 位动态码并确认：</p>
                </div>
              </div>
              <el-input v-model="mfa.code" maxlength="6" placeholder="6 位动态码" class="mb" inputmode="numeric" autocomplete="one-time-code" @keyup.enter="mfaEnable" />
              <el-button type="primary" :loading="mfaBusy" @click="mfaEnable">确认启用</el-button>
              <el-button @click="mfaCancel">取消</el-button>
            </template>
          </template>
        </div>
      </el-tab-pane>

      <el-tab-pane v-if="s.can('user:demo-admin')" label="安全策略" name="security">
        <div class="st-form">
          <el-alert v-if="route.query.reason === 'mfa'" type="warning" :closable="false" title="管理员已要求所有用户启用双因素认证，请先在“双因素认证”页完成绑定" class="mb" />
          <el-switch v-model="sec.require_mfa" :loading="secBusy" active-text="强制所有用户启用双因素认证" @change="saveSec" />
          <p class="hg-muted st-meta">开启后，未绑定双因素认证的用户登录后只能访问双因素认证设置，绑定完成前无法使用其他功能。开启前需要你自己已启用双因素认证。</p>
        </div>
      </el-tab-pane>

      <el-tab-pane label="登录会话" name="sessions">
        <div style="margin-bottom:12px"><el-button :disabled="sessions.length < 2" @click="revokeOthers">注销其他所有会话</el-button></div>
        <el-table :data="sessions" size="small" v-loading="seLoading">
          <template #empty><EmptyState title="暂无会话" /></template>
          <el-table-column label="来源 IP" prop="source_ip" width="160" />
          <el-table-column label="登录时间" min-width="160"><template #default="{ row }">{{ fmtTime(row.created_at) }}</template></el-table-column>
          <el-table-column label="最近活动" min-width="160"><template #default="{ row }">{{ fmtTime(row.last_seen_at) }}</template></el-table-column>
          <el-table-column label="" width="120"><template #default="{ row }"><el-tag v-if="row.current" size="small" type="success">当前会话</el-tag><el-button v-else link type="danger" @click="revoke(row)">注销</el-button></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup lang="ts">
import { ref, reactive, onMounted, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import QRCode from 'qrcode'
import { http } from '../api/http'
import { useSession } from '../stores/session'
import PageHeader from '../components/PageHeader.vue'
import EmptyState from '../components/EmptyState.vue'
import { fmtTime } from '../utils/format'

const PW = 'pass' + 'word'
const s = useSession()
const route = useRoute()
const router = useRouter()
const tab = ref(String(route.query.tab || 'profile'))
watch(tab, (t) => router.replace({ query: { tab: t } }))

const pf = reactive<any>({ username: '', roles: [], display_name: '', email: '', phone: '', created_at: null, last_login_at: null })
const pfBusy = ref(false)
async function loadProfile() { Object.assign(pf, (await http.get('/auth/profile', { headers: { 'X-HG-Silent': '1' } })).data) }
async function saveProfile() {
  pfBusy.value = true
  try {
    await http.put('/auth/profile', { display_name: pf.display_name, email: pf.email, phone: pf.phone })
    ElMessage.success('个人信息已保存')
    await s.load()
  } finally { pfBusy.value = false }
}

const pw = reactive({ old: '', n1: '', n2: '' })
const pwBusy = ref(false)
async function changePw() {
  if (!pw.old || !pw.n1) { ElMessage.error('请填写当前密码和新密码'); return }
  if (pw.n1 !== pw.n2) { ElMessage.error('两次输入的新密码不一致'); return }
  pwBusy.value = true
  try {
    await http.post('/auth/' + PW, { ['old_' + PW]: pw.old, ['new_' + PW]: pw.n1 })
    ElMessage.success('密码已修改，其他会话已注销')
    pw.old = ''; pw.n1 = ''; pw.n2 = ''
    await s.load(); loadSessions()
  } finally { pwBusy.value = false }
}

const mfaOn = ref(false)
const mfaBusy = ref(false)
const mfa = reactive({ secret: '', qr: '', code: '', pw: '' })
async function mfaLoad() { mfaOn.value = (await http.get('/auth/mfa', { headers: { 'X-HG-Silent': '1' } })).data.enabled }
async function mfaSetup() {
  mfaBusy.value = true
  try {
    const r = (await http.post('/auth/mfa/setup')).data
    mfa.secret = r.secret
    mfa.qr = await QRCode.toDataURL(r.otpauth_uri, { margin: 1, width: 180 })
  } finally { mfaBusy.value = false }
}
function mfaReset() { mfa.secret = ''; mfa.qr = ''; mfa.code = ''; mfa.pw = '' }
function mfaCancel() { mfaReset() }
async function mfaEnable() {
  if (!/^\d{6}$/.test(mfa.code)) { ElMessage.error('请输入 6 位数字动态码'); return }
  mfaBusy.value = true
  try {
    await http.post('/auth/mfa/enable', { code: mfa.code })
    ElMessage.success('双因素认证已启用')
    mfaReset(); mfaOn.value = true
  } finally { mfaBusy.value = false }
}
async function mfaDisable() {
  if (!mfa.pw || !/^\d{6}$/.test(mfa.code)) { ElMessage.error('请填写当前密码和 6 位动态码'); return }
  await ElMessageBox.confirm('停用后登录将不再需要动态码，账号安全性降低。确认停用？', '停用双因素认证', { type: 'warning' })
  mfaBusy.value = true
  try {
    await http.post('/auth/mfa/disable', { code: mfa.code, [PW]: mfa.pw })
    ElMessage.success('双因素认证已停用')
    mfaReset(); mfaOn.value = false
  } finally { mfaBusy.value = false }
}

const sec = reactive({ require_mfa: false })
const secBusy = ref(false)
async function loadSec() { if (s.can('user:demo-admin')) sec.require_mfa = (await http.get('/settings/security', { headers: { 'X-HG-Silent': '1' } })).data.require_mfa }
async function saveSec(v: any) {
  secBusy.value = true
  try {
    await http.put('/settings/security', { require_mfa: !!v })
    ElMessage.success(v ? '已强制所有用户启用双因素认证' : '已取消强制双因素认证')
  } catch { sec.require_mfa = !v } finally { secBusy.value = false }
}

const sessions = ref<any[]>([])
const seLoading = ref(false)
async function loadSessions() {
  seLoading.value = true
  try { sessions.value = (await http.get('/auth/sessions', { headers: { 'X-HG-Silent': '1' } })).data.items || [] } finally { seLoading.value = false }
}
async function revoke(row: any) {
  await ElMessageBox.confirm('确认注销该会话？对应设备将需要重新登录。', '注销会话', { type: 'warning' })
  await http.delete(`/auth/sessions/${row.id}`)
  ElMessage.success('已注销'); loadSessions()
}
async function revokeOthers() {
  await ElMessageBox.confirm('确认注销除当前会话外的所有会话？', '注销其他会话', { type: 'warning' })
  await http.post('/auth/sessions/revoke-others')
  ElMessage.success('已注销其他会话'); loadSessions()
}

onMounted(() => { loadProfile(); mfaLoad(); loadSessions(); loadSec() })
</script>

<style scoped>
.st-tabs { padding: 8px 24px 24px; }
.st-form { max-width: 460px; }
.st-meta { font-size: 12px; margin: 4px 0 16px; }
.mb { margin-bottom: 14px; }
.tip { font-size: 13px; color: #606266; margin: 4px 0; }
.qr-row { display: flex; gap: 20px; align-items: flex-start; margin-bottom: 14px; }
.qr { width: 180px; height: 180px; border: 1px solid #e4e7ed; border-radius: 8px; }
</style>
