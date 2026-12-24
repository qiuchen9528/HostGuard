<template>
  <div class="pw-wrap">
    <el-card class="pw-card">
      <template #header><b>修改密码</b></template>
      <el-alert v-if="s.me?.must_change_password" type="warning" :closable="false" title="首次登录，请先修改初始密码" class="mb" />
      <el-form label-position="top" @submit.prevent="submit">
        <el-form-item label="当前密码"><el-input v-model="oldPw" type="password" show-password autocomplete="current-password" /></el-form-item>
        <el-form-item label="新密码（至少 12 位，含大小写、数字、符号）"><el-input v-model="newPw" type="password" show-password autocomplete="new-password" /></el-form-item>
        <el-form-item label="确认新密码"><el-input v-model="newPw2" type="password" show-password autocomplete="new-password" /></el-form-item>
        <el-button type="primary" native-type="submit" :loading="busy" style="width:100%">保存</el-button>
        <el-button link style="width:100%;margin:8px 0 0" @click="logout">退出登录</el-button>
      </el-form>
      <template v-if="!s.me?.must_change_password">
        <el-divider>双因素认证（TOTP）</el-divider>
        <div v-if="mfaOn">
          <el-alert type="success" :closable="false" title="已启用" class="mb" />
          <el-input v-model="mfaPw" type="password" show-password placeholder="当前密码" class="mb" />
          <el-input v-model="mfaCode" maxlength="6" placeholder="6 位动态码" class="mb" />
          <el-button type="danger" style="width:100%" @click="mfaDisable">停用 MFA</el-button>
        </div>
        <div v-else>
          <el-button v-if="!mfaSecret" style="width:100%" @click="mfaSetup">启用 MFA</el-button>
          <template v-else>
            <p class="tip">在身份验证器 App 中添加账号，密钥：<code>{{ mfaSecret }}</code></p>
            <p class="tip"><code style="word-break:break-all">{{ mfaUri }}</code></p>
            <el-input v-model="mfaCode" maxlength="6" placeholder="输入 App 显示的 6 位码" class="mb" />
            <el-button type="primary" style="width:100%" @click="mfaEnable">确认启用</el-button>
          </template>
        </div>
      </template>
    </el-card>
  </div>
</template>
<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { http } from '../api/http'
import { useSession } from '../stores/session'

const s = useSession()
const router = useRouter()
const oldPw = ref('')
const newPw = ref('')
const newPw2 = ref('')
const busy = ref(false)
async function submit() {
  if (newPw.value !== newPw2.value) { ElMessage.error('两次输入的新密码不一致'); return }
  busy.value = true
  try {
    await http.post('/auth/password', { old_password: oldPw.value, new_password: newPw.value })
    ElMessage.success('密码已修改，其他会话已注销')
    await s.load()
    router.replace('/dashboard')
  } finally { busy.value = false }
}
const mfaOn = ref(false)
const mfaSecret = ref('')
const mfaUri = ref('')
const mfaCode = ref('')
const mfaPw = ref('')
async function mfaLoad() { if (!s.me?.must_change_password) mfaOn.value = (await http.get('/auth/mfa')).data.enabled }
async function mfaSetup() { const r = await http.post('/auth/mfa/setup'); mfaSecret.value = r.data.secret; mfaUri.value = r.data.otpauth_uri }
async function mfaEnable() { await http.post('/auth/mfa/enable', { code: mfaCode.value }); ElMessage.success('MFA 已启用'); mfaSecret.value = ''; mfaCode.value = ''; mfaOn.value = true }
async function mfaDisable() { await http.post('/auth/mfa/disable', { code: mfaCode.value, password: mfaPw.value }); ElMessage.success('MFA 已停用'); mfaCode.value = ''; mfaPw.value = ''; mfaOn.value = false }
onMounted(mfaLoad)
async function logout() { await s.logout(); router.replace('/login') }
</script>
<style scoped>
.pw-wrap { min-height: 100vh; display: flex; align-items: center; justify-content: center; background: #f5f7fa; }
.pw-card { width: 420px; }
.mb { margin-bottom: 16px; }
.tip { font-size: 13px; color: #606266; }
</style>
