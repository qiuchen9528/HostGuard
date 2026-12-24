<template>
  <div class="login">
    <div class="hero">
      <div class="brand"><div class="logo">HG</div><span>HostGuard</span></div>
      <h1>Linux 主机安全监控平台</h1>
      <p>基于 Falco 的运行时入侵检测，实时发现反弹 Shell、WebShell、恶意进程与持久化行为。</p>
      <ul>
        <li><i />主机资产与 Agent 状态统一管理</li>
        <li><i />告警聚合、研判与处置闭环</li>
        <li><i />规则灰度发布、白名单审批与全量审计</li>
      </ul>
    </div>
    <div class="panel">
      <div class="card">
        <h2>欢迎登录</h2>
        <p class="sub">请使用管理员分配的账号登录</p>
        <el-form ref="formRef" :model="f" :rules="rules" size="large" @submit.prevent="submit">
          <el-form-item prop="username"><el-input v-model="f.username" placeholder="用户名" autocomplete="username" :prefix-icon="User" @input="refreshCaptchaOnCredentialInput" /></el-form-item>
          <el-form-item prop="password"><el-input v-model="f.password" type="password" placeholder="密码" show-password autocomplete="current-password" :prefix-icon="Lock" @input="refreshCaptchaOnCredentialInput" /></el-form-item>
          <el-form-item prop="code">
            <div class="cap">
              <el-input v-model="f.code" placeholder="验证码" maxlength="5" :prefix-icon="Key" />
              <button type="button" class="capimg" title="看不清？点击刷新" @click="loadCaptcha">
                <img v-if="img" :src="img" alt="验证码" /><span v-else>{{ capErr ? '加载失败' : '加载中' }}</span>
              </button>
            </div>
          </el-form-item>
          <el-form-item v-if="needOtp"><el-input v-model="f.otp" placeholder="6 位动态验证码（身份验证器）" maxlength="6" inputmode="numeric" autocomplete="one-time-code" :prefix-icon="Key" /></el-form-item>
          <el-button type="primary" native-type="submit" :loading="loading" class="btn">登 录</el-button>
        </el-form>
        <div class="foot">© HostGuard HIDS</div>
      </div>
    </div>
  </div>
</template>
<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import type { FormInstance, FormRules } from 'element-plus'
import { User, Lock, Key } from '@element-plus/icons-vue'
import { http } from '../api/http'
import { useSession } from '../stores/session'

const s = useSession()
const router = useRouter()
const formRef = ref<FormInstance>()
const f = reactive({ username: '', password: '', code: '', otp: '' })
const needOtp = ref(false)
const rules: FormRules = {
  username: [{ required: true, message: '请输入用户名', trigger: 'blur' }],
  password: [{ required: true, message: '请输入密码', trigger: 'blur' }],
  code: [{ required: true, message: '请输入验证码', trigger: 'blur' }],
}
const loading = ref(false)
const img = ref('')
const capId = ref('')
const capErr = ref(false)
let captchaRequest = 0
let credentialsStarted = false

async function loadCaptcha() {
  const request = ++captchaRequest
  try {
    const r = await http.get('/auth/captcha', { headers: { 'X-HG-Silent': '1' } })
    if (request !== captchaRequest) return
    img.value = r.data.image
    capId.value = r.data.captcha_id
    capErr.value = false
  } catch {
    if (request !== captchaRequest) return
    img.value = ''
    capErr.value = true
  }
  if (request === captchaRequest) f.code = ''
}

function refreshCaptchaOnCredentialInput() {
  if (credentialsStarted || (!f.username && !f.password)) return
  credentialsStarted = true
  void loadCaptcha()
}

const msgs: Record<string, string> = {
  invalid_captcha: '验证码错误或已过期',
  invalid_credentials: '用户名或密码错误',
  mfa_required: '请输入身份验证器中的 6 位动态码',
  invalid_otp: '动态验证码错误',
  account_locked: '登录失败次数过多，账号已锁定 15 分钟',
}

async function submit() {
  if (!(await formRef.value?.validate().catch(() => false))) return
  loading.value = true
  try {
    await s.login(f.username, f.password, capId.value, f.code, f.otp)
    router.push(s.me?.must_change_password ? '/password' : '/dashboard')
  } catch (e: any) {
    const c = e?.response?.data?.error?.code || e?.response?.data?.code
    if (c === 'mfa_required' || c === 'invalid_otp') needOtp.value = true
    if (c && msgs[c]) ElMessage.error(msgs[c])
    loadCaptcha()
  } finally {
    loading.value = false
  }
}
onMounted(loadCaptcha)
</script>
<style scoped>
.login { display: flex; min-height: 100vh; background: #f4f6fa; }
.hero { flex: 1.1; position: relative; overflow: hidden; color: #fff; padding: 56px 64px; display: flex; flex-direction: column; justify-content: center;
  background: radial-gradient(800px 500px at 0% 0%, rgba(91,140,255,.45), transparent 60%), radial-gradient(700px 500px at 100% 100%, rgba(59,110,246,.35), transparent 60%), linear-gradient(160deg, #13223a, #0f1b2d); }
.hero::after { content: ''; position: absolute; inset: 0; background-image: linear-gradient(rgba(255,255,255,.04) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,.04) 1px, transparent 1px); background-size: 40px 40px; pointer-events: none; }
.brand { position: absolute; top: 40px; left: 64px; display: flex; align-items: center; gap: 12px; font-size: 18px; font-weight: 700; }
.logo { width: 38px; height: 38px; border-radius: 11px; display: grid; place-items: center; font-size: 14px; background: linear-gradient(135deg, #5b8cff, #3b6ef6 60%, #2a4fd6); box-shadow: 0 6px 16px rgba(59,110,246,.45); }
.hero h1 { font-size: 34px; margin: 0 0 16px; letter-spacing: -.5px; }
.hero p { color: #a9b6c8; max-width: 460px; line-height: 1.8; margin: 0 0 28px; }
.hero ul { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 14px; color: #d3dbe7; }
.hero li { display: flex; align-items: center; gap: 10px; }
.hero li i { width: 8px; height: 8px; border-radius: 50%; background: #5b8cff; box-shadow: 0 0 0 4px rgba(91,140,255,.2); }
.panel { flex: 1; display: flex; align-items: center; justify-content: center; padding: 32px;
  background: radial-gradient(900px 500px at 100% -10%, #eaf0ff 0%, transparent 60%), #f4f6fa; }
.card { width: 400px; background: #fff; border-radius: 20px; padding: 40px 36px 28px; box-shadow: 0 1px 2px rgba(16,24,40,.04), 0 16px 48px rgba(16,24,40,.08); }
h2 { margin: 0 0 6px; font-size: 24px; letter-spacing: -.3px; }
.sub { margin: 0 0 28px; color: #667085; font-size: 14px; }
.cap { display: flex; gap: 10px; width: 100%; }
.cap .el-input { flex: 1; }
.capimg { flex: none; width: 120px; height: 40px; padding: 0; border: 1px solid #e4e8ef; border-radius: 10px; background: #eef3ff; cursor: pointer; overflow: hidden; color: #667085; font-size: 12px; }
.capimg img { display: block; width: 100%; height: 100%; }
.btn { width: 100%; height: 44px; margin-top: 6px; font-size: 15px; letter-spacing: 2px; border-radius: 10px; }
.foot { margin-top: 24px; text-align: center; color: #98a2b3; font-size: 12px; }
@media (max-width: 900px) { .hero { display: none; } }
</style>
