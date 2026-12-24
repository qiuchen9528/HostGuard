<template>
  <div>
    <PageHeader title="用户与权限" subtitle="管理平台账号、角色及角色权限。">
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新</el-button>
      <el-button v-if="tab === 'users'" type="primary" :icon="Plus" @click="openUser()">新建用户</el-button>
      <el-button v-else type="primary" :icon="Plus" @click="openRole()">新建角色</el-button>
    </PageHeader>

    <section class="hg-card hg-section">
      <el-tabs v-model="tab">
        <el-tab-pane label="用户" name="users">
          <div class="bar"><el-input v-model="kw" placeholder="搜索用户名 / 姓名 / 邮箱" clearable :prefix-icon="Search" style="width:260px" /></div>
          <ErrorState v-if="error" :message="error" @retry="load" />
          <div v-else class="hg-table-wrap" v-loading="loading">
            <el-table :data="filteredUsers">
              <template #empty><EmptyState title="暂无用户" /></template>
              <el-table-column label="用户" min-width="180"><template #default="{ row }"><b>{{ row.username }}</b><div class="hg-muted sm">{{ row.display_name }}</div></template></el-table-column>
              <el-table-column label="联系方式" min-width="180"><template #default="{ row }"><div class="sm">{{ row.email || '-' }}</div><div class="hg-muted sm">{{ row.phone }}</div></template></el-table-column>
              <el-table-column label="角色" min-width="200"><template #default="{ row }"><el-tag v-for="r in row.roles" :key="r" size="small" effect="plain" class="mr">{{ roleLabel(r) }}</el-tag></template></el-table-column>
              <el-table-column label="状态" width="150"><template #default="{ row }">
                <el-tag :type="row.status === 'active' ? 'success' : 'info'" size="small">{{ row.status === 'active' ? '启用' : '停用' }}</el-tag>
                <el-tag v-if="row.locked" type="danger" size="small" class="ml">已锁定</el-tag>
                <el-tag v-if="row.mfa_enabled" size="small" class="ml">MFA</el-tag>
              </template></el-table-column>
              <el-table-column label="最近登录" width="160"><template #default="{ row }">{{ row.last_login_at ? fmtTime(row.last_login_at, false) : '从未' }}</template></el-table-column>
              <el-table-column label="操作" width="230" fixed="right"><template #default="{ row }">
                <el-button link type="primary" @click="openUser(row)">编辑</el-button>
                <template v-if="row.id !== s.me?.id">
                  <el-button link :type="row.status === 'active' ? 'warning' : 'success'" @click="toggleStatus(row)">{{ row.status === 'active' ? '停用' : '启用' }}</el-button>
                  <el-dropdown trigger="click" @command="(c: string) => userCmd(row, c)">
                    <el-button link type="primary">更多</el-button>
                    <template #dropdown><el-dropdown-menu>
                      <el-dropdown-item command="password">重置密码</el-dropdown-item>
                      <el-dropdown-item v-if="row.locked || row.failed_logins > 0" command="unlock">解除锁定</el-dropdown-item>
                      <el-dropdown-item v-if="row.mfa_enabled" command="mfa">重置 MFA</el-dropdown-item>
                      <el-dropdown-item command="sessions">强制下线</el-dropdown-item>
                      <el-dropdown-item v-if="row.status === 'disabled'" command="delete" divided>删除</el-dropdown-item>
                    </el-dropdown-menu></template>
                  </el-dropdown>
                </template>
              </template></el-table-column>
            </el-table>
          </div>
        </el-tab-pane>

        <el-tab-pane label="角色与权限" name="roles">
          <div class="hg-table-wrap" v-loading="loading">
            <el-table :data="roles">
              <el-table-column label="角色" min-width="180"><template #default="{ row }"><b>{{ row.name }}</b> <el-tag v-if="row.builtin" size="small" type="info">内置</el-tag><div class="hg-muted sm">{{ row.description }}</div></template></el-table-column>
              <el-table-column label="权限" min-width="360"><template #default="{ row }"><el-tag v-for="p in row.permissions" :key="p" size="small" effect="plain" class="mr">{{ permLabel(p) }}</el-tag></template></el-table-column>
              <el-table-column label="用户数" width="80" align="right" prop="user_count" />
              <el-table-column label="操作" width="130" fixed="right"><template #default="{ row }">
                <el-button v-if="row.name !== 'super_admin'" link type="primary" @click="openRole(row)">编辑</el-button>
                <el-button v-if="!row.builtin" link type="danger" :disabled="row.user_count > 0" @click="delRole(row)">删除</el-button>
              </template></el-table-column>
            </el-table>
          </div>
        </el-tab-pane>
      </el-tabs>
    </section>

    <el-dialog v-model="uDlg" :title="uf.id ? '编辑用户' : '新建用户'" width="560px">
      <el-form ref="uFormRef" :model="uf" :rules="uRules" label-width="90px">
        <el-form-item label="用户名" prop="username" required><el-input v-model="uf.username" :disabled="!!uf.id" /></el-form-item>
        <el-form-item label="姓名" prop="display_name"><el-input v-model="uf.display_name" /></el-form-item>
        <el-form-item label="邮箱" prop="email" required><el-input v-model="uf.email" placeholder="user@example.com" /></el-form-item>
        <el-form-item label="手机" prop="phone" required><el-input v-model="uf.phone" placeholder="+86 13918181855" /></el-form-item>
        <el-form-item v-if="!uf.id" label="初始密码" prop="password" required><el-input v-model="uf.password" type="password" show-password placeholder="≥12 位，含大小写、数字和符号；首次登录需修改" /></el-form-item>
        <el-form-item label="角色" prop="roles" required>
          <el-select v-model="uf.roles" multiple style="width:100%"><el-option v-for="r in roles" :key="r.name" :value="r.name" :label="roleLabel(r.name)" /></el-select>
        </el-form-item>
      </el-form>
      <template #footer><el-button @click="uDlg = false">取消</el-button><el-button type="primary" :loading="saving" @click="saveUser">保存</el-button></template>
    </el-dialog>

    <el-dialog v-model="rDlg" :title="rf.id ? '编辑角色' : '新建角色'" width="640px">
      <el-form label-width="80px">
        <el-form-item label="名称" required><el-input v-model="rf.name" :disabled="!!rf.id" placeholder="小写字母、数字、下划线" /></el-form-item>
        <el-form-item label="描述"><el-input v-model="rf.description" /></el-form-item>
        <el-form-item label="权限">
          <div class="perms">
            <div v-for="g in permGroups" :key="g.name" class="pg">
              <div class="hg-muted sm">{{ g.label }}</div>
              <el-checkbox-group v-model="rf.permissions"><el-checkbox v-for="p in g.items" :key="p" :value="p" :label="p">{{ permLabel(p) }}</el-checkbox></el-checkbox-group>
            </div>
          </div>
        </el-form-item>
      </el-form>
      <template #footer><el-button @click="rDlg = false">取消</el-button><el-button type="primary" :loading="saving" @click="saveRole">保存</el-button></template>
    </el-dialog>
  </div>
</template>
<script setup lang="ts">
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, Plus, Search } from '@element-plus/icons-vue'
import { http } from '../api/http'
import { useSession } from '../stores/session'
import PageHeader from '../components/PageHeader.vue'
import EmptyState from '../components/EmptyState.vue'
import ErrorState from '../components/ErrorState.vue'
import { fmtTime, errMsg } from '../utils/format'

const s = useSession()
const tab = ref('users')
const users = ref<any[]>([])
const roles = ref<any[]>([])
const perms = ref<string[]>([])
const kw = ref('')
const loading = ref(false)
const saving = ref(false)
const error = ref('')

const ROLE_LABEL: Record<string, string> = { super_admin: '系统管理员', security_admin: '安全管理员', security_operator: '安全运营', auditor: '审计员' }
const roleLabel = (n: string) => ROLE_LABEL[n] || n
const RES_LABEL: Record<string, string> = { agent: '主机', alert: '告警', rule: '规则', allowlist: '白名单', notification: '通知', audit: '审计', report: '报表', user: '用户', system: '系统', sensitive: '敏感数据', ioc: 'IOC', forensics: '取证', maintenance: '维护窗口' }
const ACT_LABEL: Record<string, string> = { read: '查看', write: '管理', export: '导出', deploy: '下发', approve: '审批', demo-admin: '管理', run: '执行' }
const permLabel = (p: string) => { const [a, b] = p.split(':'); return `${RES_LABEL[a] || a}${ACT_LABEL[b] || b}` }
const permGroups = computed(() => {
  const m: Record<string, string[]> = {}
  for (const p of perms.value) (m[p.split(':')[0]] ||= []).push(p)
  return Object.entries(m).map(([name, items]) => ({ name, label: RES_LABEL[name] || name, items }))
})
const filteredUsers = computed(() => users.value.filter((u) => !kw.value || `${u.username} ${u.display_name} ${u.email}`.toLowerCase().includes(kw.value.toLowerCase())))

const phoneRe = /^\+86 1[3-9]\d{9}$/
const uFormRef = ref()
const uRules = {
  username: [{ required: true, message: '请输入用户名', trigger: 'blur' }],
  email: [
    { required: true, message: '请输入邮箱', trigger: 'blur' },
    { type: 'email', message: '邮箱格式不正确', trigger: ['blur', 'change'] },
  ],
  phone: [
    { required: true, message: '请输入手机号', trigger: 'blur' },
    { pattern: phoneRe, message: '手机号格式应为 +86 13918181855', trigger: ['blur', 'change'] },
  ],
  password: [{ required: true, message: '请输入初始密码', trigger: 'blur' }],
  roles: [{ type: 'array', required: true, min: 1, message: '请至少选择一个角色', trigger: 'change' }],
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [u, r, p] = await Promise.all([http.get('/users'), http.get('/roles'), http.get('/permissions')])
    users.value = u.data.items
    roles.value = r.data.items
    perms.value = p.data.items
  } catch (e) {
    error.value = errMsg(e)
  } finally {
    loading.value = false
  }
}

const uDlg = ref(false)
const uf = reactive<any>({})
function openUser(row?: any) {
  Object.assign(uf, { id: '', username: '', display_name: '', email: '', phone: '', ['pass'+'word']: '', roles: ['security_operator'] }, row ? { ...row, roles: [...row.roles] } : {})
  uDlg.value = true
  uFormRef.value?.clearValidate()
}
async function saveUser() {
  const form = uFormRef.value
  if (form) {
    try {
      await form.validate()
    } catch {
      return
    }
  }
  saving.value = true
  try {
    const body = { username: uf.username, display_name: uf.display_name, email: uf.email, phone: uf.phone, roles: uf.roles }
    if (uf.id) await http.put(`/users/${uf.id}`, body)
    else await http.post('/users', { ...body, ['password']: uf['password'] })
    ElMessage.success('已保存')
    uDlg.value = false
    load()
  } finally {
    saving.value = false
  }
}
async function toggleStatus(row: any) {
  const next = row.status === 'active' ? 'disabled' : 'active'
  if (next === 'disabled') await ElMessageBox.confirm(`停用 ${row.username}？其所有会话将立即失效。`, '确认', { type: 'warning' })
  await http.post(`/users/${row.id}/status`, { status: next })
  ElMessage.success('已更新')
  load()
}
async function userCmd(row: any, c: string) {
  if (c === 'password') {
    const { value } = await ElMessageBox.prompt(`为 ${row.username} 设置新密码（首次登录需修改）`, '重置密码', { inputType: 'password', inputPlaceholder: '≥12 位，含大小写、数字和符号' })
    await http.post(`/users/${row.id}/password`, { password: value })
  } else if (c === 'unlock') {
    await http.post(`/users/${row.id}/unlock`)
  } else if (c === 'mfa') {
    await ElMessageBox.confirm(`重置 ${row.username} 的 MFA？其需重新绑定。`, '确认', { type: 'warning' })
    await http.post(`/users/${row.id}/mfa-reset`)
  } else if (c === 'sessions') {
    await http.post(`/users/${row.id}/revoke-sessions`)
  } else if (c === 'delete') {
    await ElMessageBox.confirm(`永久删除 ${row.username}？`, '确认', { type: 'error' })
    await http.delete(`/users/${row.id}`)
  }
  ElMessage.success('操作成功')
  load()
}

const rDlg = ref(false)
const rf = reactive<any>({})
function openRole(row?: any) {
  Object.assign(rf, { id: 0, name: '', description: '', permissions: [] }, row ? { ...row, permissions: [...row.permissions] } : {})
  rDlg.value = true
}
async function saveRole() {
  saving.value = true
  try {
    const body = { name: rf.name, description: rf.description, permissions: rf.permissions }
    if (rf.id) await http.put(`/roles/${rf.id}`, body)
    else await http.post('/roles', body)
    ElMessage.success('已保存')
    rDlg.value = false
    load()
  } finally {
    saving.value = false
  }
}
async function delRole(row: any) {
  await ElMessageBox.confirm(`删除角色 ${row.name}？`, '确认', { type: 'warning' })
  await http.delete(`/roles/${row.id}`)
  ElMessage.success('已删除')
  load()
}

onMounted(load)
</script>
<style scoped>
.bar { display: flex; gap: 8px; margin-bottom: 12px; }
.sm { font-size: 12px; }
.mr { margin: 2px 4px 2px 0; }
.ml { margin-left: 4px; }
.perms { display: flex; flex-direction: column; gap: 8px; width: 100%; }
.pg { border-bottom: 1px dashed var(--el-border-color-lighter); padding-bottom: 6px; }
</style>
