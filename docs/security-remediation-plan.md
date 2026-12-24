# HostGuard 安全修复计划

依据：2026-12-17 只读安全审计。分 4 个阶段推进，每项列出改动点、实现要点、验收标准和工作量估算（人日）。

## 阶段 0：立即处理（首次提交前，0.5 人日）

### H1 密钥与备份防入库
- 改动：`.gitignore`、`deploy/scripts/init_secrets.sh`、`deploy/scripts/pg_backup.sh`
- 要点：
  - `.gitignore` 增加 `deploy/docker/secrets/`、`deploy/docker/backups/`、`*.bak`、`*.dump`、`__pycache__/`、`deploy/docker/.env`
  - 删除 `deploy/docker/secrets/agent_tls.key.bak`
  - `init_secrets.sh:20` 改为 `chmod 600`（需容器读取的文件用 640 并 chown 到对应 uid，比如 10001）
  - 备份文件 `umask 077`
  - 提供 `secrets.example/` 说明需要哪些文件
- 验收：`git add -n .` 列表中没有 secrets/backups；`gitleaks detect --no-git` 结果为 0

## 阶段 1：高危修复（3–4 人日）

### H2 吊销 agent 不得自动恢复
- 改动：`backend/internal/agent/service.go:176` 注册逻辑、agent 管理 API、migrations
- 要点：
  1. 注册前先查 agent_key：如果 `revoked=true`，返回 403 `agent_revoked`
  2. 新增管理员接口 `POST /agents/{id}/reactivate`（权限 `agent:write`，记审计），把状态置为“待重新注册”
  3. 重新注册时把旧证书序列号写入 `revoked_certs`，然后签发新证书
  4. 首次注册时记录 CSR 公钥指纹；之后同一个 agent_key 重新注册，必须用原密钥签名的 challenge 证明身份，或者走管理员 reactivate 流程
  5. 去掉 `ON CONFLICT ... DO UPDATE SET revoked=false`
- 验收：单元测试覆盖三种情况：已吊销的 agent 注册被拒；reactivate 后可以注册；旧证书序列号在吊销表中，并且旧证书访问 8443 返回 401

### H3 可信代理与真实 IP
- 改动：`deploy/nginx/nginx.conf:11-12`、`backend/internal/httpx/httpx.go:109`、`config.go`
- 要点：
  - nginx 的 `set_real_ip_from` 只写前置代理或负载均衡的实际网段；没有前置代理时删掉这两行，并且总是用 `proxy_set_header X-Real-IP $remote_addr` 覆盖
  - 后端新增 `HG_TRUSTED_PROXIES`（CIDR 列表，默认是 nginx 所在 docker 子网）。只有 `RemoteAddr` 在列表内时才读取 `X-Real-IP`，否则用 `RemoteAddr`
- 验收：直连后端并伪造 `X-Real-IP`，审计日志记录的是真实 IP；经过 nginx 访问时 IP 正确

### H4 登录防护（第一部分：限速与枚举）
- 改动：`backend/internal/auth/auth.go:158-215`、`captcha.go`
- 要点：
  - 按 IP 做令牌桶限速（例如每分钟 10 次，可配置），全局再设一个上限
  - 账户锁定改为指数退避；锁定和用户不存在都统一返回 401 + 通用文案
  - 验证码移到 PG 表（`captcha(id, hash, expires_at)`），一次性使用，长度提高到 5–6 位；worker 定期清理过期记录
- 验收：同一 IP 连续请求超过阈值返回 429；不能通过返回码区分用户是否存在

## 阶段 2：中危修复（5–7 人日）

### M2/M3 通知通道
- `notify.go:148`：webhook 只允许 https。解析域名后拒绝回环、私网、链路本地、元数据地址（169.254.169.254 等）；dial 时再校验一次，防 DNS rebinding；禁止跟随重定向，或者重定向后再次校验；设置超时
- `notify.go:115`：去掉主题里的 `\r\n`，用 `mime.QEncoding.Encode("utf-8", s)` 编码主题；正文用标准 MIME 头构造
- 验收：配置 `http://elasticsearch:9200` 被拒；含 CRLF 的告警不能注入邮件头

### M1 Elasticsearch 认证
- compose 开启 `xpack.security.enabled=true` 和 HTTP TLS；初始化脚本生成 `elastic_password` secret，并创建最小权限的 `hostguard_writer` 角色；后端配置 `HG_ELASTIC_USER/PASSWORD_FILE`，用 https 加 CA 连接
- 验收：不带认证的 `curl http://elasticsearch:9200` 失败；系统功能正常

### M4–M6 取证与任务安全
- 新增 `forensics:read` 权限，`main.go:140-141` 改用这个权限，读取结果时记审计；migration 给已有管理员角色授权
- 任务签名：服务端用 ed25519 对 `{task_id, agent_id, type, params, expires_at}` 签名（复用规则包的签名密钥或单独生成）；agent 侧验签，拒绝过期任务（建议 10 分钟有效期），用本地已执行 id 集合防重放
- `hash_file`/`Collect paths`：只接受绝对路径并做 `filepath.Clean`，拒绝符号链接逃逸；加敏感路径黑名单（`/etc/shadow`、`/etc/gshadow`、`/root/.ssh`、`*/id_*`、私钥目录）；大小上限降到 64MB；同一 agent 限制并发和频率
- 验收：篡改或过期的任务被 agent 拒绝；对 `/etc/shadow` 计算哈希被拒；只有 `alert:read` 权限的用户访问取证结果返回 403

### M7 agent TLS
- `agent/internal/client/client.go:46-47`：删除 `tls_verify` 开关（或者设为 false 时拒绝启动）；CA 文件读取失败直接退出；`RootCAs` 只用 HostGuard CA，不合并系统 CA

### M8 备份
- `pg_backup.sh` 用 `age` 公钥加密（私钥离线保管）；支持 rclone 或 S3 异地上传；保留策略（7 天日备，4 周周备）；新增 `restore_test.sh` 每月自动恢复到临时容器并校验表的行数

### M9 初始管理员
- `users` 表增加 `must_change_password` 字段；bootstrap 账户首次登录后只能访问改密接口
- 新增接口：`POST /auth/password`（自己改密，需原密码）、用户管理 CRUD（`user:write`）、重置密码
- 改密后提示从 `.env` 删除 `HG_BOOTSTRAP_PASSWORD`；启动时如果检测到该变量且账户已改过密，打印警告

### M10 容器加固
- 所有服务：`security_opt: [no-new-privileges:true]`、`cap_drop: [ALL]`（按需加回 `NET_BIND_SERVICE` 等）、`read_only: true` + 需要写的目录挂 tmpfs、`mem_limit`/`cpus`
- web 改用 `nginxinc/nginx-unprivileged`，监听 8080

### M11 会话
- sessions 表增加 `last_seen_at`，空闲 30 分钟过期（可配置），写入时节流，每分钟最多更新一次
- 接口：`GET /auth/sessions`、`DELETE /auth/sessions/{id}`、`POST /auth/sessions/revoke-all`；改密后吊销其他所有会话

## 阶段 3：低危与加固（3–4 人日）

| 编号 | 改动 | 要点 |
|---|---|---|
| L1 | `report.go:64-66` | 改用 `make_interval(hours => $1)`，bucket 用常量映射 |
| L2 | `nginx.conf`、`Dockerfile.web` | 启用 8443 TLS（TLS1.2+）；HSTS 只在 https server 中发送；CSP 增加 `frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'` |
| L3 | `main.go:111`、`httpx.go:103` | 对外返回通用错误，详细信息只写日志 |
| L4 | `main.go:116` | `/metrics` 改为单独监听内网端口，或者加 Bearer token |
| L6 | `main.go:120` | 从 Web 端口移除 `/agent/register`（只保留 8443）；实现 `HG_AGENT_RATE_PER_MIN` 限速 |
| L8 | `hostguard-agent.service` | `ProtectSystem=strict`、`ProtectKernelTunables`、`ProtectHome=read-only`、`ReadWritePaths=`、`CapabilityBoundingSet` 最小化、`Restart=always`；确认 tamper 规则覆盖停止服务、改规则目录、替换二进制 |
| L9 | `pki.go:58,89` | CA 私钥用口令（来自 secret）加密存储；签名密钥和 CA 分开放在不同卷；文档写明离线备份流程 |

## 阶段 4：工程化与长期项（持续）

- **测试**：RBAC 权限矩阵测试（遍历路由 × 角色）、CSRF、mTLS 中间件、注册/吊销流程、登录限速；前端用 vitest 覆盖关键页面
- **CI**：`gosec`、`govulncheck`、`gitleaks`、`npm audit`、`trivy image`，失败即阻断
- **审计日志防篡改**：应用 DB 角色撤销 `UPDATE/DELETE`；每条记录带上一条记录的哈希形成哈希链；同步外发到 syslog 或 SIEM；保留 1 年
- **数据保留**：worker 统一清理 agent_tasks 结果（30 天）、过期会话、基线快照（保留最近 N 个）、已关闭告警，策略可配置
- **MFA/SSO**（H4 第二部分，3–5 人日）：TOTP（demo-admin 角色强制开启）加恢复码；后续接入 OIDC/LDAP
- **高可用**：PG 主从（或托管服务），ES 3 节点；CA 和签名密钥异地备份
- **agent 自更新**：确认实现情况；下载后用签名公钥验签并校验 sha256，原子替换，失败回滚

## 排期汇总

| 阶段 | 内容 | 工作量 | 建议时间 |
|---|---|---|---|
| 0 | H1 | 0.5 天 | 立即 |
| 1 | H2、H3、H4 前半 | 3–4 天 | 第 1 周 |
| 2 | M1–M11 | 5–7 天 | 第 2–3 周 |
| 3 | L1–L9 | 3–4 天 | 第 4 周 |
| 4 | 测试/CI/MFA/HA 等 | 持续 | 第 5 周起 |

每个阶段完成后都要执行：`go test ./...`、`go vet`、`gosec`、前端 `npm run build`/lint，并重建镜像做冒烟测试（登录、agent 注册/上报、告警、事件链、取证）。
