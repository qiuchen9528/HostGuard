# HostGuard

[English](README.md) | **简体中文**

> 基于 Falco 的 Linux 主机入侵检测系统（HIDS），采用仅告警（Alert Only）运行模式。

HostGuard 从 Linux 主机采集 Falco 运行时事件，完成标准化、去重、关联分析，并通过 Web 控制台展示结果。系统面向安全调查和响应流程设计：**不会终止进程、删除文件、修改防火墙规则，也不会在被监控主机上执行任意命令**。

本项目包含 Go 管理中心、Go 主机 Agent、Falco 检测规则、Vue 3 管理控制台、Docker Compose 部署文件和测试工具。

## 主要功能

- 基于 Falco 的运行时检测，支持规则包签名、下发和回滚。
- Agent 注册、证书续期、资产清单、心跳和健康状态管理，Agent 与服务端之间使用 mTLS。
- 本地事件 SQLite spool，支持重试、有序上传、去重和离线缓存。
- 告警分组、严重级别筛选、CSV 导出、备注、状态流转和内置处置手册。
- 主机风险评分、疑似失陷判定、攻击链关联和进程时间线。
- 基线快照和漂移检测，覆盖启动项、定时任务、账户以及相关主机状态。
- IOC 管理、历史事件匹配，以及带签名和路径限制的远程取证任务。
- 白名单范围控制、过期时间、审批流程和审计记录。
- 用户、角色、权限、会话、验证码和 TOTP MFA 管理。
- 支持 Webhook、钉钉、企业微信、邮件和飞书通知渠道。
- PostgreSQL 保存业务数据，Elasticsearch data stream 保存原始事件。
- Docker Compose 部署，包含健康检查、数据保留、ILM、备份和容器加固。

## 系统截图

以下截图为**可公开发布的演示图片**，其中的用户名、主机名、地址、标识符和其他环境相关信息均已脱敏。

### 总览

![HostGuard 总览](img/dashboard.jpg)

### 主机管理

![主机管理](img/agents.jpg)

### 告警中心

![告警中心](img/alerts.jpg)

### 攻击链

![攻击链](img/incidents.jpg)

### 规则管理

![规则管理](img/rules.jpg)

### 白名单管理

![白名单管理](img/allowlist.jpg)

### 审计日志

![审计日志](img/audit.jpg)

## 系统架构

```text
                         +----------------------+
                         |  Vue 3 Web 控制台     |
                         +----------+-----------+
                                    |
                                    | HTTPS / REST
                                    v
+----------------+       +----------+-----------+       +----------------+
| Linux 主机     | mTLS  | HostGuard API       |       | PostgreSQL     |
| Falco + Agent  +------>+ Go / chi             +------>+ 业务数据库     |
+-------+--------+       +----------+-----------+       +----------------+
        |                           |
        | 签名规则包                | 标准化事件
        v                           v
  +-----------+             +------+-------+
  | Falco     |             | Elasticsearch |
  | 检测规则  |             | 事件流        |
  +-----------+             +--------------+
                                    ^
                                    |
                         +----------+-----------+
                         | 后台 Worker          |
                         | 过期/保留/维护任务    |
                         +----------------------+
```

## 目录结构

```text
agent/                 Go 主机 Agent 和打包文件
backend/               Go API、Worker、数据库迁移和内部服务
rules/                 Falco 规则、系统配置、例外和规则测试
web/                   Vue 3 + TypeScript 管理控制台
img/                   可公开发布的产品截图
```

## 技术栈

| 层次 | 技术 |
|---|---|
| 检测引擎 | Falco、modern eBPF / kmod / eBPF 驱动 |
| Agent | Go、mTLS、SQLite 事件 spool、签名任务和规则校验 |
| API 和 Worker | Go、chi、pgx、goose、结构化日志 |
| 业务数据库 | PostgreSQL 16 |
| 事件检索 | Elasticsearch 8.x data stream 和 ILM |
| 前端 | Vue 3、TypeScript、Vite、Element Plus、ECharts |
| 部署 | Docker Compose、Nginx 兼容反向代理 |

## 环境要求

- Linux 部署主机；x86_64 是主要开发目标。
- Docker 24 或更高版本，以及 Docker Compose v2。
- Go 1.25 或更高版本。Backend 模块可能通过 Go toolchain 管理请求更高版本。
- Node.js 24 和 npm 11，用于前端开发。
- 被监控主机上的 Falco 0.45 或更高版本；新内核推荐使用 modern eBPF。
- `openssl`，用于本地开发证书和密钥生成。

## Docker Compose 快速启动

示例部署只包含占位配置。**不要将真实的 `.env`、私钥、安装令牌、数据库备份或通知凭据提交到 Git。**

```bash
cp deploy/docker/.env.example deploy/docker/.env
./deploy/scripts/init_secrets.sh hostguard.example.com

cd deploy/docker
docker compose up -d --build
docker compose ps
```

生产环境应在 Web 服务前配置可信反向代理，使用正式证书，仅开放必需端口，并通过密钥管理系统或受保护文件提供敏感配置。

默认服务说明：

| 服务 | 用途 |
|---|---|
| `hostguard-api` | 管理 API 和 Agent mTLS 接入端点 |
| `hostguard-worker` | 过期处理、数据保留、部署超时和维护任务 |
| `hostguard-web` | Vue 静态控制台和 API 反向代理 |
| `postgres` | 业务数据库 |
| `elasticsearch` | 原始事件搜索和保留 |
| `pg-backup` | PostgreSQL 定时备份 |

## Agent 安装

从管理控制台创建安装令牌，然后从可信的发布渠道构建或获取 Agent 安装包：

```bash
tar xzf hostguard-agent.tar.gz
cd hostguard-agent
sha256sum -c SHA256SUMS
sudo ./install.sh --server https://hostguard.example.com:8443 --token hgi_example_token --ca ca.crt
```

Agent 使用安装令牌注册并获得客户端证书，之后通过 mTLS 与服务端通信。只有在启用 `manage_installation` 时，Agent 才会管理 Falco 配置。Agent 不提供任意 Shell 执行通道。

## 开发命令

```bash
make build       # 构建 API、Worker 和 Agent 到 bin/
make web         # 前端类型检查和构建
make test        # Backend 和 Agent 的 Go 测试
make lint        # 执行 go vet
make integration # API 集成流程，需要运行中的测试环境
make rule-e2e    # Falco 规则端到端测试，需要 Falco 和相应权限
```

直接运行前端开发检查：

```bash
cd web
npm ci
npm run typecheck
npm run build
```

## 安全模型

- 系统按仅告警模式设计，不执行自动修复操作。
- Agent 到服务端使用 mTLS，服务端检查客户端证书吊销状态。
- 规则包和远程任务请求均经过签名，并在 Agent 侧校验。
- 会话 Cookie 使用 HttpOnly 和 SameSite 保护，状态变更请求必须通过 CSRF 校验。
- 密码使用 bcrypt 保存，支持登录限速、验证码、空闲会话过期和 TOTP MFA。
- 权限在服务端强制执行，敏感操作写入审计日志。
- Webhook 目标经过校验，以降低 SSRF 风险；通知凭据不会由 API 返回。
- 取证任务使用固定任务类型、签名、过期时间、防重放机制和受限文件哈希路径。
- `.gitignore` 排除运行时密钥、备份、构建产物和本地缓存。

在发布 Fork 或正式版本之前，请使用 Gitleaks 等工具扫描，并完整检查 Git diff。`deploy/docker/secrets/`、`.env`、备份目录、证书和私钥只能保留在本地部署环境。

## 配置和部署说明

使用 `deploy/docker/.env.example` 作为公开配置模板。以下配置必须在 Git 之外设置：

- 数据库连接和密钥文件；
- Elasticsearch 凭据；
- TLS 证书和 CA 材料；
- 初始管理员账号配置；
- 通知 Webhook、SMTP 和飞书应用凭据；
- 可信代理网段和外部访问域名。

随附的 Compose 文件默认将 PostgreSQL 和 Elasticsearch 保持在内部 Docker 网络中。TLS 终止和公网 DNS 应交由基础设施层配置，不要将特定环境的域名硬编码进仓库。

## API 文档

OpenAPI 文档位于 [`docs/openapi.yaml`](docs/openapi.yaml)，涵盖管理 API、Agent API、认证、告警流程、规则部署、IOC、基线和取证接口。

## License

正式公开发布前请补充项目许可证。在添加许可证之前，所有权利归版权所有者所有。

## 免责声明

HostGuard 是安全监控工具。请在隔离环境中验证规则，通过审批流程审核白名单，保护所有凭据和证书，并根据组织需求调整数据保留和部署配置。
