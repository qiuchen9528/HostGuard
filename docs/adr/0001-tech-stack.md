# ADR-0001 技术选型

- 状态：Accepted
- 日期：2026-12-15

## 决策

| 领域 | 选择 | 说明 |
|---|---|---|
| 后端语言 | Go 1.25 (go.mod 锁定) | 与 Agent 统一 |
| HTTP 框架 | go-chi/chi v5 | 轻量、兼容 net/http |
| 数据库访问 | jackc/pgx v5（手写 SQL，无 ORM） | 禁止混用 ORM |
| 迁移 | pressly/goose v3 | SQL 迁移文件 |
| 日志 | log/slog JSON | 含 request_id/agent_id/module |
| Agent 缓存 | modernc.org/sqlite | 纯 Go，CGO_ENABLED=0 交叉编译 |
| 规则包签名 | ed25519 + SHA-256 | Agent 内置公钥 |
| Agent 认证 | mTLS，中心端内置 CA 注册时签发 | 支持吊销/轮换 |
| 管理端认证 | HttpOnly Secure SameSite Cookie 会话 + CSRF Token | RBAC |
| 前端 | Vue 3 + TypeScript + Vite + Element Plus + ECharts | |
| 业务库 | PostgreSQL 16 | |
| 告警检索 | Elasticsearch 8.15.x，data stream + ILM | |
| Redis | 首版不引入 | |
| 部署 | Docker Compose + Nginx | |
| API 文档 | OpenAPI 3.1 | docs/openapi.yaml |

## 风险

1. Falco 驱动/字段需真实内核验证，规则在 Falco 版本矩阵外未验证。
2. 当前 Falco 发行包需 glibc >= 2.28，CentOS 7（glibc 2.17）默认判定为“不支持/仅资产可见”。
3. 500 Agent 压测基于模拟 Agent，结论需在真实环境复核。
4. 首版模块化单体，worker 与 api 共享代码库。
