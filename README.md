# HostGuard

**English** | [简体中文](README.zh-CN.md)

> A Falco-powered Linux Host Intrusion Detection System (HIDS) with an alert-only operating model.

HostGuard collects Falco runtime events from Linux hosts, normalizes and deduplicates them, correlates related activity, and presents the result in a web console. It is designed for investigation and response workflows: **it does not kill processes, delete files, change firewall rules, or execute arbitrary commands on monitored hosts**.

The repository contains the Go management service, Go host agent, Falco rules, Vue 3 console, Docker Compose deployment, and test utilities.

## Highlights

- Falco-based runtime detection with signed rule bundles and rollback.
- mTLS Agent registration, certificate renewal, heartbeat, inventory, and health status.
- Local event spool with retry, ordering, deduplication, and offline buffering.
- Alert grouping, severity filtering, CSV export, notes, status workflow, and built-in playbooks.
- Host risk scoring, compromise verdicts, attack-chain correlation, and process timelines.
- Baseline snapshots and drift detection for startup items, cron, accounts, and related host state.
- IOC management, retroactive matching, and signed remote forensics tasks with path restrictions.
- Allowlist scoping, expiration, approval workflow, and audit trail.
- User, role, permission, session, CAPTCHA, and TOTP MFA management.
- Webhook, DingTalk, WeCom, email, and Feishu notification channels.
- PostgreSQL for operational data and Elasticsearch data streams for raw events.
- Docker Compose deployment with health checks, retention, ILM, backups, and container hardening.

## Screenshots

The screenshots below are **publication-safe demo images**. Usernames, hostnames, addresses, identifiers, and other environment-specific values have been redacted.

### Dashboard

![HostGuard dashboard](img/dashboard.jpg)

### Host management

![Host management](img/agents.jpg)

### Alert center

![Alert center](img/alerts.jpg)

### Attack-chain view

![Attack-chain view](img/incidents.jpg)

### Rule management

![Rule management](img/rules.jpg)

### Allowlist management

![Allowlist management](img/allowlist.jpg)

### Audit log

![Audit log](img/audit.jpg)

## Architecture

```text
                          +----------------------+
                          |  Vue 3 Web Console    |
                          +----------+-----------+
                                     |
                                     | HTTPS / REST
                                     v
+----------------+       +----------+-----------+       +----------------+
| Falco + Agent  | mTLS  | HostGuard API       |       | PostgreSQL     |
| on Linux host  +------>+ Go / chi             +------>+ operational DB |
+-------+--------+       +----------+-----------+       +----------------+
        |                           |
        | signed rule bundles       | normalized events
        v                           v
  +-----------+             +------+-------+
  | Falco     |             | Elasticsearch |
  | rules     |             | event stream  |
  +-----------+             +--------------+
                                     ^
                                     |
                          +----------+-----------+
                          | Background worker    |
                          | retention / expiry   |
                          +----------------------+
```

## Repository layout

```text
agent/                 Go host Agent and packaging files
backend/               Go API, worker, migrations, and internal services
rules/                 Falco rules, profiles, exceptions, and rule tests
web/                   Vue 3 + TypeScript management console
img/                   Publication-safe product screenshots
```

## Technology stack

| Layer | Technology |
|---|---|
| Detection engine | Falco, modern eBPF / kmod / eBPF drivers |
| Agent | Go, mTLS, SQLite event spool, signed task and rule verification |
| API and worker | Go, chi, pgx, goose, structured logging |
| Management database | PostgreSQL 16 |
| Event search | Elasticsearch 8.x data stream with ILM |
| Frontend | Vue 3, TypeScript, Vite, Element Plus, ECharts |
| Deployment | Docker Compose, Nginx-compatible reverse proxy |

## Requirements

- Linux host for deployment; x86_64 is the primary development target.
- Docker 24 or newer and Docker Compose v2.
- Go 1.25 or newer. The backend module may request a newer toolchain through Go toolchain management.
- Node.js 24 and npm 11 for frontend development.
- Falco 0.45 or newer on monitored hosts; modern eBPF is recommended on newer kernels.
- `openssl` for local development certificates and secrets.

## Quick start with Docker Compose

The example deployment is intentionally configured with placeholders. Never commit a real `.env`, private key, token, database dump, or notification credential.

```bash
cp deploy/docker/.env.example deploy/docker/.env
./deploy/scripts/init_secrets.sh hostguard.example.com

cd deploy/docker
docker compose up -d --build
docker compose ps
```

For production, place a trusted reverse proxy in front of the web service, use a real certificate, expose only the required ports, and provide secrets through a secret manager or protected files.

Default service roles:

| Service | Purpose |
|---|---|
| `hostguard-api` | Management API and Agent mTLS endpoint |
| `hostguard-worker` | Expiration, retention, deployment timeout, and maintenance jobs |
| `hostguard-web` | Static Vue console and API reverse proxy |
| `postgres` | Operational data |
| `elasticsearch` | Raw event search and retention |
| `pg-backup` | Scheduled PostgreSQL backups |

## Agent installation

Create an installation token from the management console, then build or obtain an Agent package from a trusted release channel:

```bash
tar xzf hostguard-agent.tar.gz
cd hostguard-agent
sha256sum -c SHA256SUMS
sudo ./install.sh --server https://hostguard.example.com:8443 --token hgi_example_token --ca ca.crt
```

The Agent registers with the installation token, receives a client certificate, and then uses mTLS for subsequent communication. It manages Falco configuration only when `manage_installation` is enabled. The Agent does not provide an arbitrary shell execution channel.

## Development

```bash
make build       # build API, worker, and Agent into bin/
make web         # type-check and build the frontend
make test        # Go tests for backend and Agent
make lint        # go vet
make integration # API integration flow; requires a running test stack
make rule-e2e    # Falco rule E2E tests; requires Falco and suitable privileges
```

Run the frontend directly during development:

```bash
cd web
npm ci
npm run typecheck
npm run build
```

## Security model

- Alert-only by design: no automatic remediation actions are performed.
- Agent-to-server traffic uses mTLS and server-side certificate revocation checks.
- Rule bundles and remote task requests are signed and verified before use.
- Session cookies are HttpOnly and SameSite protected; state-changing requests require CSRF validation.
- Passwords are stored using bcrypt; login rate limiting, CAPTCHA, idle session expiry, and TOTP MFA are supported.
- Permissions are enforced server-side and sensitive operations are audited.
- Webhook destinations are validated to reduce SSRF risk; notification credentials are never returned by the API.
- Forensics tasks use fixed task types, signed requests, expiry, replay protection, and restricted file hashing paths.
- The repository `.gitignore` excludes runtime secrets, backups, build artifacts, and local caches.

Before publishing a fork or release, scan it with tools such as Gitleaks and review the complete Git diff. Treat all files under `deploy/docker/secrets/`, `.env`, backup directories, certificates, and private keys as local-only material.

## Configuration and deployment notes

Use `deploy/docker/.env.example` as the public configuration template. Set deployment-specific values outside Git, including:

- database connection and secret files;
- Elasticsearch credentials;
- TLS certificates and CA material;
- bootstrap account initialization values;
- notification webhook, SMTP, and Feishu application credentials;
- trusted proxy ranges and externally reachable hostnames.

The included Compose file keeps PostgreSQL and Elasticsearch on the internal Docker network by default. Put TLS termination and public DNS configuration in your infrastructure layer rather than hard-coding an environment-specific hostname in the repository.

## API documentation

The OpenAPI document is available at [`docs/openapi.yaml`](docs/openapi.yaml). It describes the management API, Agent API, authentication, alert workflow, rule deployment, IOC, baseline, and forensics endpoints.

## License

Add the project license before publishing the repository. Until a license is added, all rights remain with the copyright holder.

## Disclaimer

HostGuard is a security monitoring tool. Validate rules in a disposable environment, review allowlists through the approval workflow, protect all credentials and certificates, and adapt retention and deployment settings to your organization’s requirements.
