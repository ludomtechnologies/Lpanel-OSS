# AGENTS.md — instructions for coding agents

This repo is **Lpanel**, a self-hosted web hosting control panel (similar in scope to HestiaCP / aaPanel / CyberPanel) with an admin panel, a client panel and a public landing page for hosting plans.
Read `PLAN.md` before starting any task. Work on **one task ID at a time** (e.g. `T2.3`) and tick its checkbox in `PLAN.md` when done.

## Architecture (do not change without an explicit instruction)

```
Admin Domain   (admin.example.com) ─┐
Client Domain  (panel.example.com) ─┤
Landing Domain (example.com)       ─┼─HTTPS─> nginx ──/api/──> api (Python/FastAPI, user "lpanel", /run/lpanel-api/proxy.sock)
Mail Host      (mail.example.com)  ─┘                             │  JSON-lines over Unix socket
                                                                  ▼
                                                agent (Rust, root) /run/lpanel/agent.sock
                                                                  │  argv-only commands, atomic file writes
                                                                  ▼
                                        useradd, nginx, php-fpm, mariadb, ACME, systemctl

api ──mutual TLS :7443 (private or public IP, heartbeat every 15 s)──> lpanel-node (Rust, root) on each Node app server
panel nginx ──TLS :8088 (via-panel ingress)──> node nginx ──> client Node.js apps (systemd units, 127.0.0.1:<port>)
```

- `agent/` — Rust **Cargo workspace**: `crates/proto` (shared JSON envelope, op types, validation), `crates/agent` → binary `lpanel-agent` (panel server), `crates/node` → binary `lpanel-node` (Node app servers; see `docs/NODES.md`). `lpanel-agent`: The **only** long-running component that runs as root. It runs a fixed allowlist of operations, validates every input, and renders all config files for **hosted customer sites** from its own embedded templates. It accepts customer file contents only for the confined file manager in rule 3. It never accepts shell fragments or caller-supplied configuration files.
- `api/` — Python 3.12, FastAPI, SQLAlchemy 2, Alembic. Python package and distribution name: **`lpanel`**. Runs unprivileged as user `lpanel`. Its SQLite DB is the **source of truth** for panel state. It also provides the `lpanel` CLI (Typer) as a console script.
- `web/` — Vue 3 + Vite + TypeScript + Pinia. **Three apps** from one project:
  - `web/src/admin/` → `web/dist/admin/`: admin SPA, served at the Admin Panel Domain (`LPANEL_ADMIN_DOMAIN`), starting at `/` with its own login.
  - `web/src/panel/` → `web/dist/panel/`: client SPA, served at the Client Panel Domain (`LPANEL_PANEL_DOMAIN`), starting at `/` with its own login.
  - `web/src/landing/` → `web/dist/landing/`: served at the Landing Page Domain. It shows plans and packages (from `/api/public/*`) and handles signup.
- `install.sh`, `scripts/`, `packaging/`, `.github/workflows/release.yml` — **installer, auto-updater and release pipeline. These already exist.** See "Installer contract" before changing anything they depend on.
- `docs/LICENSING.md` — **SaaS licensing** (account portal contract, license token, panel states), mirrored verbatim in `Lpanel-Account/docs/CONTRACT.md`. Keep both documents and both copies of `docs/contract-fixtures/` identical. T12.3 and account T2.4 test those shared request/response fixtures. The account portal itself lives in the separate private repo `Lpanel-Account`.
- `docs/LOAD-BALANCING.md` — **load balancing** of PHP sites and Node.js apps across web/app/lb servers.
- `docs/NODES.md` — **design of additional servers** (app, web, lb) (topologies, join flow, security, heartbeat, node API, app hosting). Read it before any M10/M11 task.
- `tests/e2e/` — full-system tests that need a real Debian/Ubuntu VM with systemd (not run in the Codex sandbox).

## Installer contract (the installer and updater depend on these; do not break them)

The release pipeline (`scripts/build-release.sh`) and `scripts/lpanel-activate` call into the components below. A task that changes any of these must update those scripts in the same change.

| Requirement | Detail |
|---|---|
| Agent binaries | `cd agent && cargo build --release --locked --workspace --target <x86_64/aarch64>-unknown-linux-musl` produces **`lpanel-agent`** and **`lpanel-node`**. Commit `Cargo.lock`. Use rustls, not OpenSSL, so musl builds stay static. |
| Agent config | Reads env `LPANEL_AGENT_SOCKET` (default `/run/lpanel/agent.sock`) and `LPANEL_ALLOWED_USER` (default `lpanel`). It creates the socket as `root:lpanel` 0660. `/run/lpanel` is created by systemd. |
| Python package | `api/pyproject.toml` has `name = "lpanel"` and a console script `lpanel = "lpanel.cli:app"`. `uv.lock` is committed, and `uv export --frozen --no-dev` works. |
| `lpanel serve` | Starts the installed API on `LPANEL_API_PROXY_SOCKET` (default service path `/run/lpanel-api/proxy.sock`). Without a proxy socket, development uses `LPANEL_API_LISTEN`. |
| `lpanel db migrate` | Runs Alembic migrations to head. Must be idempotent and create the DB if it is missing. |
| `lpanel db current` / `lpanel db heads` | Print the DB's current revision, and the code's head revision, as a single line. Used for rollback safety checks. |
| `lpanel admin create --username U [--email E] --password-stdin` | Creates an admin and reads the password from stdin. Exits non-zero if the user exists. |
| `lpanel-node serve` | Reads `LPANEL_NODE_LISTEN` (`<ip>:7443`, mTLS), `LPANEL_NODE_HEALTH_LISTEN` (`127.0.0.1:743`, plain HTTP, `GET /health` → `{"status":"ok","version":"<VERSION>"}` with VERSION read from `/opt/lpanel/current/VERSION`), `LPANEL_NODE_PKI` (`node.key`, `node.pem`, `ca.pem`), `LPANEL_NODE_PROXY_PORT`, `LPANEL_NODE_INGRESS` (`via-panel`/`direct`), `LPANEL_NODE_APPS_DIR`, `LPANEL_NODE_RUNTIMES_DIR`, `LPANEL_NODE_ID`. Client certs must chain to `ca.pem` and have CN `lpanel-panel`. |
| Node join API | `POST /api/nodes/join` and `GET /api/nodes/join/status`, with exactly the request/response fields in `docs/NODES.md`. `install.sh --role node` depends on them. |
| Join token | `LPN1.<base64url(sha256(DER of /etc/lpanel/pki/ca.pem))>.<base64url secret ≥ 32 chars>`. Single use, 1 h expiry, only the secret's hash is stored. |
| Panel PKI | The installer creates `/etc/lpanel/pki/ca.pem` (0644), `ca.key` (root 0600), `panel-client.pem` and `panel-client.key` (root:lpanel 0640). The API never reads `ca.key`. CSRs are signed by agent op `pki.sign_node_csr` (validate: EC P-256 or Ed25519 key, CN `lpanel-node-<name>`, no CA extension, 2-year validity, `extendedKeyUsage=serverAuth`). |
| Licensing | The installer stores the canonical key in `secrets.env` (`LPANEL_LICENSE_KEY`), the token in `LPANEL_LICENSE_TOKEN_FILE` (`/etc/lpanel/license.token`, root:lpanel 0640), plus `LPANEL_ACCOUNT_URL` and `LPANEL_SERVER_FINGERPRINT` in `lpanel.conf`. The API writes `/var/lib/lpanel/license-status.json` with `.state` ∈ {active, grace, restricted} for display. `lpanel-update` independently verifies the token and reads the privileged checker's refusal from `/etc/lpanel/license-status.json`. Tokens have protected JWS headers `alg: EdDSA` and `kid`; verification keys are committed and shipped as `packaging/license-keys/<kid>.pem`. Trust only keys in the installed release; reject missing/unknown/unsafe `kid`, and never fetch keys from the network. The key format, canonical normalization and Luhn mod-32 checksum must match `install.sh`, the account reference and shared fixtures. |
| Web stack | `LPANEL_WEB_STACK` is `fpm` (nginx + PHP-FPM) or `ols` (OpenLiteSpeed behind nginx). With `ols`, OpenLiteSpeed listens only on 127.0.0.1:8081 and WebAdmin only on 127.0.0.1:7080. Port **8088 is reserved** for Lpanel's node proxy. Panel tools (phpMyAdmin, Roundcube) always run on PHP-FPM. |
| Server types | Nodes have `LPANEL_NODE_TYPES` (space-separated subset of `app web lb`). Firewall lists: `LPANEL_PANEL_SOURCE_IPS` (agent port) and `LPANEL_PROXY_SOURCE_IPS` (proxy port: panel plus load balancers). The join request sends `types`, and the response returns `web_stack` and `proxy_source_ips`. |
| Third-party tools | Live in `/opt/lpanel/tools/<name>/<version>` with a `current` symlink (phpMyAdmin, Roundcube, WP-CLI, Composer). Every download is verified against the vendor's published checksum or signature before use. |
| Roles | `LPANEL_ROLE` is `panel` or `node` in `lpanel.conf`. Panel also has `LPANEL_PRIVATE_IPS` (space-separated) plus `LPANEL_PUBLIC_IP`, which together are returned as `panel_source_ips` on join. |
| Node firewall | Owned by `scripts/lpanel-node-firewall` (nftables table `inet lpanel_node`). `lpanel-node` must not write firewall rules. When the panel's IPs change, the panel sends `node.set_panel_ips`, the node agent rewrites `LPANEL_PANEL_SOURCE_IPS` in `lpanel.conf` and runs `systemctl reload lpanel-node-firewall`. |
| CLI as root | When the `lpanel` CLI runs as root, it must do all DB access as the `lpanel` user (re-exec itself via `runuser -u lpanel` or drop privileges first), so SQLite and WAL files stay owned by `lpanel`. Agent calls work either way. |
| `lpanel doctor` | Human-readable health report. Exits non-zero if something is broken. |
| `GET /api/health` | Unauthenticated, returns `{"status":"ok","version":"<VERSION>"}`. The version must be the **exact** contents of the release's `VERSION` file, read from `Path(sys.prefix).parent / "VERSION"` (the venv lives inside the release dir). Fall back to `"dev"` when that file is missing. Don't use the wheel's metadata version, because PEP 440 normalizes `1.5.0-beta.1` to `1.5.0b1` and the post-update health check would fail. |
| Config | All settings come from env (`/etc/lpanel/lpanel.conf` and `/etc/lpanel/secrets.env` via systemd `EnvironmentFile`). Use pydantic-settings with the `LPANEL_` prefix. Keys already in use: `LPANEL_ADMIN_DOMAIN`, `LPANEL_PANEL_DOMAIN`, `LPANEL_MAIL_HOST`, `LPANEL_LANDING_DOMAIN`, `LPANEL_ADMIN_EMAIL`, `LPANEL_PUBLIC_IP`, `LPANEL_DB_URL`, `LPANEL_AGENT_SOCKET`, `LPANEL_API_LISTEN`, `LPANEL_SMTP_HOST`, `LPANEL_SMTP_PORT`, `LPANEL_SMTP_FROM`, `LPANEL_SECRET_KEY`, `LPANEL_REPO`, `LPANEL_UPDATE_CHANNEL`, `LPANEL_AUTO_UPDATE`. Author installs also use `LPANEL_ACCOUNT_PORTAL_DOMAIN` (empty otherwise), `LPANEL_ACCOUNT_PORTAL_UPSTREAM_API` (default `unix:/run/lpanel-account/api.sock`) and `LPANEL_ACCOUNT_PORTAL_UPSTREAM_WEB` (default `unix:/run/lpanel-account/web.sock`) in `lpanel.conf`. |
| Update status | `/var/lib/lpanel/update-status.json` (written by `lpanel-update`) is shown read-only in the admin panel. |
| Web build | `cd web && npm ci && npm run build` produces `dist/admin/index.html`, `dist/panel/index.html` (clients) and `dist/landing/index.html`. The admin SPA is served at `LPANEL_ADMIN_DOMAIN`, the client SPA at `LPANEL_PANEL_DOMAIN`, and the landing SPA at `LPANEL_LANDING_DOMAIN`. The SPAs use history-mode routing (nginx falls back to `index.html`). |
| Admin API and sessions | The API must reject `/api/admin/*` unless `Host == LPANEL_ADMIN_DOMAIN`, in addition to requiring role `admin`; nginx filtering alone is insufficient. Admin login is allowed only on `LPANEL_ADMIN_DOMAIN`, client login only on `LPANEL_PANEL_DOMAIN`. Session cookies are host-only per domain (omit the `Domain` attribute), with `HttpOnly; Secure; SameSite=Lax`. |
| Public API | The landing page may only call `/api/public/*`. nginx only proxies that prefix on the Landing Domain. |
| System vhosts | `scripts/lpanel-system` owns `/etc/nginx/conf.d/lpanel-00-default.conf`, `lpanel-admin.conf` (Admin Panel Domain), `lpanel-panel.conf` (Client Panel Domain), `lpanel-landing.conf`, `lpanel-mail.conf` and, on author installs, `lpanel-account.conf` (Account Portal Domain). The agent must never write `/etc/nginx/conf.d/lpanel-*.conf`. Hosted sites go in `/etc/nginx/lpanel/sites/`. |
| Cloudflare | `lpanel-system` owns global `/etc/nginx/conf.d/lpanel-00-realip.conf`, trusting only validated Cloudflare IPv4/IPv6 CIDRs cached at `/var/lib/lpanel/cloudflare-ips.txt`. `lpanel-cloudflare-ips.timer` refreshes daily; failed downloads retain the cache and nginx reloads only after `nginx -t` succeeds. Installer `--cloudflare-token` / `LPANEL_CLOUDFLARE_TOKEN` stores root-only `/etc/lpanel/cloudflare.ini` (0600) for Certbot DNS-01 on proxied system domains. Manual system certificates may live at `/etc/lpanel/ssl/system/<domain>/{fullchain,privkey}.pem`. See `docs/CLOUDFLARE.md`. |
| Systemd units | Live in `packaging/systemd/panel/` and `packaging/systemd/node/`. `lpanel-activate` installs the set matching `LPANEL_ROLE` on every update and enables every `.timer` in it. Client app units (`lpanel-app-*.service`) are written by `lpanel-node` into `/etc/systemd/system/` and are never part of a release. |

## Commands — run these before finishing a task

Agent (Rust):
```
cd agent && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```
API (Python):
```
cd api && uv sync && uv run ruff check . && uv run ruff format --check . && uv run mypy lpanel && uv run pytest
```
Web:
```
cd web && npm ci && npm run lint && npm run typecheck && npm test
```
Installer scripts (if touched):
```
for f in install.sh scripts/*; do bash -n "$f"; done && shellcheck -S warning install.sh scripts/*
```
All of these must pass. If a command cannot run in your environment, say so in your summary. Don't silently skip it.

## Testing without root

The sandbox has no root and no systemd. The agent is designed for this:
- All filesystem access goes through `FsRoot`. In tests, `LPANEL_ROOT=/tmp/<tmpdir>` makes `/etc/nginx/...` resolve to `<tmpdir>/etc/nginx/...`.
- All external commands go through the `CommandRunner` trait. Tests use `FakeRunner`, which records argv and returns scripted output.
- Never download, extract, install or run nginx, PHP(-FPM), MariaDB/MySQL or other service binaries on the development server (not even from a .deb unpacked in /tmp). Test against the fake CommandRunner/installer stubs; real-service behaviour is covered by the E2E VM tests.
- Template output is checked with `insta` snapshot tests. Review the snapshot diffs. Don't blindly accept them.
- mTLS tests generate a throwaway CA, panel client cert and node cert in a temp dir (`rcgen`). Never commit keys.
- `lpanel-node` uses the same `FsRoot` / `CommandRunner` seams, so app create/build/deploy is testable without root, systemd or the network. Fake the Node.js download with a local tarball and SHASUMS file.
- The API's tests use `FakeAgent` (an in-process Unix-socket server) and never need the real agent. Email tests use a fake SMTP sink.

## Security rules (non-negotiable)

1. Never use a shell: no `sh -c`, no `shell=True`, no string-built commands. Always pass argv arrays.
2. Every agent op validates its params with the functions in `agent/crates/proto/src/validate.rs`. Add a validator before adding an op that needs one.
3. The agent derives filesystem paths from validated identifiers (username, domain). Only `files.manage` and `files.upload` may accept account-relative file and destination selectors from the API. The agent derives and opens the account home itself, validates each selector component, and resolves selectors beneath that directory by descriptor without following symlinks or crossing mounts. File operations run as the account UID/GID in a confined worker. All other operations must derive their paths without API-supplied paths.
4. Never put secrets in argv (they show up in `ps`). Pass them on stdin, or use a client library (e.g. `mysql_async` for MariaDB).
5. Config changes are transactional: back up the old file, write the new one atomically (temp file, fsync, rename), run the validator (`nginx -t`, `php-fpm<ver> -t`), reload, and restore the backup on any failure.
6. The agent socket checks peer credentials (`SO_PEERCRED`). Only uid 0 and the `lpanel` uid are accepted.
7. API: argon2id password hashes. Session cookies are `HttpOnly; Secure; SameSite=Lax` and host-only per domain (no `Domain` attribute). Admin login is only on `LPANEL_ADMIN_DOMAIN`, client login only on `LPANEL_PANEL_DOMAIN`. Every state-changing request needs a CSRF token. Login and signup are rate-limited.
8. Authorization: every admin route requires role `admin`, and the API itself rejects `/api/admin/*` unless `Host == LPANEL_ADMIN_DOMAIN`. Every client route filters by the logged-in client's own accounts. Write tests for the admin Host check and showing client A cannot read or change client B's resources.
9. Every state-changing API action writes an `audit_log` row.
10. Panel ↔ node traffic is mutual TLS only. The panel verifies the node certificate by its **pinned fingerprint** (stored at join), not by hostname. The node accepts only panel-CA client certs with CN `lpanel-panel`. No plain-HTTP fallback, ever.
11. Client apps never run as root, and never as the `lpanel-node` agent's user. Each app gets its own systemd unit with resource limits from the plan. Builds run in a limited `systemd-run` scope as the app's user.
12. Licensing never stops, suspends or deletes clients' sites, apps, databases or mail. A restricted license only blocks *creating* things, signups and panel updates. Follow `docs/LICENSING.md`: subscription `exp = min(iat + token_lifetime_days, exp_sub + grace_days)`, lifetime `exp = iat + token_lifetime_days`, day settings converted to seconds and `token_lifetime_days` capped at 30 in portal settings. Rotation is generate → release old + new public keys → confirm panel versions in refresh stats → switch signer → remove old key in a later release. Normalize keys in this order: trim, remove all whitespace/dashes, uppercase, strip optional `LPK`, map O→0/I→1/L→1, validate 20 Crockford symbols/checksum, format `LPK-XXXXX-XXXXX-XXXXX-XXXXX`; portal HMACs use this form. Checksum property tests assert every single-symbol error and every distinct adjacent swap except 0↔Z (including that undetected exception), after normalization. Panel requests have no session/CSRF; portal rate limits are PostgreSQL-backed 10/min per IP and 30/hour per key, with no equal-response-time requirement for 404 versus 409. All error bodies use `code` and `message`; until the portal signer exists, all license endpoints return 503 `not_configured`.
13. Quick-app recipes and builds run as the site or app user with resource limits, never as root. Anything downloaded is checksum- or signature-verified first.
14. `/api/public/*` is read-only except signup, and never returns internal IDs of other customers, server IPs or prices that aren't published.
15. Don't add a dependency unless the task needs it. Name any new dependency, and why, in your summary.

### Hosted app ports and builds

Port-mode hosted apps use a per-app network namespace and restrict fixed binds to the allocated IPv4 TCP port. nginx and the agent probe through a root-owned Unix listener. Before launching user code, the unprivileged launcher checks that the network namespace differs from the inherited listener's namespace and that the outbound interface exists. Keep hosted app TCP ingress off the host namespace.

Port-mode egress uses a privileged guest-only setup followed by an account-UID relay and `slirp4netns` in a separate service under the app's resource-limited slice. Keep namespace creation and re-entry out of app code, and require network service readiness before app startup. The guest TAP allows replies to outbound flows. The helper has no inbound forwarding or general host-loopback mapping. The loopback allowlist is TCP 587 and 3306 and TCP/UDP 53 at the host's configured loopback resolvers. SMTP on TCP 587 requires mailbox authentication and uses per-account relay limits. Panel and agent filesystem sockets retain their access checks. Routable services have the same exposure as for an ordinary tenant shell.

Build jobs use the account UID and slice with network access, resource and time limits, and bounded output. Keep configured app environment values out of build processes and progress. See `docs/HOSTED-APPS.md`.

## Conventions

- Rust: edition 2024, `tokio`, `serde` with `#[serde(deny_unknown_fields)]` on all protocol types, `thiserror` for errors, `tracing` for logs. No `unwrap()` outside tests.
- Python: full type hints, mypy strict on `lpanel/`, Pydantic v2 schemas, routers in `lpanel/routers/` (`admin/`, `client/`, `public/`), business logic in `lpanel/services/` (routers stay thin).
- Web: `<script setup lang="ts">`, API types generated from the FastAPI OpenAPI schema (`npm run gen:api`). Don't hand-write API types.
- Agent ops are named `noun.verb` (`site.create`, `db.delete`). The API service function for an op has the matching name.
- Keep each change scoped to its task. If you notice a needed change outside the task, list it under "Follow-ups" in your summary instead of doing it.

## Review policy

- Blocking (VERDICT: FAIL) means a security-rule failure or a P1/P2 bug in code added or changed by the task under review.
- Issues in other components or the other repo, deployment or operations hardening outside the task, missing functionality owned by a later task in PLAN.md, and pre-existing problems the diff does not touch are not blocking. List them under "Follow-ups (not blocking)" in the review and append them to "## Follow-ups" at the end of PLAN.md with the task ID.
- Do not re-raise an item already listed in PLAN.md Follow-ups unless the diff makes it worse.

## Task summary format

When you finish a task, reply with:
1. Task ID and what changed (files touched)
2. Commands run and their results
3. Security-relevant decisions
4. Follow-ups / open questions

### Review threat model (rule 5 and P-levels)
- Rule 5 fails only when a transaction lacks backup, validation, verified apply, or rollback for a
  change Lpanel itself makes, or when a Lpanel-caused failure can leave live config uncommitted.
- Races that require a concurrent actor outside Lpanel during a transaction (an admin editing
  /etc files or Unix databases, a daemon restarted by something else, a package removed mid-run)
  are P3 follow-ups, not blocking — unless they let a tenant gain access or affect another tenant.
- Anything a TENANT can trigger stays blocking at its normal level.
- For hosted apps, treat cross-account ingress, a relay to an unlisted loopback service, and launching port-mode app code before the outbound helper is ready as isolation failures.
