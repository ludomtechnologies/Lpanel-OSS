# PLAN.md — Lpanel build plan

Give Codex one task at a time, using this prompt:

> Implement task **T#.#** from `PLAN.md`. Follow `AGENTS.md` (especially the installer contract). Only change what this task needs, make all checks pass, then tick the checkbox and give the task summary.

Tasks are ordered so that each one builds on the last. Tasks in different milestones marked *(parallel OK)* can run at the same time in separate branches.

## Roadmap and execution order

Milestone numbers are IDs, not order. Work through them in this order:

| Release | Milestones (in order) | Theme |
|---|---|---|
| **v1** | M0 → M1 → M2 → M3 → M4 → M5 → M6 → **M12** → M7 → M8 → **M13** → **M14** → M9 | Core panel, **licensing**, phpMyAdmin, quick app installer (WordPress/Laravel/Joomla) |
| **v1.1** | M10 → **M15** | Additional servers (link, heartbeat) and **OpenLiteSpeed** |
| **v1.2** | M11 → **M16** | Node.js apps and **load balancing** (PHP sites and Node.js apps) |
| **v1.3** | **M17** | Mail hosting and **customized Roundcube** webmail |

The **account portal** (`account.sampleLpanel.com`, where admins get license keys and the author manages subscriptions) is a separate private repo, **Lpanel-Account**, with its own `AGENTS.md`/`PLAN.md`. Its v1 must be live before Lpanel v1 ships, because the installer needs it to activate a key.

**Already done (by hand, not Codex):** `install.sh` (panel role with **license activation** and **nginx+PHP-FPM / OpenLiteSpeed** choice; additional-server role with types **app / web / lb**; panel node-CA creation), `scripts/lpanel-update` (nodes follow the panel's version; no panel updates while the license is restricted), `scripts/lpanel-activate` (role-aware), `scripts/lpanel-system`, `scripts/lpanel-node-firewall`, `scripts/build-release.sh`, `packaging/systemd/{panel,node}/*`, `docs/NODES.md`, `docs/LOAD-BALANCING.md`, `docs/LICENSING.md`, `.github/workflows/release.yml`, `.github/workflows/scripts.yml`, `docs/RELEASING.md`. Codex must keep them working. If a task needs them changed, change them in the same task.

---

## Scope of v1 (MVP)

- **Target OS:** Debian 12/13 and Ubuntu 24.04/26.04 LTS, x86_64 and arm64. Use the distro's default PHP version.
- **Four system domains (asked by the installer):**
  - **Admin Panel Domain** (`admin.example.com`): admin SPA at `/`, configured by `LPANEL_ADMIN_DOMAIN`.
  - **Client Panel Domain** (`panel.example.com`): client SPA at `/`, configured by `LPANEL_PANEL_DOMAIN`.
  - **Mail Server Host** (`mail.example.com`): local Postfix, **send-only** in v1, used for panel email (verification, password reset, order notices).
  - **Landing Page Domain** (`example.com`): public site listing plans and packages, with signup.

  Author installs (`--with-account-portal`) also ask for a distinct **Account Portal Domain** (`account.example.com`); see `docs/LICENSING.md` → "Author server".

- **Stack managed for customers:** nginx, PHP-FPM (one pool per hosting account), MariaDB, Let's Encrypt (HTTP-01). OpenLiteSpeed as an install-time alternative arrives in v1.1 (M15). The installer already installs it and records `LPANEL_WEB_STACK=ols`.
- **Licensing (SaaS):** every panel server activates a license key (one key per server, same key on renewal, monthly/yearly/lifetime, free for now) against the author's account portal. See `docs/LICENSING.md` and M12.
- **Tools in v1:** phpMyAdmin with single sign-on from the panel (M13), and the quick app installer for WordPress, Laravel and Joomla (M14).
- **Users:** admins and clients. Clients sign up on the landing page, order a plan, and an admin approves the order, which provisions the hosting account.
- **Updates:** GitHub releases with automatic updates and rollback (already built, see `docs/RELEASING.md`).
- **After v1:** **v1.1 Node app servers** (M10: link VMs over a private or public IP, mutual TLS, heartbeat monitoring) and **v1.2 Node.js apps** (M11: clients upload or git-deploy Next.js, Nuxt, Express and other apps to those servers). The installer side already exists; see `docs/NODES.md`.
- **Out of v1 (see "Later"):** payments and invoices (in Lpanel; the account portal adds its own later), DNS hosting, FTP, file manager, backups, firewall, multi-PHP, resellers, other distros.

## Filesystem layout on a server

| What | Path | Owner / mode |
|---|---|---|
| Releases | `/opt/lpanel/releases/<ver>/`, `/opt/lpanel/current` → active release | root 0755 |
| Panel config | `/etc/lpanel/lpanel.conf`, `/etc/lpanel/secrets.env` | root:lpanel 0640 |
| Hosting account home | `/home/<user>` | `<user>:<user>` 0711 |
| Web root container | `/home/<user>/web` | `<user>:www-data` 0750 |
| Site document root | `/home/<user>/web/<domain>/public_html` | `<user>:<user>` 0755 |
| nginx **hosted site** configs (agent) | `/etc/nginx/lpanel/sites/<domain>.conf` | root 0644 (included by `conf.d/lpanel-sites.conf`) |
| nginx **system** vhosts (`lpanel-system`, not the agent) | `/etc/nginx/conf.d/lpanel-*.conf` | root 0644 |
| PHP-FPM pools | `/etc/php/<ver>/fpm/pool.d/lp-<user>.conf` | root 0644 |
| PHP-FPM socket | `/run/php/lp-<user>.sock` | listen.owner `www-data` |
| Site logs | `/var/log/nginx/domains/<domain>.{access,error}.log` | root-owned directory, 0700 |
| Hosted site certificates (agent) | `/etc/lpanel/ssl/<domain>/{fullchain,privkey}.pem` | root 0600 key |
| System domain certificates | `/etc/letsencrypt/live/<domain>/` (certbot via `lpanel-system ssl`) | root |
| ACME webroot (shared) | `/var/lib/lpanel-acme/.well-known/acme-challenge/` | root 0755 |
| Panel DB | `/var/lib/lpanel/panel.db` | `lpanel` 0600 |
| DB backups and rollback marker | `/var/lib/lpanel-agent/update-backups/` | root 0700 directory, 0600 files |
| Update status | `/var/lib/lpanel/update-status.json` | root 0644 |
| Agent socket | `/run/lpanel/agent.sock` | `root:lpanel` 0660 |
| Agent config backups | `/var/lib/lpanel-agent/config-backups/<timestamp>/...` | root 0700 |

## Agent protocol (v1)

JSON-lines over the Unix socket. One request per line, one response per line.

```json
{"id":"7f3a","op":"site.create","params":{"user":"alice","domain":"example.com","aliases":["www.example.com"],"php":"8.3"}}
{"id":"7f3a","ok":true,"result":{"docroot":"/home/alice/web/example.com/public_html"}}
{"id":"7f3a","ok":false,"error":{"code":"validation","message":"domain: invalid label 'ex_ample'"}}
```

Error codes: `validation`, `not_found`, `conflict`, `config_test_failed`, `command_failed`, `internal`.
`account.delete` also returns `account_delete_refused` for a confirmed preflight conflict on a ready account with no pending cleanup.

## Validation rules (`agent/crates/proto/src/validate.rs`)

- **username:** `^[a-z][a-z0-9]{2,31}$`. Not a reserved or system name (root, admin, www-data, nginx, mysql, lpanel, postfix, anything already in `/etc/passwd` with uid < 1000).
- **domain:** lowercase, IDNA → punycode, total length ≤ 253, each label 1–63 characters `[a-z0-9-]` with no leading/trailing `-`, at least 2 labels. No IP addresses. System domains and their subdomains are reserved (read from `LPANEL_ADMIN_DOMAIN`, `LPANEL_PANEL_DOMAIN`, `LPANEL_MAIL_HOST`, `LPANEL_LANDING_DOMAIN`, plus `LPANEL_ACCOUNT_PORTAL_DOMAIN` when configured).
- **php version:** must be one of the versions found installed under `/etc/php/*/fpm`.
- **db name / db user:** `^<user>_[a-z0-9]{1,16}$` (always prefixed with the account name), ≤ 64 characters.
- **password (db):** 16–128 characters, printable ASCII, no quotes or backslashes.

## Panel data model (`api`)

`users`(id, email unique, password_hash, role[admin|client], name, email_verified_at?, totp_secret?, status[active|disabled], created_at) ·
`sessions`(id, user_id, token_hash, csrf_token, ip, user_agent, expires_at) ·
`email_tokens`(id, user_id, kind[verify|reset], token_hash, expires_at, used_at?) ·
`plans`(id, slug unique, name, description, price_cents, currency, period[monthly|yearly], disk_mb, bandwidth_gb, max_sites, max_databases, features JSON, is_public, sort_order, created_at) ·
`orders`(id, user_id, plan_id, primary_domain, status[pending|approved|rejected|provisioned|failed], admin_note, created_at, decided_at) ·
`accounts`(id, owner_user_id, plan_id, username, status[active|suspended], deletion_pending, created_at) ·
`sites`(id, account_id, domain, aliases JSON, php_version, ssl_enabled, created_at) ·
`databases`(id, account_id, name, db_user, created_at) ·
`certificates`(id, site_id, expires_at, last_error?) ·
`jobs`(id, kind, params JSON, status[queued|running|ok|failed], result JSON, error, created_at, finished_at) ·
`outbox_emails`(id, to, template, context JSON, status, attempts, last_error, created_at, sent_at) ·
`audit_log`(id, user_id, action, target, details JSON, ip, created_at)

Added in M10/M11 (Node app servers and apps):
`nodes`(id, name unique, hostname, status[pending|online|degraded|offline|disabled], network[private|public], address, port, proxy_port, ingress[via_panel|direct], public_ip, private_ips JSON, cert_fingerprint, cert_expires_at, version, os, arch, cpus, memory_mb, last_heartbeat_at, last_latency_ms, last_error, metrics JSON, created_at) ·
`node_join_tokens`(id, secret_hash, install_secret_hash, created_by, expires_at, used_at?, node_id?) ·
`node_heartbeats`(id, node_id, at, latency_ms, ok, metrics JSON). Keep 24 h raw, then 7 days of 5-min averages ·
`apps`(id, account_id, node_id, name, framework[next|nuxt|remix|sveltekit|astro|node|static], node_version, package_manager, build_cmd?, start_cmd?, health_path, ports JSON (blue/green), status, current_deployment_id, created_at) ·
`app_env`(id, app_id, key, value_encrypted) ·
`app_deployments`(id, app_id, source[upload|git], git_url?, git_ref?, commit?, artifact_size, status[queued|building|starting|live|failed|superseded|rolled_back], log_path, started_at, finished_at) ·
`app_domains`(id, app_id, domain unique, ssl_status) ·
Added in M12–M17:
`settings`(key, value JSON). Includes `signups_open` (default false; the landing page shows "Coming soon" until the admin opens it), brand name and logo, and webmail branding ·
`app_installs`(id, site_id, app[wordpress|laravel|joomla], version, path, db_id, admin_user, status[installing|ok|failed], log, created_at, updated_at) ·
`pools`(id, name, kind[web|app], algorithm[round_robin|least_conn|ip_hash], lb_node_ids JSON (empty = main server), created_at) ·
`pool_members`(id, pool_id, node_id NULL = main server, weight, state[active|draining|disabled]) ·
`site_lb`(site_id, pool_id, write_routing preset[wordpress|joomla|laravel|custom], custom_paths JSON, shared_storage bool) ·
`app_instances`(id, app_id, node_id, port, state) ·
`mailboxes`, `mail_domains`, `mail_aliases` (M17)

`plans` gains: max_apps, app_memory_mb, app_cpu_percent, build_minutes, upload_mb, node_ids JSON (allowed nodes, empty = all)

## API layout

| Prefix | Who | Served on |
|---|---|---|
| `/api/health` | anyone | Admin and Client Panel Domains and the local API Unix socket |
| `/api/auth/*` | anyone (login, logout, password reset, email verify); admin login only on the Admin Panel Domain, client login only on the Client Panel Domain | Admin and Client Panel Domains, with host-only session cookies per domain |
| `/api/admin/*` | role `admin`; API also requires `Host == LPANEL_ADMIN_DOMAIN` | Admin Panel Domain only |
| `/api/client/*` | role `client`, always scoped to the caller's own accounts | Client Panel Domain |
| `/api/public/*` | anyone: plans list, plan detail, signup, site settings (name, logo) | Landing Domain (and Admin and Client Panel Domains) |

---

## M0 — Repo skeleton

- [x] **T0.1 Monorepo scaffold and CI**
  Create `agent/` as a Cargo workspace with `crates/proto` (lib), `crates/agent` (binary `lpanel-agent`) and `crates/node` (binary `lpanel-node`, hello-world `serve` plus `/health` on `LPANEL_NODE_HEALTH_LISTEN`), `api/` (uv project, distribution `lpanel`, console script `lpanel`), `web/` (Vite Vue TS with **three** build entries, `admin`, `panel` for clients and `landing`, so that `npm run build` writes `dist/admin/`, `dist/panel/` and `dist/landing/`), `tests/e2e/`. Add `.github/workflows/ci.yml` running the agent/API/web command blocks from AGENTS.md on push and PR, plus `.editorconfig`. Keep the existing installer files, README and workflows.
  *Done when:* CI is green on hello-world versions of each component, `GET /api/health` returns the release version as described in the installer contract, and `scripts/build-release.sh 0.0.1 amd64` produces a tarball locally (if the toolchains are available).

- [x] **T0.2 CI on fresh unprivileged runners**
  Verify the agent, API and installer suites on a clean Ubuntu 24.04 checkout as an unprivileged user. Keep privileged filesystem coverage in the agent workflow and verify the full suite as root.

## M1 — Agent foundation

- [x] **T1.1 Socket server and protocol**
  tokio Unix-socket server with a configurable path (`LPANEL_AGENT_SOCKET`, default `/run/lpanel/agent.sock`), socket chowned `root:<LPANEL_ALLOWED_USER group>` 0660. Request and response types use serde `deny_unknown_fields`. Add an op dispatch table, a 1 MiB max line length, a per-request timeout, and peer-credential checks (allow uid 0 plus the uid of `LPANEL_ALLOWED_USER`). Implement `system.ping`.
  *Done when:* an integration test connects, pings, and gets a response. Malformed JSON, unknown ops, unknown fields and oversized lines each return the right error code.

- [x] **T1.2 Validation module**
  Implement every rule in "Validation rules" with exhaustive unit tests, including unicode/IDNA cases, path traversal attempts (`../`), NUL bytes, over-long input, and the system-domain exclusion.

- [x] **T1.3 FsRoot, CommandRunner, transactional writes**
  `FsRoot` (prefix from `LPANEL_ROOT`) with `write_atomic(path, bytes, mode, owner)`, `backup(path)` and `restore(backup)`. `CommandRunner` trait with a `RealRunner` (argv only, captured stdout and stderr, timeout) and a `FakeRunner` for tests. Add a `ConfigTxn` helper: stage files, run test commands, reload, and roll back everything on failure.
  *Done when:* tests show a failing `nginx -t` restores the previous files byte for byte. Backups are independent byte copies, including mode and owner. Durable 0600 journals under FsRoot-relative `/var/lib/lpanel-agent/transactions/` record validators and service activity before live writes. Startup restores and validates files before socket binding. File or validation failures, failure to stop a unit the transaction may have started, and replayable journals that cannot be durably removed block further config writes. Startup reloads currently running services, falling back to restart if reload fails; stopped services recorded active use `systemctl reload-or-restart`, and stopped services recorded inactive stay stopped. Live rollback stops previously inactive services if an attempted command could have started them. Only older journals without activity snapshots use enabled-state fallback. Service recovery failures are logged and exposed through `system.info` → `health.recovery_errors` during both startup and runtime recovery. Commit durably removes the active journal after persisting a guard. An orphaned guard blocks recovery pending operator inspection. Legacy committed journals are cleaned up without rollback. Check request deadlines before every backup and live write.

- [x] **T1.4 System, service and update ops**
  `system.info` (distro, kernel, uptime, load, memory, disk, installed PHP versions, Lpanel version from `/opt/lpanel/current/VERSION`). `service.status` and `service.restart` use an allowlist (`nginx`, `mariadb`, `postfix`, `php<ver>-fpm`) via `systemctl`. Manual restarts hold the configuration lock while systemd processes the restart, even after the RPC deadline. A retained `<unit>.restart` guard blocks configuration changes and appears in `system.info` after startup. Read-only RPCs stay available while an operator confirms the restart has settled and clears the guard. `update.check` runs `/usr/local/sbin/lpanel-update --check` and returns its exit code. `update.apply` starts the detached `lpanel-update-manual` systemd unit. The updater verifies the signed license before signaling readiness and holds the shared configuration lock through activation and any rollback. Activation keeps DB backups and rollback metadata under root-owned agent state. Status is published by atomic rename, and errors publishing final status are logged separately from the release switch result.

- [x] **T1.5 Node CA signing op**
  `pki.sign_node_csr` accepts `name` and `csr_pem`, validates the CSR as described in the AGENTS.md "Panel PKI" row, and signs it with `/etc/lpanel/pki/ca.key`. It adds SAN `DNS:lpanel-node-<name>` and returns `cert_pem` and `fingerprint` (lowercase hex SHA-256 of the certificate DER). `pki.ca_pin` takes no parameters and returns `pin` (unpadded base64url SHA-256 of the CA certificate DER, used in join tokens).
  *Done when:* tests use a temp CA (`LPANEL_ROOT`). A CSR with a CA extension, malformed extension request, weak Ed25519 key, wrong key type or bad CN is refused.

## M2 — Accounts and sites (agent)

- [x] **T2.1 Account ops**
  `account.create` (useradd with `--shell /usr/sbin/nologin`, home perms from the layout table, `web/` dir created, optional disk quota in MB if quotas are enabled on the filesystem, otherwise recorded only), `account.suspend` and `account.unsuspend` (lock the account and disable its sites), `account.delete` (refuse if sites exist unless `force`; remove the pool and home).
  All four ops take `user`. Create accepts optional `disk_mb` in MiB and returns `quota_enforced`. Delete accepts optional boolean `force`. Hosted vhosts carry `# lpanel-account: <user>` immediately after the managed marker. Account ops also recognize older vhosts with the account marker on the first line. Account suspension keeps the original vhost with the `.off` extension until reactivation.
  Lpanel reserves allocated UIDs and GIDs in root-owned agent state to prevent tenant ID reuse. Deletion refuses mount points at or below the home and removes files through directory descriptors without following symlinks or crossing devices. For removed PHP-FPM pools, deletion uses a verified PHP-FPM restart and checks that the pool socket stops accepting connections before draining account-UID workers and removing the local login. Suspension, reactivation and account deletion use a blocking nginx restart and verify the served generation. For Ready/Suspended accounts, rollback requires restoring a home that existed at deletion preflight before reactivating affected services. Accounts receive no subordinate ID ranges. Allocation excludes active and retired subordinate IDs. Deletion snapshots and removes the login, private group and grants under the Unix account database locks. It durably reserves legacy login-name and numeric-UID ranges before clearing their grants. Deletion rollback merges affected Unix records under the system account database locks and restores the home and configs. Rollback restores only login records and the primary group, and reports omitted supplementary memberships for deliberate administrator repair. It keeps the journal on incomplete rollback and reports recovery errors. When recovery fails at startup, read-only RPCs remain available and the journal blocks configuration writes until recovery succeeds. Successful deletion persists its commit decision before removing the journal. Committed home cleanup bounds descriptor use, checks the request deadline throughout the walk, and resumes in batches on repeated delete calls. A verified Unix-account removal can commit and continue cleanup after a database write reports an error. Account repair or deletion can also resume after interrupted shadow-utils calls or home creation. Reactivation restores the saved pre-suspension expiry. The journal records the staged shadow file identity before publishing the write. Recovery only undoes a shadow expiry write when the journal confirms the current value and file are from that write. Older suspensions without a saved expiry require operator repair.

- [x] **T2.2 Templates**
  Embed templates with `minijinja`: nginx vhost (HTTP, plus HTTPS when a cert exists, ACME location using the shared webroot, PHP-FPM upstream, security headers, per-domain logs) and a PHP-FPM pool (`user`/`group` set to the account, `open_basedir` limited to the home dir and `/tmp`, sensible `pm` limits). Add a suspended-site template. Every rendered file starts with a `managed-by: lpanel` comment using the daemon's syntax (`#` for nginx and `;` for PHP-FPM). Templates accept only validated types (domains, aliases, PHP version, agent-derived paths).
  *Done when:* insta snapshots exist for HTTP only, HTTPS, with aliases, and suspended; a test shows a domain or alias containing `;`, `{`, `}`, quotes, whitespace or a newline is rejected before rendering.

- [x] **T2.3 Site create/delete**
  `site.create` and `site.delete`, each inside one `ConfigTxn` (render, write, `nginx -t`, `php-fpm<ver> -t`, verified apply). `site.create` creates the docroot and a placeholder `index.html` owned by the account; it refuses if the account is not Ready or the domain is used by another site. `site.delete` removes only that site's marker-owned vhost and pool files and leaves the docroot contents in place.
  `site.delete` takes `user` and `domain`. Sites on an account share its pool and PHP version. Only deletion of the last site removes the pool. Creating a site again for the same account and domain reuses the retained docroot.
  Site creation uses the guarded configuration commit after syncing the docroot rename. Failed or interrupted creation rolls back uncommitted configuration and moves a newly published docroot out of the web directory, preserving its contents for inspection. Rollback identifies the published docroot by device, inode and owner, and restores the expected web directory mode. If a tenant replaces the entry during rollback and the displaced entry cannot be returned safely, it is quarantined in private staging and reported while configuration recovery completes. Hosted vhosts reserve names covered by their wildcards, including the apex for a leading-dot name. New conflicting-server-name warnings from `nginx -t` fail site validation and system renders. System-domain reservations apply to new sites and aliases. Existing managed sites remain deletable after a reservation change or PHP-FPM removal.
  nginx transactions verify the generation over a private Unix socket in nginx’s systemd runtime directory. Site creation requires an active nginx and verifies the generation after reload. System vhost renders and Cloudflare refreshes hold the agent configuration lock and verify a fresh generation after applying changes to a running nginx. Site deletion verifies the served generation after reload. Live rollback applies verified reloads to services that received an apply command and falls back to a verified restart if reload fails. Startup recovery also reconciles services for which configuration was written before any apply command. An unconfirmed restart retains the journal and reports a recovery error. A settled inactive or failed nginx unit stays down during offline deletion. Changed pools use a blocking PHP-FPM restart that requires systemd readiness from the main process, then verifies the expected socket state. Rollback applies the same verification to restored pools on a previously active or currently running PHP-FPM service. Shared-pool deletion leaves the pool in place even if PHP-FPM is absent. A last-site delete can remove a marker-owned pool with a missing PHP-FPM binary once its socket stops accepting connections.
  *Done when:* fake-runner tests cover success, `nginx -t` failure (full rollback including the new docroot), reload failure, a duplicate domain, and deleting a site whose files lack the marker (refused).

- [x] **T2.4 Site PHP and aliases**
  `site.set_php` (switch the pool to another installed PHP version; the new pool is written and tested before the old one is removed) and `site.set_aliases` (replace the alias list; aliases may not collide with any other site's domain or aliases). Both inside `ConfigTxn`.
  Both ops take `user` and `domain`. `site.set_php` takes `php` and switches the account's shared pool. It requires a persistently enabled destination service, reloads active PHP-FPM units with re-execution and socket checks, and starts the destination only if inactive. Each participating PHP version has an agent-managed probe pool with a single non-tenant worker and a socket in a root-only directory. The agent checks that the expected master owns the account listener and answers a FastCGI ping through the probe pool. Recovery attempts the destination first and restores the source when its socket is available, even if the destination encountered another error. ConfigTxn waits for pending systemd jobs before reapplying restored configurations. Incomplete service recovery keeps the journal and retries in the background with backoff. `site.set_aliases` takes `aliases` (an empty list clears them). Active vhost changes use a verified nginx reload. Rollback falls back to a verified restart if the restored generation fails to load. The agent parses a disabled candidate with an isolated nginx config before it replaces the `.off` file.
  *Done when:* tests cover failed destination validation, startup and worker readiness, ordered PHP recovery, uninstalled and disabled destinations, repeated switches without service restarts, alias collisions, validation of disabled vhosts, and a failed alias commit with nginx restart during rollback and recovery.

- [x] **T2.5 Suspended sites**
  Wire `account.suspend` / `account.unsuspend` to the account's sites: suspension switches each vhost to the suspended template and stops its pool; unsuspension restores the normal vhost and pool. Same transaction as the account change.
  Unsuspension verifies that the restored pool accepts connections before applying the normal vhosts. Release activation checks the target's suspension-format support before switching releases when a suspension page or saved pool is present.
  *Done when:* tests show all sites of a suspended account serve the suspended template, a failed reload rolls back to the previous vhosts, and unsuspend restores them.

- [x] **T2.6 Rebuild plan**
  `system.rebuild` with `dry_run: true`: validates the full desired state from the API (accounts plus sites) and returns a plan of files to create, change and delete in `/etc/nginx/lpanel/sites/` and the `lp-*` pools. Only marker-owned files can be planned for deletion. It never touches `conf.d/lpanel-*.conf`. No writes.
  Send `accounts` as `{user, suspended}` objects and `sites` as `{user, domain, php, aliases?}` objects. The desired accounts must match ready local accounts and their recorded suspension state. The result contains `create`, `change`, `delete`, and `unmanaged` path arrays. Suspended accounts expect the suspension page, saved vhost, and saved PHP-FPM pool. An unmanaged file at a desired path returns a conflict.
  The planner rejects deletions that would break a retained nginx include and unmanaged live account pools across PHP versions. It recognizes legacy account ownership headers at matching desired vhost paths.
  *Done when:* tests cover a no-op, a changed template, a stale marker-owned file (planned for deletion), an unmarked file in the same directory (left alone and reported), and an invalid desired state (rejected).

- [x] **T2.7a Rebuild input session**
  The desired state for `system.rebuild` must not be limited by the 1 MiB request line (from T2.6 review P2). Add a bounded rebuild session: `system.rebuild_begin` returns a session id, `system.rebuild_append` adds chunks each under the line limit, and `system.rebuild` (dry_run for now) takes the session id and plans from the complete state only. Sessions are root-owned agent state with a size cap, an expiry, and one active session at a time; an incomplete, expired or replaced session plans nothing. The single-request form keeps working for small states.
  Send `{chunks}` with the positive number of chunks to begin and get `{session_id}`. Append `{session_id, index, accounts, sites}` in order starting at index zero. Each reply includes `next_index`. Plan with `{dry_run: true, session_id}` after every declared chunk has been accepted. The root agent holds the session in memory and caps the total compact JSON size of the chunk account and site data at 16 MiB. The session expires five minutes after begin. Beginning another session or restarting the agent invalidates the previous ID.
  Append validates the syntax of account names, domains, aliases, and PHP versions before storing a chunk. The preview validates the complete state against local accounts, system domains, and installed PHP versions.
  The planner indexes local passwd, shadow, and group entries once per rebuild. A socket test previews 40,000 accounts and their sites within the RPC deadline.
  *Done when:* tests cover a desired state larger than 1 MiB (e.g. 5,000 accounts, one site each, four aliases) planned through chunks with the same result as one request, a missing or out-of-order chunk rejected with no plan, expiry, and the size cap.

- [x] **T2.7b Rebuild apply**
  `system.rebuild` without `dry_run` (single request or T2.7a session) applies that plan in one `ConfigTxn`, like Hestia's `v-rebuild`. Any test or reload failure restores every file. An incomplete or expired session applies nothing.
  Rebuild journals have a separate size limit for bulk changes. Snapshot files share one directory created after the journal is durable. Rollback validates and recovers PHP-FPM and nginx independently and retains the journal if either recovery fails. Cleanup of a pool from an uninstalled PHP version requires that version's systemd unit to have no running master or pending job.
  *Done when:* tests cover a successful rebuild, a failure halfway through (all files restored, journal cleared), an interrupted rebuild recovered at startup, and an incomplete session causing no deletions.

- [x] **T2.8 Config validation without mount namespaces**
  The system render in `scripts/lpanel-system` / `lpanel-activate` currently requires a private mount namespace and a bind mount for validation. Keep that path when available; when `unshare` or the bind mount is denied (common on LXC/VPS hosts), fall back to a transactional in-place check: back up, write, `nginx -t`, restore on failure, using the installer's existing privileges. Also set `worker_shutdown_timeout 30s` in the main nginx config so old workers serving the previous configuration (for example a just-suspended site) drain within a bounded time.
  Use kernel error codes to detect permission failures in namespace setup, including private propagation and binds. Before any live write, persist a rollback journal and same-directory backups with SHA-256 digests and sizes. Prepare the journal's state files up front so recovery can finish on a full filesystem. The nginx service runs `lpanel-system recover-nginx --boot` before testing or loading its configuration. It waits for an in-progress render or restores and validates an interrupted render under the configuration lock. Recovery after a failure before service apply leaves running nginx workers serving their previous generation.
  *Done when:* installer tests cover both validation paths, permission denials, rollback on a full-disk write failure, interrupted renders and replay, and activation on a host that denies mount namespaces.

## M3 — Databases (agent)

- [x] **T3.1 DB create/delete**
  Use `mysql_async` over the root Unix socket (no passwords in argv), behind a trait seam so no live server is needed. Ops: `db.create` (database plus user `@localhost` with full rights on that database only) and `db.delete`. Identifiers are validated, forced to the `<account>_` prefix so a tenant cannot name or reach another account's database, then backtick-quoted. Password literals are escaped by the library. `db.create` cleans up the database if creating the user or the grant fails; `db.delete` acts only on databases owned by the requesting account.
  Both ops take `user` (the hosting account), `name`, and `db_user`. Create also takes `password` and returns `name` and `db_user`. Delete returns `deleted: true` and can be retried.
  The agent journals pending database changes without storing credentials. The next database request recovers interrupted work before making changes. Create unlocks the login only after the commit journal is durable, including on replay. A completed create can be retried with its original credentials. Delete requires an exact schema grant for the named local login. It records a durable delete decision, locks the login, drains its sessions, then drops the schema before removing the login. Recovery finishes committed deletes and retains ambiguous legacy delete journals for administrator review.
  *Done when:* unit tests cover the generated SQL, cross-account rejection, interrupted-create recovery and journal sync failure, session drain before a schema drop, replay of partial deletes, and rejection of mismatched pairs within the same account.

- [x] **T3.2 DB password, list and account cleanup**
  Ops: `db.set_password` and `db.list`, both scoped to the owning account. Account deletion drops that account's databases and users (hook into the existing account-deletion flow).
  `db.set_password` takes `user`, `name`, `db_user`, and `password`, and returns `name` and `db_user`. `db.list` takes `user` and returns a `databases` array of exact schema and local login pairs. Database creation requires a ready account. Provisioning requires a verified clean database namespace, including legacy schemas, local logins, grants, and pending database recovery.
  Account deletion commits the Unix and configuration changes before releasing the configuration lock and starting MariaDB cleanup. The pending account record reserves the username until cleanup succeeds. Cleanup waits for in-flight SQL from any matching database journal, then the account deletion record takes over that work. Cleanup locks, drains, and removes local logins in batches before dropping schemas, so retries resume from the remaining inventory.
  *Done when:* unit tests cover the generated SQL, cross-account rejection for both ops, the account-deletion hook, legacy namespace rejection, login revocation before a pending schema drop, cleanup progress across deadlines, and configuration changes during blocked cleanup.

## M4 — SSL for hosted sites (agent)

- [x] **T4.1 ACME client core**
  ACME issuance using `instant-acme` behind a trait seam, with HTTP-01 through the shared ACME webroot. The directory URL is configurable, and dev/test defaults to Let's Encrypt staging. Persist the ACME account key with mode 0600. Challenge files are written only by the agent (not tenant-writable) and removed after success or failure. Issued certificate and key go to a private staging location only; no vhost changes in this task.
  Use `LPANEL_ACME_DIRECTORY_URL` to override the directory. Release builds default to Let's Encrypt production. The agent stores one account key per directory URL under `/var/lib/lpanel-agent/acme/accounts/` and stages verified certificate pairs under `/var/lib/lpanel-agent/acme/staging/`. The shared HTTP-01 webroot uses root-owned directories outside the API's private state tree.
  *Done when:* tests against a mock ACME server cover issuance, challenge cleanup on failure, and key file modes.

- [x] **T4.2 Certificate install**
  `ssl.issue` for a site's domain and aliases: issue via T4.1, store the key with mode 0600 and the certificate, then re-render the vhost with HTTPS inside `ConfigTxn`. Return `expires_at`. Site deletion removes the site's certificate and key.
  Ensure existing hosted vhosts serve the current shared webroot before starting HTTP-01.
  Send `{user, domain}`. The agent takes aliases from the owned vhost and returns the certificate's RFC 3339 `expires_at` after nginx confirms the HTTPS configuration. A legacy webroot migration commits before ACME issuance. Site deletion and forced account deletion remove the installed pair in the same transaction as the vhost.
  Reserve issuance by primary domain and release the configuration and activation locks during the ACME order. Recheck the account, vhost identity and names under both locks before installation. For suspended sites, validate the saved vhost with the staged certificate pair before reloading nginx.
  Use the socket request deadline for preflight, allow up to three minutes for ACME, and start a fresh 30-second installation window after staging the certificate.
  *Done when:* tests show a failed apply rolls back to the HTTP-only vhost and leaves no new key/cert installed, plus a site-delete cleanup test.

- [x] **T4.3 Renewal**
  `ssl.renew_due` renews any hosted-site certificate expiring within 30 days and returns a per-domain result list. Changing a site's aliases (T2.4) triggers a reissue covering the new name set when the site has an installed certificate. The panel units `packaging/systemd/panel/lpanel-renew.service` and `lpanel-renew.timer` run `lpanel ssl renew` daily with a randomized delay. `lpanel-activate` installs the units and enables the timer automatically.
  Send `{}`. The agent reads expiry from the installed leaf certificate, includes expired certificates, and returns `{"results": [...]}` in domain order. Each attempted domain has `status: "renewed"` and `expires_at`, or `status: "failed"` and an `error`. The CLI prints the result and exits nonzero if any domain fails. For TLS alias changes, nginx serves HTTP-01 for new names through its default vhost, and the agent rechecks ownership and name collisions before committing the aliases and replacement certificate together. The agent reserves every certificate name before releasing the configuration lock to start ACME. Site creation, alias changes and rebuild apply honor active reservations.
  *Done when:* tests cover due/not-due selection, per-domain results with one failure not blocking others, and reissue after an alias change.

## M5 — API foundation *(parallel OK with M1–M4 once T1.1 is merged)*

- [x] **T5.1 App skeleton and installer contract**
  FastAPI app factory, pydantic-settings config (`LPANEL_*` env vars, see AGENTS.md), SQLAlchemy 2 models from the data model, Alembic migrations. CLI commands `serve`, `db migrate`, `db current`, `db heads`, `admin create --password-stdin`, and a minimal `doctor`. `/api/health` as specified.
  *Done when:* tests cover every installer-contract command, including `db migrate` on an empty path and running it twice.

- [x] **T5.2 Agent client and FakeAgent**
  Async client for the agent socket (request IDs, timeout, typed errors that map protocol error codes to exceptions). `FakeAgent` test fixture that records calls and returns scripted results.

- [x] **T5.3 Auth and roles**
  Argon2id hashing, login and logout, server-side sessions, CSRF double-submit token, `require_admin` and `require_client` dependencies, and single-use email verification and password reset tokens with a one-hour expiry. Login limits each IP and IP–identity pair to five attempts per 15 minutes. A correct password can sign in from an IP with remaining capacity even after five failures for the identity. Rate limits group IPv6 IPs by /64. Admin login is allowed only on `LPANEL_ADMIN_DOMAIN` and client login only on `LPANEL_PANEL_DOMAIN`. Session cookies are host-only per domain and use `HttpOnly`, `Secure` and `SameSite=Lax`. The API itself rejects `/api/admin/*` unless `Host == LPANEL_ADMIN_DOMAIN`, even with a valid admin session.
  *Done when:* tests cover a bad password, the lockout, a missing CSRF token, an expired session, a client calling an admin route, reset-token reuse, each role trying to log in on the wrong domain, host-only cookie attributes, and admin API requests with a valid admin session but the wrong Host.

- [x] **T5.4 Jobs and audit log**
  A DB-backed job queue with an in-process asyncio worker (one worker, so jobs run serially), plus `GET /api/admin/jobs/{id}` (and a client-scoped equivalent). An `audit()` helper that every mutating service calls.

- [x] **T5.5 Mailer**
  Sends mail through `LPANEL_SMTP_HOST:LPANEL_SMTP_PORT` (local Postfix) from `LPANEL_SMTP_FROM`, using the `outbox_emails` table with retries (exponential backoff, max 5). Jinja2 templates (HTML and text) for: verify email, password reset, order received, order approved (with panel URL `https://LPANEL_PANEL_DOMAIN/`), order rejected.
  *Done when:* tests use an in-process fake SMTP server, and `lpanel mail test --to X` exists for admins.

## M6 — API resources

- [x] **T6.1 Accounts API (admin)**
  CRUD plus suspend and unsuspend under `/api/admin/accounts`. Commit audit intent before agent calls and serialize mutations per username without holding a SQLite transaction during the RPC. Only apply creation and suspension changes to the panel record after agent success. Keep deletion pending and block other mutations until the agent confirms cleanup or a preflight refusal on a ready account. Preserve audit intent in either case. Limit account request bodies to 16 KiB before parsing.

- [x] **T6.2 Sites API (admin)**
  Create, delete, change PHP version, change aliases. Domains are unique across the panel and can't be a system domain.
  Release a new reservation when an operation fails before dispatch. After an uncertain result, retry the same request or call `POST /api/admin/sites/{id}/reconcile` once the previous dispatch window closes. Reconciliation compares the pending intent with settled agent state and returns the confirmed site or `null` when creation did not apply or deletion applied.

- [x] **T6.3 Databases API (admin)**
  Create (generate a password if none is given and return it once), delete, reset password.
  After an uncertain create, call `POST /api/admin/databases/{id}/reconcile` once the dispatch window closes. The agent settles its journal and checks the live pair against its provisioning receipt. The endpoint returns the confirmed database without credentials, or `null` if the schema, login and related grants are absent. A live pair without proof stays pending. Pending records from before receipts can still retry create with the original credentials.
  An administrator can also explicitly delete a pending creation once its dispatch window closes, including when its schema is gone and its login remains. Before deleting live objects, the agent verifies the original provisioning receipt and the exclusive schema grant. An uncertain delete retains the original request ID for retry.

- [x] **T6.4 SSL API**
  `POST /api/admin/sites/{id}/ssl` enqueues an `ssl.issue` job. Certificate status shows on the site resource.
  The agent commits a receipt with each tracked certificate install. The job worker uses the receipt and installed certificate to reconcile interrupted jobs before allowing another issuance request for the same site.

- [x] **T6.5 System and updates API (admin)**
  System info, service status and restart, and `POST /api/admin/system/rebuild`. API ingress limits request bodies to 64 KiB by default, 16 KiB for auth and 1 KiB for rebuild. `GET /api/admin/updates` returns the general updater status, the installed version, and the last manual update's terminal status. `POST /api/admin/updates/check` calls agent `update.check`. `POST /api/admin/updates/apply` calls agent `update.apply` and returns an attempt ID. The UI polls `/api/admin/updates` for the matching terminal result, including when the installed release is already current.
  Failed activation reports a completed rollback only after verifying the restored release, systemd unit files and state, and panel health through nginx.

- [x] **T6.6 Plans API**
  Admin CRUD under `/api/admin/plans`. `GET /api/public/plans` and `GET /api/public/plans/{slug}` return only `is_public` plans, ordered by `sort_order`, without internal fields. `GET /api/public/site` returns the brand name and the panel URL for the landing page.

- [x] **T6.7 Signup and orders**
  `POST /api/public/signup` (name, email, plan slug, primary domain) stores an expiring signup with the plan terms and sends a confirmation link. Confirmation creates the pending order and lets the mailbox owner set the initial password. Resubmission replaces the unconfirmed signup, and changed or unpublished plans require a fresh signup. After rejection, a verified client can submit and confirm a replacement order using the same email address. Rate-limited, with a honeypot field and JSON content type only. Admins can list, approve and reject orders. Decisions require the order revision the admin reviewed. Rejected orders retain their plan snapshot after plan deletion. Approval runs a provisioning job that creates the account and primary site with current plan limits, then emails the client. A failed provision records the error. A retry retains any intent that may have reached the agent and re-reserves an account after a confirmed pre-dispatch failure.
  `POST /api/public/signup` (name, email, plan slug, primary domain) creates an unverified client user, a `pending` order, and sends the verification email. The client sets their password when redeeming the verification token. Rate-limited, with a honeypot field and JSON content type only. Admin: list, approve and reject orders. Approve runs a provisioning job: create the account (username derived from the email, made unique), create the primary site with the plan's limits, then email the client. A failed provision marks the order `failed` with the error.
  `POST /api/public/signup` (name, email, plan slug, primary domain) creates an unverified client and a `pending` order, then sends a verification email. The mailbox owner sets the password during verification. Resubmitting before verification sends a new link tied to the submitted details. Signup requires JSON and CSRF and uses rate limits and a honeypot. Admins can list, approve and reject orders. Approval queues a job to create the account and primary site within the plan's limits, then email the client. Failed orders record the error and can be retried using the original provisioning intent.

- [x] **T6.8 Client API**
  `/api/client/*`: profile and password change, list own accounts, sites and databases, and create or delete sites and databases **within plan limits** (`max_sites`, `max_databases`). Also issue SSL for own sites, and view own jobs.
  Administrators grant or revoke client site creation for an exact, vetted domain and hosting account with `PUT /api/admin/sites/domain-assignments` (`account_id`, `domain`, `approved`). The first site uses the account's existing PHP-FPM pool or an active supported version. Client pool changes use verified PHP-FPM reloads and a five-second worker drain timeout in the global configuration. Recovery validates the restored files, verifies FastCGI readiness, and journals any probe it adds. Completed transactions release their snapshots.
  Client site and database create/delete operations each share a budget of four attempts per minute and twelve per hour per hosting account. Account-wide PHP changes through `PATCH /api/client/sites/{id}/php` allow two attempts per minute and four per hour. SSL issuance allows one outstanding job per client, three attempts per rolling 24 hours, and a 15-minute cooldown after completion. The cooldown also applies to the site after administrator issuance. Duplicate requests for an outstanding site job return that job. Budget denials include `Retry-After`.
  *Done when:* there is a test where client A tries every client endpoint against client B's resources and gets 404.

## M7 — CLI

- [x] **T7.1a CLI: provisioning commands**
  Typer CLI, runs as root, same service layer as the API: `admin create|reset-password`, `plan list|add`, `account add|list|suspend|delete`, `site add|list|delete`, `db add|list|delete`, `ssl issue|renew`, `rebuild`. Keep existing commands working.
  *Done when:* each command has a test against FakeAgent and the service layer, including license-restricted (402-equivalent) refusals for create commands.

- [x] **T7.1b CLI: users, orders and doctor**
  `user list|disable`, `order list|approve|reject` (after T6.7), `mail test`, and `doctor` (agent socket, services, nginx config, DNS of the four system domains, the account portal when configured, certificate expiry, disk space, update status).
  *Done when:* each command has a test; `doctor` reports each check separately and exits non-zero on any failure.

## M8 — Web UI *(parallel OK after T5.3)*

- [x] **T8.1 Shared scaffold**
  Three Vite entries (`src/admin`, `src/panel` for clients, `src/landing`) sharing `src/shared` (API client generated from OpenAPI via `npm run gen:api`, UI components, form validation), producing `dist/admin/`, `dist/panel/` and `dist/landing/`. Admin and client apps each use Vue Router (history mode), Pinia, their own login page and role guard on their respective domains, toast notifications, and a job-progress component.

- [x] **T8.2 Admin app (Admin Panel Domain)**
  Serve the admin SPA at `https://<admin>/` (`LPANEL_ADMIN_DOMAIN`). Dashboard (system info, service status, update banner), Clients, Orders (approve/reject), Plans (CRUD, drag to reorder), Accounts, Sites (PHP and alias editing, "Issue SSL"), Databases (show the generated password once, with a copy button), Updates (current and latest version, channel, "Check now", "Update now" with progress and reconnect), Audit log, Jobs.

- [x] **T8.3 Client panel (`/*` on the Client Panel Domain)**
  Overview (plan, usage against limits), Sites, Databases, SSL, Profile and password, and "Upgrade plan" (creates an order).

- [x] **T8.4 Landing page**
  Home with a plan cards grid from `/api/public/plans`, a plan detail page, signup form (plan preselected), "check your email" page, and a login link to `https://<panel>/`. Responsive, fast (no heavy UI framework), basic SEO meta, and brand name and logo from `/api/public/site`.
  *Done when:* component tests run with a mocked API client for each app.

- [x] **T8.5a Wire the admin app to the live API**
  After M6 is merged: regenerate the API client (`npm run gen:api`), remove the admin generation-only declarations (`web/scripts/admin_contract.py`), wire all admin views to T6.1–T6.7 routes (plan order saving, update reconnect against the updater's terminal status for the attempt id, orders approve/reject). Resolve the "(from T8.2)" follow-ups.
  *Done when:* every admin API call is typed from the generated client, no admin generation-only declarations remain, component tests pass.

- [x] **T8.5b Wire the client panel to the live API**
  Wire the client panel to T6.8 (`/api/client/*`: profile, password, accounts, sites, databases, SSL, jobs, plan limits) and upgrade orders via T6.7. Resolve the "(from T8.3)" follow-ups.
  *Done when:* every client API call is typed from the generated client, no client generation-only declarations remain, component tests pass.

- [x] **T8.5c Wire the landing page to the live API**
  Wire the landing page to T6.6/T6.7 public routes (plans, plan detail, signup with CSRF from `/api/public/site`, signups closed state from T12.2). Resolve the "(from T8.4)" follow-ups.
  The landing confirmation and client verification pages link to the client panel form for requesting a fresh verification email.
  *Done when:* landing API calls are typed from the generated client, no landing generation-only declarations remain, and an API contract test fails if a route the web uses disappears.

## M9 — Release and install hardening

- [x] **T9.1 First green release**
  Make `.github/workflows/release.yml` pass end to end with the real components. Push tag `v0.1.0-beta.1` and confirm the release has both tarballs, `SHA256SUMS` (signed if `MINISIGN_KEY` is set) and `install.sh`. Fix anything in `build-release.sh` the real build needs.

- [x] **T9.2 Local release install for testing**
  Add `--local-release PATH` (a tarball plus its SHA256SUMS) to `install.sh` and `--local PATH` to `lpanel-update`, so E2E tests and air-gapped servers don't need GitHub. Same verification rules.
  Tests use the installer stubs and a locally built tarball; never install onto the dev server.
  *Done when:* installer tests cover a good local release, a bad checksum and a tarball missing from SHA256SUMS for both install.sh and lpanel-update. Incomplete media fails before host setup or enrollment. Verified archives become read-only to unprivileged users before publication. Failed updates reclaim their candidate and temporary database backup after verified rollback, preserving the active and rollback builds and their database backup. Unverified recovery keeps its candidate and blocks retries. Fresh panel activation uses bundled Python without GitHub.

- [x] **T9.3 uninstall.sh**
  Stops and removes Lpanel services, units, `/opt/lpanel` and the system vhosts. Keeps hosted sites, databases and `/var/lib/lpanel` unless `--purge` is passed (which asks for confirmation by having the user type the panel domain).
  Purge removes panel-owned drop-ins, service identities, runtime files, logs, caches, and installer credentials. Successful uninstall removes the phase journal. The disposable VM suite verifies full purge after rollback and can run again with the distro packages still installed.
  Tests run uninstall.sh against a fake root with stubbed systemctl/nginx/mariadb (like the installer tests); never run it against the real system on the dev server.
  *Done when:* installer tests cover default uninstall, `--purge`, typed confirmation for `--purge-config`, and preflight refusal for mounts or a SQLite database outside managed purge paths. A root-only journal and saved runner resume interrupted work while the API stays in maintenance. nginx verifies a fresh generation, retains boot recovery through commit, and keeps a rejecting default for retained sites. Unit-file and enablement rollback is durable, privileged Python runs in isolation, and default uninstall removes the phpMyAdmin pool and managed tmpfs.

- [x] **T9.4 E2E tests**
  `tests/e2e/` runs against a fresh Debian 12 VM (Vagrant, LXD, or a CI runner with systemd) using `install.sh --local-release` and a Pebble ACME test server. Covers:
  - install with distinct Admin Panel, Client Panel, Mail Server Host and Landing Page domains
  - admin login at `https://<admin>/` and client login at `https://<panel>/`; each role's login is rejected on the other domain
  - host-only session cookies stay on their respective domains; `/api/admin/*` is rejected on the client domain, and the API itself rejects a wrong Host even with a valid admin session
  - creating a plan, which then shows on the landing page
  - client signup, email verification (captured through a fake SMTP sink), admin approval, and the provisioned site serving its placeholder
  - client creating a database within the plan limit and being refused above it
  - an update from release N to N+1
  - a deliberately broken release N+2 that must roll back automatically
  - `lpanel-update --rollback`

  Document how to run it locally.

- [x] **T9.5 Installer documentation sync**
  Update `AGENTS.md`, this plan, `README.md` and `docs/LICENSING.md` for separate admin/client domains, three web apps and the author account-portal install; mirror the licensing document in `Lpanel-Account/docs/CONTRACT.md`. Documentation only; leave installer scripts unchanged.

- [x] **T9.6 Cloudflare support**
  Restore real client IPs globally from validated, cached Cloudflare IPv4/IPv6 ranges with a daily safe refresh. Recognize proxied installer domains, support optional DNS-01 credentials, and document DNS modes, TLS, portal WAF rules, upload limits and per-IP rate limiting. Cover failures and certificate selection in installer tests.

## M10 — Additional servers: app / web / lb (v1.1) *(read `docs/NODES.md` first)*

- [ ] **T10.1 `lpanel-node` agent: mTLS server and heartbeat**
  rustls server on `LPANEL_NODE_LISTEN` that requires client certs chaining to `ca.pem` with CN `lpanel-panel`, plus a plain `/health` on `LPANEL_NODE_HEALTH_LISTEN`. `GET /v1/heartbeat` returns version, uptime, load, CPUs, memory, disk, nginx status, installed runtimes, and app counts by status. `POST /v1/ops` uses the shared envelope from `crates/proto` with `node.info`.
  *Done when:* integration tests with a throwaway CA prove that no client cert, a cert from a different CA, and a wrong CN are all rejected, and the right cert works.

- [ ] **T10.2 Join flow (panel API)**
  Admin `POST /api/admin/nodes/tokens` creates a join token (format in AGENTS.md) and returns it with ready-to-copy install commands (interactive and non-interactive). Public `POST /api/nodes/join` and `GET /api/nodes/join/status` follow `docs/NODES.md` exactly. Join validates the token (unused, unexpired, constant-time compare), validates every field (IPs, ports, name unique, network/ingress enums, `types` ⊆ {app, web, lb}), checks the license's `max_servers`, returns `web_stack` (the main server's `LPANEL_WEB_STACK`) and `proxy_source_ips` (panel IPs plus current load balancers), signs the CSR via agent `pki.sign_node_csr`, stores the node as `pending` with the pinned cert fingerprint, and returns `panel_source_ips` = `LPANEL_PRIVATE_IPS` + `LPANEL_PUBLIC_IP`. Join is rate-limited per IP.
  *Done when:* tests cover reused tokens, expired tokens, a bad CSR, a duplicate name, and a status poll with a wrong install secret.

- [ ] **T10.3 Node client and heartbeat monitor (panel API)**
  An httpx client using `panel-client.pem/key`, trusting `ca.pem`, with hostname checking off and the **peer cert fingerprint compared to the pinned value** on every connection. A background monitor polls every node's `/v1/heartbeat` every 15 s with bounded concurrency, records latency and metrics, and moves status through online → degraded (1 miss) → offline (3 misses). It emails admins on offline and recovery (rate-limited), stores `node_heartbeats` with retention, and marks a `pending` node `online` on its first successful heartbeat.

- [ ] **T10.4 Node management**
  Admin API to list and view nodes (metrics and history), rename, change address/port (re-test before saving), disable/enable, and revoke (forget the fingerprint and mark revoked; the node is told to stop if reachable). Node ops for:
  - `node.set_panel_ips`: when the panel's IPs change, rewrite `LPANEL_PANEL_SOURCE_IPS` and reload the firewall
  - `node.update`: run `systemd-run --unit=lpanel-update-manual --collect /usr/local/sbin/lpanel-update --yes`. The panel sends this to every online node right after the panel itself updates
  - `node.rotate_cert`: the node makes a new key and CSR, the panel signs it, the node swaps atomically, and the panel re-pins. This runs automatically 30 days before expiry

  The admin dashboard shows a warning for any node whose version differs from the panel's.

- [ ] **T10.5 Admin UI: Servers**
  A Servers list with status dot, last-heartbeat age, latency, version, and CPU/memory/disk bars. An "Add server" dialog shows the token, copyable commands, a short explanation of private vs public network and via-panel vs direct ingress, and a live "Waiting for the server to connect…" state that turns green on the first heartbeat. The server detail page has 24 h charts, settings and danger-zone actions.

- [ ] **T10.6 E2E: nodes**
  Panel VM plus node A on a private network with no public IP (via-panel), and node B with a "public" address (direct). Cover:
  - both nodes join and go online
  - a connection to 7443/8088 from a third VM is dropped by the firewall
  - stopping `lpanel-node` turns the node offline within 60 s and sends an alert email, and it recovers
  - a panel update triggers node updates, and the versions match afterwards

## M11 — Node.js apps (v1.2) *(read `docs/NODES.md` "How client apps will work")*

- [ ] **T11.1 Runtimes (node agent)**
  `runtime.install {version}` downloads the official Node.js `linux-x64` or `linux-arm64` `.tar.xz` from nodejs.org, verifies it against `SHASUMS256.txt` (and its GPG signature when the Node.js release keys are bundled), and extracts it to `$LPANEL_NODE_RUNTIMES_DIR/node-<version>` with `corepack` enabled. Also `runtime.list` and `runtime.remove` (refuse removal while apps use the runtime). The panel keeps an allowlist of offered versions (current LTS lines) in settings.

- [ ] **T11.2 Accounts on nodes**
  `account.ensure {username, uid}` creates the same Linux user as on the panel, with `/srv/lpanel-apps/<user>/` mode 0750. Also `account.suspend` (stop all of the account's apps) and `account.delete`. The panel calls `account.ensure` the first time an account gets an app on a node.

- [ ] **T11.3 App lifecycle (node agent)**
  - `app.create` sets up `/srv/lpanel-apps/<user>/<app>/{releases,shared,env}` and writes unit `lpanel-app-<id>@.service`, templated on port, with `User=`, `MemoryMax`, `CPUQuota`, `TasksMax`, `ProtectSystem=strict`, `ReadWritePaths=` limited to the app directory, `NoNewPrivileges`, `PrivateTmp` and `Restart=on-failure`.
  - `PUT /v1/artifacts/{id}` takes a streamed upload with a size limit. Extraction is safe: no absolute paths, no `..`, and no symlinks or hardlinks escaping the release directory.
  - `app.deploy` detects the framework (table in NODES.md), then installs and builds in `systemd-run --scope` as the app user with memory, CPU and time limits. It then starts the new release on the idle port, health-checks it (HTTP `health_path`, any status below 500, within 60 s), switches nginx to it, stops the old release, and keeps the last 3 releases.
  - `app.rollback`, `app.start`, `app.stop`, `app.restart`, `app.delete`, `app.env_set` (writes a root-owned `EnvironmentFile`, then restarts), and `app.status`. `GET /v1/apps/{id}/logs` streams build and runtime logs via SSE.

  *Done when:* tests use `FsRoot` and `FakeRunner` and cover every framework detection, malicious archives, and a failed health check keeping the old release live.

- [ ] **T11.4 App ingress (node and panel)**
  - **Node**, `proxy.render`:
    - `via-panel`: an nginx server on `<address>:8088` with TLS (node cert) and `ssl_verify_client on` against `ca.pem`, routing by `server_name` to `127.0.0.1:<live port>` (WebSocket upgrade supported)
    - `direct`: servers on 80/443 for the app's domains, with certificates via `ssl.issue` (instant-acme, HTTP-01)
    - static apps are served from the build directory
  - **Panel**, for via-panel apps: the panel's agent writes `/etc/nginx/lpanel/sites/<domain>.conf`, terminating HTTPS with Let's Encrypt and proxying to `https://<node address>:8088` with `proxy_ssl_verify on`, `proxy_ssl_trusted_certificate ca.pem`, `proxy_ssl_name lpanel-node-<name>`, and the panel client cert for mTLS.

- [ ] **T11.5 Apps API (panel)**
  - Client and admin CRUD for apps, domains and env vars. Env values are encrypted at rest with a key derived from `LPANEL_SECRET_KEY` and are never returned in full after saving.
  - Deployments: upload goes panel → node streaming, with no full copy kept on the panel. Git deploys use a per-app deploy key (ed25519) that the node uses to clone, plus a webhook URL with an HMAC secret for push-to-deploy.
  - Node selection is "auto" (online, allowed by the plan, most free memory) or explicit. Plan limits are enforced: `max_apps`, memory, CPU, build minutes and upload size.
  - Deployment status and logs are proxied from the node.
  - *Done when:* there is a test that client A can't touch client B's apps, env vars or logs.

- [ ] **T11.6 Client UI: Apps**
  An apps list, and a create wizard: source (upload or git), detected framework (with override), Node.js version, build and start commands, env vars, domain, and the DNS instructions for that node's ingress. A live deploy log, actions (restart, stop, rollback, redeploy), per-app memory and CPU, and recent deploys.

- [ ] **T11.7 Admin UI: Apps**
  All apps across nodes (filter by node, client, status). "Move to another node" redeploys the current release on the target, switches ingress, then removes it from the old node. Plan editor gets fields for the app limits.

- [ ] **T11.8 E2E: apps**
  Deploy sample Next.js, Nuxt, Express and static Vite apps (fixtures in `tests/e2e/apps/`) to a via-panel node and a direct node. Cover:
  - each one serves through its domain
  - a redeploy has zero failed requests during the switch (load loop)
  - a broken build keeps the old release live
  - a memory-hungry app is killed at its `MemoryMax` and restarted
  - a client over `max_apps` is refused

---

## M12 — Licensing client (v1) *(read `docs/LICENSING.md`; do after M6)*

- [x] **T12.1 License module (API)**
  `lpanel/license/`:
  - Verify the compact JWS (`alg: EdDSA`) in `LPANEL_LICENSE_TOKEN_FILE`, selecting the release-shipped public key at `/opt/lpanel/current/packaging/license-keys/<kid>.pem` using the protected JWS header `kid`. Reject missing/unknown/unsafe `kid` values, unsupported algorithms and invalid signatures; trust only bundled keys and never fetch keys from the network. Check that `fp` equals `LPANEL_SERVER_FINGERPRINT`.
  - Follow the shared token bounds: subscriptions `exp = min(iat + token_lifetime_days, exp_sub + grace_days)`, lifetime `exp = iat + token_lifetime_days`; convert day settings to seconds and enforce the 30-day maximum trust period. Rotation is coordinated: generate → ship old + new public keys → confirm panel versions in refresh stats → switch signer → remove old key in a later release.
  - Compute the state (active, grace, restricted) exactly as in the doc's table.
  - A daily refresh job (random time) and a `POST /api/admin/license/check` call `/api/v1/licenses/refresh` on `LPANEL_ACCOUNT_URL` and atomically replace the token file. The token file is root:lpanel 0640, so the API writes it through agent op `license.store_token`, which validates the JWS shape and size.
  - Write `/var/lib/lpanel/license-status.json` (`{"state","plan","expires_at","checked_at","message"}`) for display. The privileged checker records verified refusals and offline observations in `/etc/lpanel/license-status.json` and clears them on verified renewal or installation. An expiry refusal can shorten the subscription end and preserves only the grace supported by the signed dates. Use one set of decision vectors for the API and the updater's independent offline check.
  - Hold the private license lock from the start of refresh through publication. Reserve space for the refusal and a name for token quarantine at install and activation. If publishing a verified refusal fails, quarantine the old token. Back up both license files and restore them if renewal publication fails. Panel activation checks licensing before migrations and takes the same lock for the final decision and release switch. Refuse targets that lack the final check. If the switch is denied after migration, restore the previous database or its absence before starting the old API.
  - Enforcement: a dependency `require_license_active()` on every **create** endpoint (accounts, sites, databases, apps, servers, orders, signups) returns HTTP 402 with code `license_restricted`. Never stop, suspend or delete anything because of the license.
  - Dev builds (VERSION `dev`) skip licensing only when `LPANEL_LICENSE_DEV=1`.
  - *Done when:* tests cover every state transition, a token for another fingerprint, a bad signature, missing/unknown/unsafe `kid`, old/new keys during rotation, the 30-day and subscription/grace bounds, offline grace while the token is valid followed by restricted when it expires, and renewal restoring active.

- [x] **T12.2 License UI and opening the site**
  - Admin "License" page: key (masked, with a copy button), plan, status, valid until, last check, "Check now", and "Manage at the account portal" (link to `LPANEL_ACCOUNT_URL`).
  - Banners: yellow for grace, red for restricted, shown on every admin page.
  - Settings → "Open signups to clients" toggle (`signups_open`). While it is off, the landing page shows a branded "Coming soon" page and `POST /api/public/signup` returns 403.
  - First-login checklist for the admin: branding, plans, SMTP sender, open signups.

- [x] **T12.3 Fake account portal for tests**
  `tests/fakes/account_portal.py` (FastAPI) implements activate, refresh and deactivate with a throwaway Ed25519 key, JWS `kid` and scriptable responses. Test **every** request/response case in `docs/contract-fixtures/`, identical to the account repo's copy tested by T2.4: all endpoint statuses, exact `{"code":"...","message":"..."}` errors, deactivate 200 `{"status":"released"}`, 503 `not_configured` before signer bootstrap, and canonical key normalization. Follow the fixture README for the frozen clock, setup and ephemeral signer; never commit private test keys. Check the installer/reference normalization agreement, and property-test the exact Luhn mod-32 guarantee: every single-symbol error and every distinct adjacent swap except 0↔Z after normalization, explicitly including the undetected 0/Z exception. E2E runs `install.sh --account-url https://<fake>` against it; install its throwaway public key only in the test release's `packaging/license-keys/<kid>.pem`. Document how to run it locally.

## M13 — phpMyAdmin (v1)

- [x] **T13.1 Install and serve phpMyAdmin**
  Agent op `tools.phpmyadmin.install {version}` downloads the release from phpmyadmin.net, verifies its published SHA-256, and extracts it to `/opt/lpanel/tools/phpmyadmin/<version>` with a `current` symlink. It writes `config.inc.php` with a random `blowfish_secret`, `TempDir` under `/var/lib/lpanel/pma-tmp`, `AllowArbitraryServer=false`, signon auth only, and the cookie path `/phpmyadmin`.
  A dedicated PHP-FPM pool runs as user `lpanel-pma` on socket `/run/php/lpanel-pma.sock` (always PHP-FPM, even on OpenLiteSpeed servers). `scripts/lpanel-system` gains a `location ^~ /phpmyadmin/` block in the panel vhost.
  The agent journals the session directory and mount transition, parent directory ACL, pool configuration, and release publication together. It switches `current` only after the versioned `index.php` returns the expected signon redirect through the dedicated FastCGI socket.
  nginx checks the client-panel session before applying shared PHP request and connection limits. Denied requests have a separate, stricter per-IP rate limit. The pool uses a private tmpfs capped at 64 MiB and 4,096 inodes for sessions and temporary files. The sealed backing directory denies the worker access if the mount is unavailable after activation.

- [x] **T13.2 Single sign-on**
  An "Open phpMyAdmin" button is enabled for available databases when phpMyAdmin is installed. Both panels launch it on the client domain. The launch API rate-limits by user and database and issues a one-time 30-second token tied to the issuing panel session. `/phpmyadmin/lpanel-signon.php?t=…` sends the token to the API over the root-owned `/run/lpanel-pma/exchange.sock` socket and sets the phpMyAdmin sessions. An admin launch also sets a phpMyAdmin-scoped cookie that the API validates against the live admin session. The direct login form is disabled.
  Agent op `db.temp_user_create` provisions a database-scoped MariaDB login with a 60-minute lifetime and retires the browser session's previous login. Temporary client and administrator logins have separate per-schema caps. The expiry timer processes bounded batches, saves its cursor and retries failures. Use a permanent login to create or alter views, routines, events, and triggers. The panel session binds both phpMyAdmin sessions and writes require a matching HTTPS Origin. Account deletion revokes temporary logins alongside permanent logins. Activation revokes them before switching to a release without expiry support, and automatic recovery retains a revocation retry if it has to restore services after a failed attempt.
  An "Open phpMyAdmin" button per database (client) or for all databases (admin) calls `POST /api/client/databases/{id}/phpmyadmin`. Agent op `db.temp_user_create` makes a MariaDB user `pma_<32 random hex digits>`@`localhost` with the same grants as the database's user, `MAX_USER_CONNECTIONS 2` and a 60-minute lifetime, and a cleanup timer drops expired users. The API returns a one-time 30-second token. `/phpmyadmin/lpanel-signon.php?t=…` exchanges it server-side (`127.0.0.1:8090`) for the temporary credentials, sets the phpMyAdmin signon session and redirects. The direct login form is disabled.
  An "Open phpMyAdmin" button per database (client) or for all databases (admin) calls `POST /api/client/databases/{id}/phpmyadmin`. Agent op `db.temp_user_create` makes a MariaDB user `pma_<random>`@`localhost` with the same grants as the database's user and a 60-minute lifetime, and a cleanup timer drops expired users. The API returns a one-time 30-second token. `/phpmyadmin/lpanel-signon.php?t=…` exchanges it server-side over a permission-restricted Unix socket for the temporary credentials, sets the phpMyAdmin signon session and redirects. The direct login form is disabled.
  *Done when:* tests show a client token can't open another client's database, and a token works once only.

- [x] **T13.3 Keep phpMyAdmin updated**
  The panel checks the phpMyAdmin version feed weekly. Admin → Tools shows the installed and latest versions with an "Update" button, plus an "auto-update phpMyAdmin" setting (default on for patch releases).

## M14 — Quick app installer (v1)

- [x] **T14.1 Tooling**
  Agent op `tools.ensure` installs and updates **WP-CLI** (phar from the official GitHub release, verified against the published SHA-512) and **Composer** (official installer, verified with its published SHA-384 signature) into `/opt/lpanel/tools/bin`. Recipes run both tools as the site's user.
  The agent stages both verified releases before taking the shared configuration lock. One ConfigTxn backs up the tool links, switches both releases, runs both version checks as an unprivileged user and commits. Failed publication and startup recovery restore the old links or remove links created by a first install. Panel activation uses the same lock and refuses to proceed while a journal is pending. If a version feed fails, verified installed versions are returned with a warning.

- [x] **T14.2 Recipe engine (agent)**
  Declarative recipes in `agent/crates/agent/recipes/<app>.toml` with these step kinds: `download` (url plus checksum source), `extract`, `create_database`, `run` (argv only, as the site user, with time and memory limits via `systemd-run --scope`), `write_file` (templated), `set_docroot`, `cron`, `cleanup`.
  Op `appinstall.run {site_id, app, version, path, db_name, admin_user, admin_email, locale}` takes the admin password on stdin and streams progress events. On failure, everything the recipe created (files, database, database user) is rolled back.
  Vendor downloads run in a limited unprivileged scope and land in protected staging files for checksum verification. The agent syncs the staged tree, validates the rendered nginx configuration, exchanges the tree, and verifies the reload in one transaction with the install manifest. Recipes with a narrower document root use a project directory next to `public_html` so retiring workers cannot serve private files. Rollback uses directory identities to restore the old root, and committed installs preserve displaced roots in the account quarantine. Database compensation uses a durable ownership receipt, runs outside the configuration lock with a deadline, and retries in the background. Cron rechecks eligibility under the lifecycle lock, retries contention within the minute, checkpoints each command, coalesces missed runs, and dispatches sites round-robin with one job per site. Account deletion removes its manifests.

- [x] **T14.3 WordPress recipe**
  Fetch the pinned WordPress tarball and published SHA-1 from WordPress.org under a non-tenant UID, then extract the verified copy with argv-only tar as the site user. Run `wp core verify-checksums`, `wp config create` (database, salts, `DB_HOST` = `localhost`, or the main server's private IP for load-balanced sites), and `wp core install`. Set `FS_METHOD=direct` and a secure `wp-config.php` mode. On OpenLiteSpeed servers, also install and activate the LiteSpeed Cache plugin. On-demand and scheduled updates download packages as the site user, verify protected copies against official checksums, and extract into protected staging. ConfigTxn exchanges core entries and eligible WordPress.org plugin directories with their staged replacements and preserves backups for rollback. Keep the core recovery record through `wp core update-db`, and clear the WordPress updater lock during recovery. Suspension and deletion verify scope shutdown and mark interrupted installs for repair without waiting for file recovery. Schedule writes use ConfigTxn, and the timer holds the manifest lock through launch. Coalesce pending updates for each installation, enforce one job of each WordPress kind per client, and reserve separate worker capacity for general jobs.

- [x] **T14.4 Laravel recipe**
  `composer create-project laravel/laravel <dir> "<version constraint>"`. The site docroot changes to `<dir>/public`. Write `.env` (`APP_KEY` via `php artisan key:generate`, database settings, `APP_URL`), run `php artisan migrate --force`, and add the scheduler cron (`php artisan schedule:run` every minute as the site user). Laravel schedules and optional queue workers run as the site UID/GID with hosting plan limits. The timer launches standalone schedule services with a 65-second run window. The queue worker has a persistent systemd service in the account slice. ConfigTxn verifies worker shutdown before suspension, deletion, or disabling the worker, and restores the worker on account reactivation. Panel activation installs Git when missing.

- [x] **T14.5 Joomla recipe**
  Download the official release package and verify its published SHA-256. Install with the Joomla CLI installer (`php installation/joomla.php install` with site name, admin user, email, password and database parameters), then remove `installation/`. Updates use `php cli/joomla.php core:update` with recoverable file and database rollback and a protected archive verified against official Joomla release metadata. Verify the core schema, requested administrator and removal of `installation/` before publishing a fresh install. Admin passwords are limited to 72 bytes. Managed updates use the recipe engine’s staged tree and durable database recovery record.

- [x] **T14.6a Install app wizard**
  Client "Install app" wizard: app, version, path (`/` or a subfolder), admin user and email, a generated password, and live job progress. The same client can retrieve the password once more from the job within its expiration window.
  Dispatch checks the current owner, hosting account, site, plan and license. The account's current plan supplies memory, CPU and task limits for new Laravel installs.
  Admin plan edits send only changed fields and the loaded revision. The API rejects stale revisions. An install's committed publication settles its job while staging cleanup continues, and reserved database rows show their pending state.
  *Done when:* component tests with a mocked API client cover the wizard and progress, including failure and rollback display.

- [x] **T14.6b Installed apps and admin app settings**
  Client list of installed apps with version, "Update" and "Log in as admin" (WordPress: one-time login link via a small mu-plugin; Joomla and Laravel: a link to the login page). Admin can enable or disable each app and set the default versions.
  App login requires HTTPS. WordPress writes the grant, lints the mu-plugin with the site's PHP and publishes the plugin atomically. Laravel probes for GET `/login` in HTTP mode and links to the site with a note when the route is absent. Managed Laravel updates stay within the installed framework's major version. The maintenance window drains the managed queue worker before staging. A single journal covers `vendor`, `composer.lock` and `bootstrap/cache`. The updater verifies staged and live HTTP kernel boot, verifies the worker restart and records the commit before reopening the site.
  *Done when:* component and API tests cover update, login-as-admin link (one-time, own sites only) and the admin settings.

## MH — Hardening before release (follow-ups)

- [x] **H1 Agent follow-up hardening**
  Resolve the open P2/P3 items under "## Follow-ups" that live in `agent/` (except anything owned by an unfinished task). Mark each resolved line "(resolved in H1)". Leave a line open with a reason if it needs a design decision.
  *Done when:* every agent follow-up is resolved with a test or explicitly deferred with a reason; full checks pass.

- (from admin merge, for H2b/H3a) P3: atomic bulk plan reorder endpoint (the admin view now saves order with individual PATCHes; a partial failure leaves some changes saved).
- (from admin merge, for H2b/H3a) P3: cursor (last-id) pagination for admin lists instead of offsets.
- (from admin merge, for H2b/H3a) P3: an updater-liveness check so a stale `updating` status cannot keep the update controls disabled.
- [x] **H1a Independent agent security review fixes**
  Bound PHP-FPM stop and recovery, apply plan-driven MariaDB connection limits, limit phpMyAdmin requests by authenticated user, reserve system subdomains, and stop account processes on suspension and deletion.

- (from admin merge, for H2b/H3a) P3: atomic bulk plan reorder endpoint (the admin view now saves order with individual PATCHes; a partial failure leaves some changes saved). **Resolved in H3a.** One audited transaction saves the catalog order after checking its revision.
- (from admin merge, for H2b/H3a) P3: cursor (last-id) pagination for admin lists instead of offsets. **Resolved in H3a.** Clients, audit log, jobs and orders use descending ID cursors.
- (from admin merge, for H2b/H3a) P3: an updater-liveness check so a stale `updating` status cannot keep the update controls disabled. **Resolved in H3a.** The API reports whether the updater holds its lock.
- (from admin merge, for H2b/H3a) P3: atomic bulk plan reorder endpoint (the admin view now saves order with individual PATCHes; a partial failure leaves some changes saved). The admin saves the catalog in one audited transaction with an expected order check. (resolved in H2b)
- (from admin merge, for H2b/H3a) P3: cursor (last-id) pagination for admin lists instead of offsets. Clients, audit log, jobs and orders use ID cursors. (resolved in H2b)
- (from admin merge, for H2b/H3a) P3: an updater-liveness check so a stale `updating` status cannot keep the update controls disabled. The API observes the lifetime of a root-owned FIFO writer held alongside the updater lock. (resolved in H2b)
- [x] **H2a API hardening: auth, signup, orders, mail, licensing**
  Resolve the open P2/P3 items under "## Follow-ups" for `api/lpanel` auth, sessions, signup, orders, mailer and license code (routers/auth.py, routers/public, services/auth.py, signup, orders, mailer, license/). Mark each "(resolved in H2a)" or leave it open with a reason.
  *Done when:* every follow-up in that scope is resolved with a test or deferred with a reason; full checks pass.

- [x] **H2b API hardening: resources, system, CLI**
  Same for accounts, sites, databases, SSL, plans, system/updates, phpMyAdmin, jobs and the CLI (`api/lpanel/services/{accounts,sites,databases,ssl,plans,system,phpmyadmin,jobs}.py`, routers/admin, routers/client, cli.py).
  *Done when:* every follow-up in that scope is resolved with a test or deferred with a reason; full checks pass.

- [x] **H3a Web hardening: admin app**
  Same for `web/src/admin` and the shared code it uses.
  *Done when:* every admin web follow-up is resolved with a component test or deferred with a reason.

- [x] **H3b Web hardening: client panel and landing**
  Same for `web/src/panel` and `web/src/landing`.
  *Done when:* every client/landing web follow-up is resolved with a component test or deferred with a reason.

- [x] **H4a Installer hardening: install, activate, update, uninstall**
  Same for `install.sh`, `uninstall.sh`, `scripts/lpanel-activate`, `scripts/lpanel-update*`, `scripts/build-release.sh`.
  *Done when:* every follow-up in that scope is resolved with an installer test or deferred with a reason.
  Panel release switches verify a read-only candidate API through nginx before durably committing the release links, database backup markers, configuration and timers. Pre-commit failures restore the prior state. Post-commit failures retain the selected database and report `needs_attention`. Database-restoring rollbacks use both a legacy-readable pointer and metadata binding the backup to the release pair. Certbot renewal uses a standalone Lpanel deploy hook.

- [x] **H4b Installer hardening: system scripts and packaging**
  Same for `scripts/lpanel-system`, the nginx renderer, `packaging/` (systemd units, nginx and PHP templates) and node scripts.
  *Done when:* every follow-up in that scope is resolved with an installer test or deferred with a reason.

- [x] **H5 Database disk usage: monitor and alert (v1)**
  Owner decision (2026-12-02): v1 measures and alerts, no automatic write lock. The agent measures each account's database size periodically with resumable, bounded per-table batches (cursor and partial total persisted) and reads file usage from the existing quota accounting. The API shows database and file usage against the plan quota per account (admin) and for the client's own accounts, with the last-verified time. When an account goes over quota, admins get a banner and an email (once per crossing, again when it recovers); the client panel shows a warning. No grants, roles or sessions are changed.
  *Done when:* tests (fake MariaDB) cover resumable measurement, over/under-quota transitions with one alert per crossing, plan changes, and that another account is unaffected; API and both panels show usage, quota state and last-verified time.
- (from H5 owner decision) v1.1: automatic database write lock for over-quota accounts. Role-based locking failed review (definer objects owned by the rw role keep writing, busy sessions keep access, roles may break app definers); revisit with direct-grant privilege masks and bounded termination of busy sessions.

## MH2 — P3 follow-up cleanup (after v0.1.0-beta.1)

Each task takes the open items under "## Follow-ups" (not marked resolved, verified, or owner decision) whose code lives in its scope. For each item: fix it with a test, or mark it "(deferred: <reason>)" when it needs a design decision, belongs to a later milestone (e.g. "for T16.3"), or the risk of the change outweighs the benefit. Mark fixed items "(resolved in H6x)". Do not touch items outside the scope; leave them for the matching task.

- [ ] **H6a P3 cleanup: agent core**
  Scope: `agent/` except the app installer (config_txn, fs_root, account, site, database, acme/ssl, rebuild, phpmyadmin, license, tools, operations).
  *Done when:* every open follow-up in this scope is resolved with a test or deferred with a reason; full checks pass.

- [ ] **H6b P3 cleanup: app installer and recipes**
  Scope: `agent/crates/agent/src/appinstall*`, recipes, and their API/web parts (WordPress, Laravel, Joomla, cron, quick apps).
  *Done when:* every open follow-up in this scope is resolved with a test or deferred with a reason; full checks pass.

- [x] **H6c P3 cleanup: API and web**
  Scope: `api/` and `web/` (auth, signup, orders, mailer, licensing API, resources, jobs, CLI, admin/client/landing apps).
  *Done when:* every open follow-up in this scope is resolved with a test or deferred with a reason; full checks pass.

- [ ] **H6d P3 cleanup: installer, scripts, packaging, nginx**
  Scope: `install.sh`, `uninstall.sh`, `scripts/`, `packaging/`, nginx/PHP templates, `tests/e2e/`.
  *Done when:* every open follow-up in this scope is resolved with an installer test or deferred with a reason; full checks pass, including `shellcheck -S warning` over `tests/installer/*.sh`.

## M15 — OpenLiteSpeed (v1.1)

- [ ] **T15.1 Own the OpenLiteSpeed config**
  The installer has already installed `openlitespeed` and `lsphp83*` from the LiteSpeed repo and left `lshttpd` **disabled** (its stock config listens on 8088, which Lpanel reserves, and has WebAdmin on 7080). `lpanel stack ensure` (agent op `stack.ensure`) must:
  - write `/usr/local/lsws/conf/httpd_config.conf` with a single listener on **127.0.0.1:8081**, WebAdmin on **127.0.0.1:7080** only (random admin password, root-only file), no example vhost, `useIpInProxyHeader` trusting 127.0.0.1, and a vhost include directory
  - enable and start `lshttpd`

  Call it from `lpanel-activate` (panel role, when `LPANEL_WEB_STACK=ols`) after the services start. Research and use OpenLiteSpeed's own config-test or graceful-restart behaviour so a bad vhost never takes the server down (fall back to restore-and-restart).

- [ ] **T15.2 Sites on OpenLiteSpeed**
  Per-site vhost templates (minijinja, with insta snapshots): docroot, `.htaccess` rewrite enabled (`autoLoadHtaccess`), an lsphp external app **per hosting account** running as that account's user (suEXEC-style), access/error logs in `/var/log/lsws/domains/`. The nginx vhost for the site proxies everything to `127.0.0.1:8081` with `Host` and `X-Forwarded-*` headers, and keeps ACME and HTTPS at nginx. `site.set_php` maps to `lsphp<NN>` packages (install more versions on demand: `lsphp82`, `lsphp84`, …).

- [ ] **T15.3 Additional PHP web servers on OpenLiteSpeed**
  Web-type nodes whose join response says `web_stack: ols` get the same config through `lpanel-node`.

## M16 — Load balancing (v1.2) *(read `docs/LOAD-BALANCING.md`)*

- [ ] **T16.1 Pools (API and data)**
  CRUD for pools, members and per-site/per-app load-balancing settings, following the data model. Validation: web pools only contain the main server and `web` nodes, all with the same `LPANEL_WEB_STACK` and PHP versions; app pools only contain `app` nodes. A plan can allow or deny load balancing and set the maximum instances.

- [ ] **T16.2 File sync (primary → replicas)**
  - Agent op `sync.authorize`: on each web node, install an SSH key for root restricted with `from="<panel IPs>"`, `command="rrsync /home"` and `restrict`.
  - Panel agent: an inotify watcher per load-balanced site with a 2 s debounce. Pushes use `rsync -aHAX --delete --exclude-from=<site excludes>`, plus a full sync every 10 minutes and on demand.
  - Lag and errors show per replica, and a replica more than 60 s behind is taken out of rotation.

- [ ] **T16.3 Database and Redis for replicas**
  - On the main server, MariaDB listens on its private IP too, with TLS using the panel CA. Database users for load-balanced sites get `@'<web node IP>'` grants.
  - Redis is installed when the first web pool is created, bound to the private IP, with a password from `secrets.env`.
  - The main server's firewall opens 3306 and 6379 to pool members only (nftables table `inet lpanel_main`, managed by the agent).
  - Site PHP config gets `session.save_handler=redis`.

- [ ] **T16.4 Load balancer rendering**
  - Upstreams per pool, using `https://<member>:8088` with `proxy_ssl_verify` against the panel CA, the algorithm and weights, and `max_fails=3 fail_timeout=10s`.
  - Server blocks per load-balanced domain, with write-routing locations that send to the primary.
  - Rendered on the main server (agent) or on `lb` nodes (`proxy.render_lb`).
  - Heartbeat-driven removal and re-adding of members within one cycle, and drain mode.
  - `node.set_trusted_ips` updates `LPANEL_PROXY_SOURCE_IPS` on every member when load balancers change.

- [ ] **T16.5 Certificates for load-balanced domains**
  Every load balancer forwards `/.well-known/acme-challenge/` to the panel. The panel issues and renews the certificates and pushes them to all load balancers (`tls.install`, key 0600). Reload only after `nginx -t`.

- [ ] **T16.6 Write routing and shared storage**
  Presets for WordPress, Joomla and Laravel, plus custom paths and methods. Optional NFS shared storage: the main server exports the site's writable directories only to pool members (NFSv4, `root_squash`), and members mount them via systemd mount units.

- [ ] **T16.7 Node.js app instances**
  `apps.instances` count across allowed app nodes. Rolling deploys go one instance at a time with health gates, and a failure stops the rollout. The UI warns that apps must be stateless when instances > 1.

- [ ] **T16.8 UI**
  Admin → Load balancing: pools, members (with state, requests and latency), drain and enable. Site and app settings get a "Load balancing" tab: pool, write routing, shared storage, instances.

- [ ] **T16.9 E2E**
  Main server plus 2 web nodes plus 1 lb node, with a WordPress site load-balanced. Cover:
  - an admin edit on the primary appears on the replicas within 5 s
  - logins persist across servers (Redis sessions)
  - killing a web node gives zero failed requests after one heartbeat
  - drain mode works
  - a Node.js app with 3 instances keeps zero downtime through a rolling deploy

## M17 — Mail hosting and customized Roundcube (v1.3)

- [ ] **T17.1 Mail hosting**
  Postfix (receive and submit), Dovecot (IMAP/POP3, LMTP, Sieve), Rspamd (spam, DKIM signing), and per-domain DKIM keys with the DNS records shown to the client. Mailboxes, aliases, forwarders and quotas come from the plan. TLS uses the Mail Server Host certificate. This replaces the send-only setup and needs a migration step for existing servers.

- [ ] **T17.2 Roundcube install**
  Agent op `tools.roundcube.install {version}` downloads the official release and verifies its published signature or checksum. It installs to `/opt/lpanel/tools/roundcube/<version>`, keeps its own SQLite database in `/var/lib/lpanel/roundcube/`, and runs a dedicated PHP-FPM pool user `lpanel-webmail`. `scripts/lpanel-system` serves webmail at `https://<Mail Server Host>/` (instead of redirecting to the panel) and at `https://<panel>/webmail/`.

- [ ] **T17.3 Lpanel skin and plugins**
  An **`lpanel` skin** derived from Elastic, using the admin's branding from settings (logo, primary colour, product name, login background, footer links). Plugins:
  - `lpanel_sso`: "Open webmail" from the client panel uses a one-time token, which a Dovecot master user turns into a login
  - `lpanel_password`: password changes go to the panel API
  - `managesieve` for filters and vacation messages
  - `markasjunk` wired to Rspamd training

  Admin → Webmail settings preview the branding. The UI exposes only safe Roundcube settings.

- [ ] **T17.4 Keep it updated**
  Same pattern as phpMyAdmin: a version check, one-click update, and auto-update for patch releases.

---

## Later (rough order)

1. TOTP 2FA (admins first, then clients)
2. Payments and invoices (Stripe/PayPal), automatic provisioning on payment, suspension for non-payment
3. Backups (restic or tar plus `mariadb-dump`, local and S3 targets, client self-restore)
4. Multiple PHP versions (sury repo on Debian / ondrej PPA on Ubuntu)
5. Cron jobs per account (run as the account user)
6. DNS hosting (PowerDNS with a MariaDB backend) with auto-generated zones for client domains
7. Web file manager (agent drops privileges to the account uid, paths jailed to the home dir)
8. Firewall (nftables) and fail2ban management
9. Reseller role
10. FTP/SFTP (chrooted SFTP users)
11. AlmaLinux/Rocky support
12. More quick-install apps (Drupal, PrestaShop, Ghost, Strapi) using the M14 recipe engine
13. MariaDB replication for load-balanced sites, and a keepalived floating IP for load balancers

## Definition of done for v1

On a fresh Debian 12 VM, `install.sh` activates a license key against the account portal (or the fake portal in E2E), asks for the Admin Panel Domain, Client Panel Domain, Mail Server Host and Landing Page Domain, and produces:

- an admin SPA at `https://<admin>/` (`LPANEL_ADMIN_DOMAIN`)
- a client panel at `https://<panel>/`
- a landing page at `https://<landing>/` listing the admin's plans
- panel email delivered through Postfix on `<mail host>`
- phpMyAdmin single sign-on, and one-click WordPress, Laravel and Joomla installs
- a License page showing the subscription. An expired license restricts new provisioning but never takes clients' sites down, and renewing on the portal (same key) restores everything

A visitor can sign up, the admin approves, and the client logs in and manages a site and a database within plan limits. Admin and client logins work only on their respective domains, with host-only session cookies. `/api/admin/*` requires role `admin` and `Host == LPANEL_ADMIN_DOMAIN`, enforced by the API itself. The web build produces `dist/admin/`, `dist/panel/` and `dist/landing/`. A forced bad config never takes down nginx. `lpanel rebuild` regenerates everything from the DB. A new GitHub release is picked up automatically, and a broken release rolls back by itself. The E2E suite passes.

## Definition of done for v1.1 (M10) and v1.2 (M11)

- **v1.1:** an admin links a node in under 5 minutes with one installer run, in both setups: several servers behind one public IP (private network, apps via the panel) and VPSes with their own public IPs (direct). The panel shows live heartbeat status, alerts on outages, and keeps every node on the panel's version.
- **v1.2:** a client uploads or git-deploys a Next.js, Nuxt, Express or static app, sees the live build log, and gets it served on their domain with HTTPS. Redeploys have zero downtime and plan limits are enforced.

## Follow-ups
- (from T9.4 VM run) P3: `uninstall.sh --purge --purge-config` leaves /root/lpanel-credentials.txt (admin credentials written by the installer); a full purge should delete it, and the default uninstall should mention it. (resolved in T9.3)
- (from final integration) P3: an intermittent Rust test failure was seen twice during merges (passed on rerun, test not named in the log). Run `cargo test -- --test-threads=1` and with `RUST_TEST_SHUFFLE` to find and fix the flaky test.
- (from T14.6b review) P3: Laravel update staging copied unrelated uploads under a 256 MiB per-file limit. The update now stages only its dependencies, cache and PHP entrypoints. (resolved in T14.6b)
- (from T14.6b review) P3: Laravel app settings accepted malformed Composer constraints such as `~>12.0`. Settings now validate numeric release constraints before saving. (resolved in T14.6b)
- (from T14.6b review-2) P3: Laravel login could miss routes registered only in HTTP mode. Route detection now bootstraps the HTTP kernel in HTTP mode. (resolved in T14.6b)
- (from T14.6b) P3: Exercise the maintenance window on a provisioned VM with PHP-FPM requests already in flight and a managed queue worker active.
- (from recipes merge review) P3: database/temporary.rs recover_revocation holds the configuration lock while revoking temporary MariaDB logins (bounded by its deadline, downgrade recovery only); move the SQL work outside the lock.
- (from T14.4 fix) P3: the manual hosted-config rebuild can prune a stale vhost while its Laravel queue worker stays active; stop the worker in that path.

- (from H4a review) P3 — A failed manual rollback can publish the wrong active version. The updater now rereads `current` and reports `rollback_failed` with the pending record path when recovery remains pending. (resolved in H4a)

- (from T7.1b review) P3 — Report a fresh install with no updater record as “not checked yet” and distinguish it from an unreadable record. The doctor tests cover missing and unreadable status records. (resolved in H6c)
- (from T7.1b review) P3 — Distinguish a successful manual rollback from an automatic rollback after failed activation in the status that `doctor` reads. The doctor tests distinguish the two rollback messages. (resolved in H6c)
- (from Claude review, H1a; owner decision: H5 monitor + alert in v1, enforcement in v1.1) P2 — Tenant databases are not counted against disk quota; one tenant can fill the disk holding `/var/lib/mysql`. Needs a design decision (size monitor + write-lock over quota, or per-account storage).

- (from T7.1b review) P3 — Report a fresh install with no updater record as “not checked yet” and distinguish it from an unreadable record. (resolved in H2b)
- (from T7.1b review) P3 — Distinguish a successful manual rollback from an automatic rollback after failed activation in the status that `doctor` reads. (resolved in H2b)
- (from licensing merge) Decision needed: manual `lpanel-update --rollback` currently requires an active/grace license (lpanel-activate ~697/725); automatic rollback after a failed switch is unaffected. LICENSING.md blocks "panel updates" when restricted; decide whether rollback to the previous release counts as recovery and should be allowed.
- (from T0.1 review) Release builds stay blocked by the activation check until T5.1 adds `lpanel db migrate` — expected; verify the release workflow end to end in T9.1.
- (from T0.1 review) P3: build-release.sh can leave an older tarball at the output path after a failed rebuild — remove the old archive at start.
- (from T0.1 review) P3: the migration smoke test accepts any non-empty file — check it is a valid SQLite database with the expected Alembic revision.
- (from T9.2 review) P3 — A crash after the verified-rollback candidate is removed but before `.pending-update` is cleared can leave a dangling marker. Recovery steps are in [RELEASING.md](docs/RELEASING.md). The updater durably clears the pending marker before deleting an unreferenced, verified candidate. (resolved in H4a)

- (from licensing merge) Decision needed: manual `lpanel-update --rollback` currently requires an active/grace license (lpanel-activate ~697/725); automatic rollback after a failed switch is unaffected. LICENSING.md blocks "panel updates" when restricted; decide whether rollback to the previous release counts as recovery and should be allowed. **Deferred in H4a.** Allowing a customer-initiated switch under a restricted license needs a decision on the licensing contract.
- (from T0.1 review) Release builds stay blocked by the activation check until T5.1 adds `lpanel db migrate` — expected; verify the release workflow end to end in T9.1. Packaged migration and idempotency now run in the release smoke test. **End-to-end publishing deferred in H4a.** T9.1 owns the tag, GitHub workflow, and both architecture artifacts.
- (from T0.1 review) P3: build-release.sh can leave an older tarball at the output path after a failed rebuild — remove the old archive at start. The builder clears the previous archive first and publishes the finished archive atomically. (resolved in H4a)
- (from T0.1 review) P3: the migration smoke test accepts any non-empty file — check it is a valid SQLite database with the expected Alembic revision. The smoke test opens the SQLite database and checks integrity and the packaged Alembic head after both migrations. (resolved in H4a)
- (from T1.1 review, resolved in T5.2) The API client connects on demand and retries connection failures during agent startup. Tests cover a missing socket and a stale socket left by an earlier agent process.
- (from T1.2 review, for T2.2/T2.3) P3: DNS names can be 253 bytes. Account for the 255-byte filename limit when deriving nginx config and log filenames with suffixes. Covered by maximum-length filename rendering tests. (resolved in H1)
- (from T1.3 review) P3: Bind each config backup to its source filesystem root so it cannot be restored into another tree. New snapshots record the source root identity. On Btrfs and ext4, root and target identities use the filesystem ID and inode so rollback survives device renumbering. Older journals retain their recorded checks. (resolved in H1)
- (from T1.3 review) Protect the backup directory entry from renames by the API service user. The installer places it under the `lpanel`-owned state directory. New snapshots live under private agent state. Recovery can read older paths. (resolved in H1)
- (from T1.3 review) P3: Add a retention policy for persistent config snapshots, including snapshots from failed transactions. **Deferred in H1.** Decide the retention period and minimum restore history, including which failed-transaction snapshots operators need to keep. Active journals must retain their snapshots regardless of age.
- (from T1.3 review) P3: Clean up temporary `.lpanel-*` staging directories and `.pending-*` journal files left by interrupted writes. **Deferred in H1.** H1 reclaims unpublished journal staging under the configuration lock. For other write targets, choose how to identify legacy staging safely and exclude live writers that use separate locks.
- (from T1.3) Verify crash recovery (power loss during a config change, nginx started/stopped) on a real VM in T9.4. **Deferred in H1.** T9.4 owns real-VM crash verification.
- (from T1.4 review) Remove the optional `GITHUB_TOKEN` from curl arguments. The updater passes the header on stdin. (resolved in H1)
- (from T1.4 review) P3: Align the `update.check` request deadline with the updater's GitHub retry budget so slow checks return an exit code. Panel checks bound GitHub retries below the RPC deadline. (resolved in H1)
- (from T1.4 review) P3: Use systemd's `LoadState` to distinguish missing and inactive units in `service.status` on Debian 12. (resolved in H1)
- (from T1.4 review) **P2 — Status publication can block security updates.** A publication error before download or activation now aborts the updater under `set -e`. The API user owns the status directory, so an entry the updater cannot replace can prevent both manual and automatic updates. It can also turn `update.check`’s expected exit code into a publication failure. Use the existing best-effort `publish_status` wrapper for these calls. [lpanel-update](/root/LPanel/Lpanel-OSS/scripts/lpanel-update:298) · [lpanel-update](/root/LPanel/Lpanel-OSS/scripts/lpanel-update:343) · [lpanel-update](/root/LPanel/Lpanel-OSS/scripts/lpanel-update:376) · [install.sh](/root/LPanel/Lpanel-OSS/install.sh:970) Checks and release switches treat status publication as best effort. (resolved in H4a) (best-effort publication verified already fixed by H4a 60399aa)
- (from T1.4 review) **P2 — A failed activation can leave the rollback backup paired with the wrong release.** If A → B succeeds and B → C fails its health check, automatic recovery restores `current` to B but leaves `previous` pointing to B. The new marker write happens only after a successful health check, so the marker still points to A’s database. A subsequent `--rollback --restore-db` can restore A’s data while running B. Restore the prior `previous` pointer on failure and bind the backup marker to its target release. [lpanel-activate](/root/LPanel/Lpanel-OSS/scripts/lpanel-activate:291) · [lpanel-activate](/root/LPanel/Lpanel-OSS/scripts/lpanel-activate:315) · [lpanel-activate](/root/LPanel/Lpanel-OSS/scripts/lpanel-activate:348) Recovery restores the previous link and marker. Database restore checks both release paths against the marker before touching SQLite. (resolved in H4a) (release pointers and backup binding verified already fixed by H4a 60399aa)
- (from T1.4 review) **P2 — A failed database restore can restart the API against an already replaced database.** `restore_db` replaces the live file before removing SQLite sidecars. If cleanup fails, manual rollback restarts the original release even though the live database has already been replaced with an older snapshot. Keep the original database and sidecars recoverable until the restore completes. [lpanel-activate](/root/LPanel/Lpanel-OSS/scripts/lpanel-activate:166) · [lpanel-activate](/root/LPanel/Lpanel-OSS/scripts/lpanel-activate:352) Replacement preserves the original files through directory sync. The activation test exercises recovery before API restart. (resolved in H4a) (durable staging and sidecar failure coverage resolved in P2 follow-up fix)
- (from T1.4 review, resolved in T12.1) `AGENTS.md` documents the updater's independent token verification and privileged refusal file. The API status file is used for display.
- (from T1.4 review) **P3 — Report a retained restart guard during the same agent process.** When a restart becomes uncertain, the worker retains the guard and logs the error, while `system.info` reads the cached recovery report. It can still say `ok` until startup recovery or a configuration transaction refreshes that report. [operations.rs](/root/LPanel/LPanel-OSS/agent/crates/agent/src/operations.rs:75) · [operations.rs](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/operations.rs:255) (resolved in H1)
- (from T1.5 review) **P3 — Support compressed P-256 public keys in node CSRs.** The verifier currently accepts uncompressed points, which the installer generates. (resolved in H1)
- (from T1.5 review) **P3 — Allow for node clock skew during certificate issuance.** A lagging node clock can reject a newly issued certificate during join because its validity starts at the panel's current time. Node certificates are backdated five minutes and retain a 730-day validity interval. (resolved in H1)
- (from T2.1 review, for T2.2/T2.3) Verify that rendered vhosts carry the account ownership marker and that creating or re-rendering a site for a suspended account keeps the site disabled. Existing template snapshots and suspension tests cover these cases. (resolved in H1)
- (from T2.1 review) P3: vhost discovery holds one open fd per matching vhost; collect names and reopen safely per use (account.rs ~444/677). Existing discovery collects paths and closes each file as it scans. (resolved in H1)
- (from T2.1 review) P3: On a deep tree or slow filesystem, committed home cleanup can repeatedly reach its deadline before unlinking an entry. Resume the directory walk across retries. **Deferred in H1.** Choose an on-disk traversal checkpoint with inode and mount revalidation. A plain cached path can name a different tenant entry after a rename.
- (from T2.1 review) P3: provisioning retry skips home/parent sync_all after a partial success (fs_root.rs ~382). (resolved in H1)
- (from T2.1 review) P3: subordinate grants added between snapshot and userdel can escape retirement; consider reserving under one lock (database.rs ~83/109). Existing deletion reserves grants and edits local records under the same locks. (resolved in H1)
- (from T2.1 review) P3: USERGROUPS_ENAB=no - userdel may leave the private group; remove it explicitly (deletion.rs ~158). Existing deletion edits the private group directly and has a regression test for this setting. (resolved in H1)
- (from T2.1 review) P3: home cleanup retries restart from the root and may not progress on deep trees (fs_root.rs ~874). **Deferred in H1.** Shares the traversal checkpoint decision above. The existing batch walk bounds descriptors and resumes after completed unlinks.
- (from T2.2 review) P3: Add rotation for hosted logs under `/var/log/nginx/domains/`. Debian's stock logrotate rule covers only the top-level nginx logs. **Deferred in H4b.** Choose a migration for existing log basenames that already reach 255 bytes and cannot take rotation suffixes. The root-only directory also needs a reload or another verified reopen strategy that lets unprivileged workers inherit the new descriptors. [nginx log rotation](https://nginx.org/en/docs/control.html#logs)
- (from T2.2 review, resolved in T2.3) The hosted vhost denies common PHP backup suffixes before the PHP handler. The nginx template snapshots cover the rule.
- (from T2.2 review) **P3 — The hosted TLS directive is ineffective on older nginx versions.** The default HTTPS vhost now sets TLS 1.2 and 1.3, including the rejecting vhost left for retained sites on uninstall. Installer tests check both configurations. (resolved in H4b)
- (from T2.3 review, resolved: cross-client overlap checks on all create paths, confirmed by Claude API review) P2 for API (T6.x): a client must not add a domain/alias that is a subdomain of, or covered by a wildcard of, another client's domain; enforce domain ownership in the API.
- (from T2.2 review) **P3 — The hosted TLS directive is ineffective on older nginx versions.** On Debian 12’s nginx 1.22, protocol selection uses the default TLS server’s policy. Set the intended TLS 1.2 and 1.3 policy on Lpanel’s default HTTPS server. The read-only workspace prevented appending this T2.2 follow-up to `PLAN.md`. [nginx-site.conf.j2:11](/root/LPanel/Lpanel-OSS/agent/crates/agent/templates/nginx-site.conf.j2:11), [lpanel-system:255](/root/LPanel/Lpanel-OSS/scripts/lpanel-system:255), [Debian nginx package](https://packages.debian.org/bookworm/nginx), [nginx changelog](https://nginx.org/en/CHANGES) **Deferred in H1.** H4 owns the default HTTPS server in `lpanel-system`.
- (from T2.3 review, resolved: cross-client overlap checks on all create paths, confirmed by Claude API review) P2 for API (T6.x): a client must not add a domain/alias that is a subdomain of, or covered by a wildcard of, another client's domain; enforce domain ownership in the API. The namespace tests cover cross-client suffix and wildcard conflicts. (resolved in H2b)
- (from T2.3 review, resolved in T2.3) nginx generation verification replaced the procfs worker scan.
- (from T2.3 review) P3: Track docroots retained under `/home/.lpanel-site-staging` by account and define when to clean them up, including on account deletion. **Deferred in H1.** Decide ownership attribution and retention for quarantined tenant data, especially when the original account is deleted and its name is reused.
- (from T2.3 review) P3: Startup recovery can stop nginx when the transaction recorded it as inactive but boot started it. Reapply the restored configuration to the running service during startup recovery. (resolved in H1)
- (from T2.3 review, resolved in T2.4) P2: After a timed-out Lpanel restart, rollback should wait for the systemd job to settle and reapply the restored config, with a background retry.
- (from T2.3 review) P3: `lpanel-system` holds the config lock during Cloudflare downloads. Standalone renders fetch before locking and recheck the cache under the lock. Activation uses the cache or existing config and leaves a cache miss to the timer. Installer tests cover both entry points. (resolved in H4b)
- (from T2.4 review, resolved in T2.4) P3 — Moving the last pool off a PHP version fails when the stock pool has been removed. The agent-managed probe pool keeps the source configuration valid.
- (from T2.4 review) P3 — `site.set_php` rejects a source pool whose PHP-FPM binary was uninstalled, even when its socket is inactive. Site deletion already checks socket inactivity in this case. (resolved in H1)
- (from T2.4 review) P3: After alias removal or site delete, an old nginx worker can briefly serve the removed name after success. Wait for old workers to retire. **Deferred in H1.** Decide how to confirm worker retirement without interrupting unrelated connections or exceeding the RPC budget. Generation checks already verify that new connections reach the new config.
- (from T2.5 review) P3: The suspension-format check can reject an update after extraction and leave its `$DEST.tmp` directory behind. Clean up the unpacked release on rejection. The updater's existing cleanup trap removes rejected releases from private staging. Verified with the installer updater test. (resolved in H4a)
- (from T2.5 review, resolved in T2.5 follow-up fix) **P2 — Upgrading leaves existing suspensions incomplete.** An account suspended on the previous release has an `.off` vhost and a live `.conf` PHP-FPM pool. Activation leaves that layout in place, so the account gets no suspension page and its pool can remain active. `site.set_php` also uses the pool extension as its suspension check. For these accounts, it can load the pool into another PHP-FPM service while the account is still marked suspended. Convert existing suspensions transactionally or consult the account state before allowing a live pool switch. [lpanel-activate:210](/root/LPanel/Lpanel-OSS/scripts/lpanel-activate:210), [site.rs:353](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/site.rs:353), [site.rs:483](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/site.rs:483)
- (from T2.5 review, resolved in T2.5 follow-up fix) **P3 — An unrelated non-UTF-8 vhost can block suspension and unsuspension.** The new discovery path decodes every `.conf` and `.off` file before checking ownership. An administrator-managed file with a non-UTF-8 comment can therefore block both operations for every account. Check the ownership header before decoding the full file on this path. The read-only workspace prevented appending this follow-up to `PLAN.md`. [site.rs:41](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/site.rs:41), [site.rs:579](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/site.rs:579)
- (from T2.5 follow-up fix) P3: agent startup waits for the activation lock before binding its socket to convert legacy suspensions; safe while /api/health does not call the agent. If the API health check ever depends on the agent, move the conversion after bind (writes blocked until it finishes) to avoid an activation deadlock (config_txn.rs ~150). **Deferred in H1.** Current activation health is independent of the agent. If that dependency changes, decide when to bind the socket and how to report pending recovery.
- (from T2.6 review) P3 — A large unmanaged vhost can hold the configuration lock past the rebuild deadline. Bound the read and check the deadline during parsing. (resolved in H1)
- (from T2.6 review) P3 — A retained nginx `.conf` symlink can point to a vhost that declares a requested name. Check `server_name` in safely resolved targets before planning an overlapping vhost. (resolved in H1)
- (from T2.6 review, resolved in T2.7a) The rebuild session accepts states above the 1 MiB request line limit and checks that all declared chunks arrived before planning deletions.
- (from T2.6 review, resolved in T2.7b) Rebuild checks retained nginx includes only when planning an nginx deletion.
- (from T2.7a review) P3 — Idle expired sessions retain their payload until another rebuild-session RPC clears or replaces them or the agent restarts. (resolved in H1)
- (from T2.7a review) P3 — Rebuild begin accepts chunk counts above 645,277 that cannot fit under the byte cap. Reject impossible counts before replacing the active session. (resolved in H1)
- (from T2.7a review) P3 — Retained unmanaged vhosts can cause large rebuild previews to time out under the configuration lock. Use a set lookup for each literal `server_name` and reserve suffix matching for wildcard names. (resolved in H1)
- (from T2.7a review, resolved in T2.7b) Rebuild renders and compares configs one at a time. Apply retains the validated template inputs and renders each file as it is written.
- (from T2.7b review, resolved in T2.7b) A rebuild rejected during journal preflight creates no snapshot directories.
- (from T2.7b review) P3 — An interruption after rebuild backups are ready but before the first live write can trigger a full file restore. Record when bulk live writes begin so recovery can skip untouched files in this case. (resolved in H1)
- (from T2.8) P3 — An administrator-defined worker shutdown timeout in a separate main-context nginx include can cause a duplicate directive during activation. **Deferred in H4b.** Decide whether custom timeouts override the 30-second drain limit or whether Lpanel may edit administrator-owned includes. Validation restores the previous configuration when the directives conflict.
- (from T2.8 review) P3 — A literal `}` inside an unquoted nginx argument can throw off the renderer's block depth. The tokenizer recognizes closing braces at token boundaries, and an installer test covers replacing the existing timeout after an argument containing `}`. (resolved in H4b)
- (from T2.8 review) P3 — A successful main nginx config rewrite can lose ownership, ACLs and extended attributes. The replacement inherits metadata before its atomic rename, with installer coverage. (resolved in H4b)
- (from T2.8 review) P3 — An administrator's direct `systemctl reload nginx` during a render can load a mixed configuration because reloads bypass `ExecStartPre`. **Deferred in H4b.** This requires an external reload racing Lpanel. A reload guard must accommodate Lpanel's synchronous systemd reloads while the requesting process holds the configuration lock.
- (from T2.8 fix) P3: An installer test now verifies that activating a release without `nginx.service.d/50-lpanel-probe.conf` restores the distribution's `ExecStartPre` and retains the probe runtime settings. (resolved in H4b)
- (from T2.8) P3 — An administrator-defined worker shutdown timeout in a separate main-context nginx include can cause a duplicate directive during activation. Validation preserves the previous configuration in this case.
- (from T2.8 review) P3 — A literal `}` inside an unquoted nginx argument can throw off the renderer's block depth and cause it to add a duplicate worker shutdown timeout.
- (from T2.8 review) P3 — A successful main nginx config rewrite keeps the numeric mode but can change ownership and discard ACLs and extended attributes.
- (from T2.8 review) P3 — An administrator's direct `systemctl reload nginx` during a render can load a mixed configuration because reloads bypass `ExecStartPre`.
- (from T2.8 fix) P3: add an installer test that activating a release without `nginx.service.d/50-lpanel-probe.conf` strips the `recover-nginx --boot` hook and restores the distro ExecStartPre (lpanel-activate ~207). The activation test exercises a rollback to a release without the drop-in. (resolved in H4a)
- (from T3.1 review, resolved in T3.2) A queued MariaDB restart waits for database operations before acquiring the shared configuration lock.
- (from T3.1 review) P3: Create rollback can drop a schema created concurrently by an out-of-band administrator between preflight and `CREATE DATABASE` if the agent stops before handling the duplicate error. **Deferred in H1.** Choose durable schema ownership evidence for a crash between MariaDB DDL and its reply. MariaDB and the filesystem journal commit independently.
- (from T3.1 review, resolved in T3 follow-up fix) **P2 — One tenant’s deletion can block database management for every account.** A prepared MariaDB XA transaction can survive disconnection and keep the tenant’s own tables locked. If that prevents `DROP DATABASE` from finishing, the agent retains the single global delete journal. Every subsequent create or delete must replay that same deletion successfully before it can proceed. Scope pending recovery and conflict checks to the affected schema and login so unrelated accounts can continue. This finding is based on code inspection and documented MariaDB behavior. [database.rs:108](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/database.rs:108), [database.rs:186](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/database.rs:186), [database.rs:375](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/database.rs:375), [journal.rs:18](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/database/journal.rs:18), [MariaDB XA transactions](https://mariadb.com/docs/server/reference/sql-statements/transactions/xa-transactions)
- (from T3.2 review) P3 — Rolling back during pending cleanup can make the account record unreadable to the previous agent, whose strict decoder rejects the `database_cleanup_lock` field. **Deferred in H1.** H4 owns downgrade compatibility checks. A target-format capability check must preserve pending cleanup before activation switches releases. **Deferred in H4a.** A safe downgrade needs a versioned compatibility contract for account records and a way to quiesce account cleanup across the switch.
- (from T3.2 review) P3 — MariaDB audit configurations that record password changes can retain the literal password from `SET PASSWORD ... PASSWORD(...)`. [MariaDB audit log format](https://mariadb.com/docs/server/reference/plugins/mariadb-audit-plugin/mariadb-audit-plugin-log-format) **Deferred in H1.** Choose a password verifier strategy for supported MariaDB authentication plugins before changing stored login semantics. Audit configurations can still record an authentication verifier.
- (from T3.2 review) P3 — A grant held by a separately managed MariaDB principal can survive account cleanup and block username reuse. Check for residual namespace grants before removing the account deletion record. [MariaDB DROP DATABASE](https://mariadb.com/docs/server/reference/sql-statements/data-definition/drop/drop-database) (resolved in H1)
- (from T3.2 review, resolved in T3 follow-up fix) **P2 — Home cleanup can leave a deleted account’s database credentials active.** After the Unix account and configuration deletion commits, both the initial request and retries must finish purging the quarantined home before reaching MariaDB. A tenant-controlled home can exceed the cleanup batch or deadline, leaving its SQL logins usable until a later retry finishes the purge. Revoke and drain database logins independently of the filesystem purge. [account.rs:400](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/account.rs:400), [account.rs:480](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/account.rs:480), [account.rs:497](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/account.rs:497), [account/tests.rs:1739](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/account/tests.rs:1739)
- (from T3.2 review, resolved in T3 follow-up fix) **P2 — A database request for another account can unlock a login pending account deletion.** `db.create` and `db.delete` check the caller’s account, then replay the global database journal. If the journal belongs to a deleting account and is in `CreateReady`, replay can unlock that account’s login before its cleanup worker acquires the database lock. Make replay consult the journal owner’s deletion state before enabling a login. [database.rs:148](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/database.rs:148), [database.rs:183](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/database.rs:183), [database.rs:283](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/database.rs:283), [account.rs:597](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/account.rs:597)
- (from T3.2 review, resolved in T3 follow-up fix) **P2 — Legacy wildcard grants can give another MariaDB principal access to a newly provisioned database.** The namespace check recognizes grants for matching local usernames and database grants whose stored pattern starts with the escaped account prefix. A pre-existing grant to another principal can match the namespace through an unescaped wildcard and pass this check. Database creation also checks the exact stored grant name, so it can proceed while that principal retains effective access. Evaluate effective database-pattern matches before provisioning. [database.rs:575](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/database.rs:575), [database.rs:319](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/database.rs:319), [database.rs:775](/root/LPanel/Lpanel-OSS/agent/crates/agent/src/database.rs:775), [MariaDB grant matching](https://mariadb.com/docs/server/reference/sql-statements/account-management-sql-statements/grant#database-name-wildcard-matching-order)
- (from T3 follow-up fix) P3: downgrading to a release before per-account database journals while database work or revocation progress is pending leaves state the old agent cannot read; activation rollback should refuse or convert it. **Deferred in H1.** H4 owns release switching. Choose a compatibility marker and how to handle already-pending SQL recovery. **Deferred in H4a.** SQL RPCs use separate operation locks. A scan under the panel configuration lock could miss work that begins before the agent stops.
- (from T4.1) P3: Recover ACME challenge files and private staging directories orphaned by abrupt agent termination. Preserve challenges belonging to Certbot. **Deferred in H1.** Choose durable ownership records for challenge files to distinguish agent artifacts from Certbot files in the shared webroot.
- (from T4.1 review) P3: Reject expired leaf certificates and malformed trailing PEM before staging an ACME response. (resolved in H1)
- (from T4.1 review fix) Existing Certbot HTTP-01 lineages with the previous webroot saved in their renewal settings need to be reconfigured for `/var/lib/lpanel-acme`. **Deferred in H4b.** Certbot before 2.3 requires live issuance to persist changed renewal options. Choose when to consume that issuance quota and how to migrate only Lpanel's saved domain mappings while preserving custom mappings and hooks. [Certbot renewal configuration](https://eff-certbot.readthedocs.io/en/stable/using.html#modifying-the-renewal-configuration-of-existing-certificates)
- (from T4.1 review fix) Existing Certbot HTTP-01 lineages with the previous webroot saved in their renewal settings need to be reconfigured for `/var/lib/lpanel-acme`. **Deferred in H1.** H4 owns Certbot lineage migration and preserving the renewal configuration. **Deferred to H4b.** The system SSL command owns lineage authentication settings. The migration needs to validate HTTP-01 against the new webroot before replacing each profile.
- (from T4.2) Decide whether `system.rebuild` should clean up installed certificate pairs when pruning stale hosted vhosts. **Deferred in H1.** Decide retention for installed keys when desired state omits a site. A missing site can reflect an incomplete imported backup.
- (from T4.2 review) P3: Reissue and deletion retain retired TLS private keys in root-only config snapshots. Keep the backups while rollback is possible and remove them after commit. (resolved in M4 follow-up fix)
- (from T4.2 review) P3: Check the issuer's identifier limit before preparing a vhost or opening an order. The default Let's Encrypt certificate supports up to 100 names including the primary domain. [Let's Encrypt identifier limit](https://letsencrypt.org/docs/rate-limits/#new-orders-per-account) (resolved in H1)
- (from T4.3 review) P3 — Report individual vhost discovery errors and continue scanning trusted entries for renewal when an unrelated vhost cannot be read. (resolved in M4 follow-up fix)
- (from T4.3 review) P3 — Bound the renewal batch or report progress with a deadline so a stalled agent reply cannot prevent subsequent timer runs. The CLI and timer service stop waiting after six hours so the next daily run can start. (resolved in H1)
- (from T4.3 review) P3: Resubmitting unchanged aliases rewrites the vhost and discards a pending renewal. Return early when the rendered vhost is unchanged (`ssl.rs`). (resolved in H1)
- (from T5.2 review) P3 — Preserve the agent's error code and message for valid null-ID framing and read-timeout replies. Keep rejecting mismatched IDs on correlated replies. The agent-client tests cover accepted null-ID errors and rejection of mismatched IDs. (resolved in H6c)
- (from T5.2 review) P3 — Close accepted FakeAgent connections during fixture teardown so scripted silence cannot stall cleanup. The fixture closes accepted streams and cancels outstanding handlers at teardown. (resolved in H6c)
- (from T5.3 review, resolved in T5.3) Installed panels accept API traffic and client IPs from nginx through a permission-restricted Unix socket. Installed health checks also use the Unix socket (updated in H4a).
- (from T5.3 review) P3 — Add bounded cleanup for expired SQLite sessions. The credential cleanup test covers bounded session deletion. (resolved in H6c)
- (from T5.3 review) P3 — Add bounded cleanup for expired SQLite email tokens. The credential cleanup test covers bounded email-token deletion. (resolved in H6c)
- (from T5.3 fix) P3: the two Argon2 slots refuse immediately when busy; a distributed flood of logins can make legitimate logins return 503. Queue briefly (bounded wait) and prefer sessions with valid prior cookies (services/auth.py ~27). The login tests cover bounded waits and priority for valid sessions. (resolved in H6c)
- (from T5.3 review, resolved in T5.3) Installed panels accept API traffic and client IPs from nginx through a permission-restricted Unix socket. The loopback listener serves only health checks.
- (from T5.3 review) P3 — Add bounded cleanup for expired SQLite sessions. Indexed, bounded cleanup runs in the API worker. (resolved in H2a)
- (from T5.3 review) P3 — Add bounded cleanup for expired SQLite email tokens. Indexed, bounded cleanup runs in the API worker. (resolved in H2a)
- (from T5.3 fix and H2a review) Login waits up to 250 ms for one of two Argon2 slots. The ordinary login executor admits up to eight requests. A separate two-worker executor checks incoming cookies for a live, role-matched session and admits those logins with priority over ordinary login waiters. Password change, reset and signup confirmation can acquire any available hash slot immediately. (resolved in the H2a follow-up)
- (from T5.4 review) P3 — Idle job polls take SQLite's write lock even when the queue is empty. Check for queued jobs with a read-only query before attempting the atomic claim. The idle poll test holds a writer lock while the empty queue is checked. (resolved in H6c)
- (from T5.4 review) P3 — Give a completed job's result write a bounded retry window during graceful shutdown so a transient SQLite error does not discard the result. The job-worker test covers retrying a transient result write during shutdown. (resolved in H6c)
- (from T5.4 review) P3 — Bound the API shutdown wait for stuck job handlers while preserving exclusive worker ownership during cleanup. (deferred: forcing a deadline for an uncooperative handler requires process isolation to preserve the worker lock until database writes settle)
- (from T8.2) Wire and verify the admin views against the live T6.1–T6.7 routes as they land, including saving plan order and reconnecting after an actual update. Replace the corresponding generation-only declarations in `web/scripts/admin_contract.py` with the live FastAPI schema. (resolved in T8.5a) **Verified in H3a.** The generated types use the live schema, and component tests cover plan order, order decisions and update reconnection. Real release switching remains in T9.4.
- (from T8.2 review) P3 — Offset pagination can repeat or skip rows when admins change the list between requests. Use the last returned ID as the next-page cursor. (resolved in T8.5a) **Resolved in H3a on the merged branch.**
- (from T8.2 review) P3 — An updater download failure can leave the status at `updating` and keep the update controls disabled. Verify that the updater has stopped before unlocking the controls. (resolved in T8.5a) **Resolved in H3a on the merged branch.**
- (from T8.2) Wire and verify the admin views against the live T6.1–T6.7 routes as they land, including saving plan order and reconnecting after an actual update. Replace the corresponding generation-only declarations in `web/scripts/admin_contract.py` with the live FastAPI schema. (deferred: generated types and component tests cover the live API. Verifying browser reconnect across a real release switch needs a disposable release VM)
- (from T8.2 review) P3 — Offset pagination can repeat or skip rows when admins change the list between requests. Use the last returned ID as the next-page cursor. The admin endpoints and views use ID cursors with bounded pages. (resolved in H6c)
- (from T8.2 review) P3 — An updater download failure can leave the status at `updating` and keep the update controls disabled. Verify that the updater has stopped before unlocking the controls. The updater test confirms a terminal attempt status after a failed download. **UI recovery deferred to H3a.** Clearing stale controls after process death also needs service-state reconciliation. The admin view polls liveness and unlocks controls when the updater stops. (resolved in H6c)
- (from T5.2 review) P3 — Preserve the agent's error code and message for valid null-ID framing and read-timeout replies. Keep rejecting mismatched IDs on correlated replies. (resolved in H2b)
- (from T5.2 review) P3 — Close accepted FakeAgent connections during fixture teardown so scripted silence cannot stall cleanup. (resolved in H2b)
- (from T5.4 review) P3 — Idle job polls take SQLite's write lock even when the queue is empty. Check for queued jobs with a read-only query before attempting the atomic claim. The existing test covers an empty queue while another connection holds the writer lock. (resolved in H2b)
- (from T5.4 review) P3 — Give a completed job's result write a bounded retry window during graceful shutdown so a transient SQLite error does not discard the result. (resolved in H2b)
- (from T5.4 review) P3 — Bound the API shutdown wait for stuck job handlers while preserving exclusive worker ownership during cleanup. **Deferred in H2b.** Cancellation already handles cooperative jobs. A hard deadline for a handler or database thread that ignores cancellation requires process isolation so recovery can keep exclusive ownership. (deferred: forcing a deadline for an uncooperative handler requires process isolation to preserve the worker lock until database writes settle)
- (from T8.2) Wire and verify the admin views against the live T6.1–T6.7 routes as they land, including saving plan order and reconnecting after an actual update. Replace the corresponding generation-only declarations in `web/scripts/admin_contract.py` with the live FastAPI schema. (resolved in T8.5a)
- (from T8.2 review) P3 — Offset pagination can repeat or skip rows when admins change the list between requests. Use the last returned ID as the next-page cursor. (resolved in T8.5a)
- (from T8.2 review) P3 — An updater download failure can leave the status at `updating` and keep the update controls disabled. Verify that the updater has stopped before unlocking the controls. (resolved in T8.5a)
- (from T8.3) Wire and verify the client panel against the live T6.8 resource APIs. Integrate upgrade-order persistence and approval with T6.7, including ownership, plan eligibility and duplicate pending requests. Replace the generation-only client declarations in `web/scripts/admin_contract.py` as their live operations land. The generated types use the live API, with tests for upgrade eligibility, ownership and duplicate requests. (resolved in H6c)
- (from T8.3 review) P3 — Preserve the SSL job link when the client returns from the job progress page. The SSL view tests cover restoring the job link after navigation. (resolved in H6c)
- (from T8.3 review) P3 — Keep SSL issuance disabled for a site while its queued job is pending and preserve the job link until it finishes. The SSL view tests cover pending issuance and retaining the finished job link. (resolved in H6c)
- (from T8.4, resolved in T8.5c) The landing client uses the live public OpenAPI routes. `/api/public/site` returns a signup CSRF token with a matching host-only cookie and `Cache-Control: no-store` when signups are open. An SMTP integration test verifies delivery and redemption of the signup verification email.
- (from T5.5, for T8.2/T8.3) Add panel pages at `/verify-email` and `/reset-password` that read the emailed `#token` fragment and submit it to the auth API with CSRF protection. T8.5c added client email verification with initial password setup. **Admin resolved in H3a.** Client recovery now has the CSRF-protected reset route and fragment tests. (resolved in H6c)
- (from T8.2) Wire and verify the admin views against the live T6.1–T6.7 routes as they land, including saving plan order and reconnecting after an actual update. Replace the corresponding generation-only declarations in `web/scripts/admin_contract.py` with the live FastAPI schema. **Verified in H3a.** The generated types use the live schema, and component tests cover plan order, order decisions and update reconnection. Real release switching remains in T9.4.
- (from T8.2 review) P3 — Offset pagination can repeat or skip rows when admins change the list between requests. Use the last returned ID as the next-page cursor. **Resolved in H3a on the merged branch.**
- (from T8.2 review) P3 — An updater download failure can leave the status at `updating` and keep the update controls disabled. Verify that the updater has stopped before unlocking the controls. **Resolved in H3a on the merged branch.**
- (from T8.3, resolved in T8.5b) The client panel uses the live T6.8 contract. T6.7 persists and approves upgrades with account ownership and plan eligibility checks, and prevents duplicate pending upgrades.
- (from T8.3 review, resolved in T8.5b) The SSL view reloads the latest job link when the client returns from job progress.
- (from T8.3 review, resolved in T8.5b) The SSL view disables issuance while the site's job is queued or running and retains its link after completion.
- (from T8.4) Verify the landing flow against the live T6.6 and T6.7 endpoints and replace the generation-only public declarations in `web/scripts/admin_contract.py`. When signups are open, return the signup CSRF token from `/api/public/site` with a matching host-only cookie and `Cache-Control: no-store`. Verify email delivery once T5.5 is available. The live contract, host-only signup cookie, no-store response and SMTP redemption are covered by existing tests. (resolved in H6c)
- (from T5.5, for T8.2/T8.3) Add panel pages at `/verify-email` and `/reset-password` that read the emailed `#token` fragment and submit it to the existing auth API with CSRF protection. **Admin resolved in H3a.** Client recovery now has the CSRF-protected reset route and fragment tests. (resolved in H6c)
- (from T8.3) The client panel uses the live T6.8 and T6.7 APIs and generated types. Component tests cover upgrade submission and a persisted pending order after navigation. (resolved in T8.5b, verified in H3b)
- (from T8.3 review) The SSL view restores the client-visible job link on return from job progress. (resolved in T8.5b, verified in H3b)
- (from T8.3 review) The SSL view disables issuance during a pending job and keeps the completed job link. (resolved in T8.5b, verified in H3b)
- (from T5.5, for T8.2/T8.3) The client panel has CSRF-protected email verification and password reset flows that read the emailed fragment. (client portion resolved in H3b) **Admin portion deferred to H3a.** Admin recovery needs entry points on the admin host with the admin role's verification behavior.
- (from T8.2 review) P3 — Offset pagination can repeat or skip rows when admins change the list between requests. Use the last returned ID as the next-page cursor. (resolved in H2b)
- (from T8.2 review) P3 — An updater download failure can leave the status at `updating` and keep the update controls disabled. Verify that the updater has stopped before unlocking the controls. (resolved in H2b)
- (from T8.4) The landing app uses the live public API and signup CSRF contract. API and mailer tests cover the host-only cookie and email redemption. (resolved in T8.5c, verified in H3b)
- (from T5.5, for T8.2/T8.3) Client verification and reset pages submit the emailed fragment to the existing auth API with CSRF protection. (client portion resolved in H3b) **Admin portion deferred to H3a** as described above.
- (from T5.5 review) P3 — A failed SQLite write after SMTP accepts a message can cause duplicate mail. Retry saving the delivery outcome while holding the worker lock before scheduling another delivery. The mail outcome write is retried under the worker lock within a shared elapsed-time budget. (resolved in H6c)
- (from T5.5, for T8.2/T8.3) Add panel pages at `/verify-email` and `/reset-password` that read the emailed `#token` fragment and submit it to the existing auth API with CSRF protection. Both panels use the live auth API, with fragment and CSRF tests. (resolved in H6c)
- (from T5.5 review) P3 — A failed SQLite write after SMTP accepts a message can cause duplicate mail. Retry saving the delivery outcome while holding the worker lock before scheduling another delivery. The worker retries the outcome write while holding the mail lock. (resolved in H2a)
- (from T5.5 review, resolved in lane B fix) P3 — A blank `LPANEL_SMTP_FROM` silently disables the worker while API requests can still queue mail. Report the configuration error when the worker starts.
- (from T5.5 review) P3 — The mail diagnostic reads `lpanel.conf` while systemd also loads `secrets.env`. SMTP overrides in `secrets.env` can make the diagnostic test a different relay from the worker. The diagnostic uses the installed settings loader. A regression test covers the `secrets.env` override. (resolved in H2a)
- (from T5.5 review, resolved in H2a) **P2 — Existing administrators with non-ASCII mailbox names cannot recover their passwords by email.** I created an administrator using the `HEAD` implementation, queued a reset with the current code, and confirmed that the worker marked the message permanently failed before contacting SMTP. This also affects relays that support SMTPUTF8. Support delivery to existing addresses or provide a supported way to update them while retaining the administrator account. [admin.py:16](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/services/admin.py:16) · [mailer.py:59](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/services/mailer.py:59) · [mailer.py:210](/root/LPanel/lanes/api/LPanel-OSS/api/lpanel/services/mailer.py:210) · [RFC 6531](https://www.rfc-editor.org/rfc/rfc6531.html) Legacy mailboxes can redeem password resets through a relay that advertises SMTPUTF8. (resolved in H2a)
- (from T6.4) Reconcile the site API's recorded certificate status with certificates installed or renewed directly by the agent, including scheduled renewal and alias-driven reissuance. (deferred: certificate generation and expiration need an agent read contract that can distinguish renewal, alias changes, and in-flight issuance)
- (from T6.4 review, for T6.2) **P3 — A same-second site replacement can inherit an old SSL job.** Give recreated sites a non-reusable identity when adding site creation and deletion. Site creation reserves non-reusable IDs. (resolved in H6c)
- (from T6.4 review) **P3 — Reconciliation discards the original issuance error.** Preserve the sanitized error when receipt recovery confirms that the agent did not install a certificate for the job. The SSL worker retains the sanitized error when recovery confirms no install. (resolved in H6c)
- (from T6.6 review) **P3 — JavaScript clients can round large plan values.** The generated TypeScript types use `number` for prices, quotas, and sort orders that can exceed `Number.MAX_SAFE_INTEGER` in magnitude. Use JavaScript-safe bounds or transport larger values as decimal strings. **Deferred to H2b.** Preserving existing wide values requires an API representation that can round-trip them. (deferred: changing legacy prices, quota values, and sort orders needs a coordinated wire format for the public catalog, both panels, and saved order snapshots)
- (from T6.6 review) **P3 — JavaScript clients can round large plan values.** The generated TypeScript types use `number` for prices, quotas, and sort orders that can exceed `Number.MAX_SAFE_INTEGER` in magnitude. **Deferred in H3b.** H2b needs to define a shared plan API representation and how to handle existing large values before the web apps can display them accurately. (deferred: changing legacy prices, quota values, and sort orders needs a coordinated wire format for the public catalog, both panels, and saved order snapshots)
- (from T6.6 review) **P3 — Migration 0006 fails on legacy JSON null in plan features.** Handle unexpected JSON shapes explicitly and identify the affected plan in the migration error. Migration 0006 handles JSON null and identifies a plan with invalid features. (resolved in H6c)
- (from T6.5 review) **P3 — A later manual update can erase the result an earlier browser is waiting for.** Retain terminal results by attempt ID for at least the polling window. **Deferred to H2b/H4a.** The updater needs to persist outcomes by attempt ID so the browser can retrieve the correct one. (deferred: per-attempt results need privileged updater records with bounded retention and compatibility across release switches)
- (from T6.5 review) P3 — A license block at updater startup reaches the admin UI as a generic command error without the recorded reason. **Deferred to H2b/H4a.** The updater and agent must correlate a start failure with its recorded license outcome before the browser can show it. (deferred: the updater and agent need a trusted receipt correlated to the failed start before the API can disclose its license refusal)
- (from T5.5 review) P3 — The mail diagnostic reads `lpanel.conf` while systemd also loads `secrets.env`. SMTP overrides in `secrets.env` can make the diagnostic test a different relay from the worker. The merged CLI uses the shared installed settings loader. (resolved in H2b)
- (from T5.5 review, resolved in H2a) **P2 — Existing administrators with non-ASCII mailbox names cannot recover their passwords by email.** I created an administrator using the `HEAD` implementation, queued a reset with the current code, and confirmed that the worker marked the message permanently failed before contacting SMTP. This also affects relays that support SMTPUTF8. Support delivery to existing addresses or provide a supported way to update them while retaining the administrator account. [admin.py:16](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/services/admin.py:16) · [mailer.py:59](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/services/mailer.py:59) · [mailer.py:210](/root/LPanel/lanes/api/LPanel-OSS/api/lpanel/services/mailer.py:210) · [RFC 6531](https://www.rfc-editor.org/rfc/rfc6531.html)
- (from T6.4) Reconcile the site API's recorded certificate status with certificates installed or renewed directly by the agent, including scheduled renewal and alias-driven reissuance. **Deferred in H2b.** The agent needs to expose the installed certificate generation and expiration so SQLite can reconcile renewals and alias-driven reissuance without racing an issuance job. (deferred: certificate generation and expiration need an agent read contract that can distinguish renewal, alias changes, and in-flight issuance)
- (from T6.4 review, for T6.2) **P3 — A same-second site replacement can inherit an old SSL job.** Give recreated sites a non-reusable identity when adding site creation and deletion. Site IDs use the existing non-reusable sequence. (resolved in H2b)
- (from T6.4 review) **P3 — Reconciliation discards the original issuance error.** Preserve the sanitized error when receipt recovery confirms that the agent did not install a certificate for the job. (resolved in H2b)
- (from T6.6 review) **P3 — JavaScript clients can round large plan values.** The generated TypeScript types use `number` for prices, quotas, and sort orders that can exceed `Number.MAX_SAFE_INTEGER` in magnitude. Use JavaScript-safe bounds or transport larger values as decimal strings. **Deferred in H2b.** New writes enforce JavaScript-safe bounds. Existing larger values still need an exact wire representation across the public catalog and saved order snapshots. (deferred: changing legacy prices, quota values, and sort orders needs a coordinated wire format for the public catalog, both panels, and saved order snapshots)
- (from T6.6 review) **P3 — Migration 0006 fails on legacy JSON null in plan features.** Handle unexpected JSON shapes explicitly and identify the affected plan in the migration error. (resolved in H2b)
- (from T6.5 review) **P3 — A later manual update can erase the result an earlier browser is waiting for.** Retain terminal results by attempt ID for at least the polling window. **Deferred in H2b.** H4a owns root-published per-attempt terminal records, bounded retention, and compatibility across release switches. (deferred: per-attempt results need privileged updater records with bounded retention and compatibility across release switches)
- (from T6.5 review) P3 — A license block at updater startup reaches the admin UI as a generic command error without the recorded reason. **Deferred in H2b.** The updater and agent need a correlated failure receipt for the attempt that failed before systemd readiness. Reading the last global status could report another attempt's refusal. (deferred: the updater and agent need a trusted receipt correlated to the failed start before the API can disclose its license refusal)
- (from T12.3) The existing installer passes the license key in the arguments to `jq` while building the activation request. Pass the key on stdin to keep it out of process listings.
- (from T12.3 review) P3 — Match the account portal's 16 KiB request-body limit in the fake licensing endpoints and return HTTP 422 for larger bodies.
- (from T12.3 review) P3 — Derive the expected fingerprint independently from the disposable VM's machine ID and DMI product UUID before comparing it to the installed configuration and signed token.
- (from T6.5 review) **P3 — A later manual update can erase the result an earlier browser is waiting for.** Retain terminal results by attempt ID for at least the polling window. **Deferred to H2b.** Retention requires an attempt-specific status reader and cleanup policy across the updater and API polling endpoint. (deferred: per-attempt results need privileged updater records with bounded retention and compatibility across release switches)
- (from T6.5 review) P3 — A license block at updater startup reaches the admin UI as a generic command error without the recorded reason. **Deferred to H2b/H3a.** The updater already writes the refusal before exiting. The API and admin UI need to surface it when readiness fails before a polling attempt starts. (deferred: the updater and agent need a trusted receipt correlated to the failed start before the API can disclose its license refusal)
- (from T12.3) The existing installer passes the license key in the arguments to `jq` while building the activation request. Pass the key on stdin to keep it out of process listings. (resolved in H4a)
- (from T12.3 review) P3 — Match the account portal's 16 KiB request-body limit in the fake licensing endpoints and return HTTP 422 for larger bodies. **Deferred to H2a.** The limit belongs to the fake portal's HTTP request handling and shared license contract tests.
- (from T12.3 review) P3 — Derive the expected fingerprint independently from the disposable VM's machine ID and DMI product UUID before comparing it to the installed configuration and signed token. The VM test independently hashes the machine ID and optional DMI UUID and checks both the configuration and signed token. VM execution remains part of T9.4. (resolved in H4a)
- (from T12.1 review, for G/T6.x merge) Apply `require_license_active()` to every create route (accounts, sites, databases, SSL issue, plans, signups, orders) when the M6 lanes are merged, and test HTTP 402 per route. The merged API enforces the license on resource creation, with HTTP 402 coverage. (resolved in H6c)
- (from T12.1 review) P3 — Persist the first scheduled license refresh time so repeated API restarts cannot postpone the first daily check. The API persists its first deadline, tested across restart. (resolved in H6c)
- (from T12.1 review) P3 — Each successful renewal keeps a token snapshot. Add bounded retention.
- (from T12.1 review, for G/T6.x merge) Apply `require_license_active()` to every create route (accounts, sites, databases, SSL issue, plans, signups, orders) when the M6 lanes are merged, and test HTTP 402 per route. Verified the merged create guards and HTTP 402 coverage, including signup confirmation and hosting order approval. (resolved in H2a)
- (from T12.1 review) P3 — Persist the first scheduled license refresh time so repeated API restarts cannot postpone the first daily check. The API persists the first deadline in its display status file and restores it on startup. (resolved in H2a)
- (from T12.1 review) P3 — Each successful renewal keeps a token snapshot. Add bounded retention. **Deferred in H2a.** The privileged agent creates these backups. Retention needs to preserve snapshots for incomplete rollback and handle the legacy backup layout.
- (from T5.5 review, resolved in lane B fix) P2 — A recipient parsing exception can stop all queued mail. Isolate delivery failures per row and restart the worker after unexpected exits.
- (from T5.5 review, resolved in lane B fix) **P3 — A malformed SMTP hostname can stop the worker and consume a delivery attempt.** I confirmed that a hostname with an overlong DNS label passes relay validation, raises an uncaught `UnicodeError`, and leaves the message in `sending`. Validate the hostname before claiming mail and report the same configuration error in the CLI diagnostic. [mailer.py:69](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/services/mailer.py:69) · [mailer.py:206](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/services/mailer.py:206) · [mailer.py:248](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/services/mailer.py:248)
- (from T6.1) Add an agent operation for applying a new plan's filesystem quota to an existing account. Account creation applies the initial quota.
- (from T6.1) Add durable reconciliation for suspension operations interrupted after the agent applies the change and before SQLite commits. Retrying the original suspension can reconcile the current state. (deferred: automatic reconciliation requires a durable agent suspension receipt or inspection contract)
- (from T6.1 review, for T12.1) Apply restricted-license enforcement to account creation. The admin route has an HTTP 402 regression test. (resolved in H2a)
- (from T6.1 review) P3 — Reject exhaustion of the signed SQLite account ID sequence before provisioning a Unix account. Account provisioning checks ID exhaustion before dispatch. (resolved in H6c)
- (from T6.1 review) P3 — Bound the persistent account lock files created for failed requests and deleted accounts while preserving a shared inode for concurrent operations. (deferred: lock retirement needs a version-compatible transition across API and CLI processes so competing callers cannot hold different inodes)
- (from T6.1) Add an agent operation for applying a new plan's filesystem quota to an existing account. Account creation applies the initial quota. **Deferred in H2b.** Quota changes need a verified agent operation that can restore the previous quota if the plan change fails.
- (from T6.1) Add durable reconciliation for suspension operations interrupted after the agent applies the change and before SQLite commits. Retrying the original suspension can reconcile the current state. **Deferred in H2b.** The agent needs a suspension receipt or an inspection API so the panel can distinguish an applied operation from an interrupted request before reconciling SQLite. (deferred: automatic reconciliation requires a durable agent suspension receipt or inspection contract)
- (from T6.1 review, for T12.1) Apply restricted-license enforcement to account creation. The existing account API test verifies HTTP 402. (resolved in H2b)
- (from T6.1 review) P3 — Reject exhaustion of the signed SQLite account ID sequence before provisioning a Unix account. (resolved in H2b)
- (from T6.1 review) P3 — Bound the persistent account lock files created for failed requests and deleted accounts while preserving a shared inode for concurrent operations. **Deferred in H2b.** Changing lock names or unlinking a file while a caller can hold its inode can split ownership. The lock transition needs to cover older CLI and API processes. (deferred: lock retirement needs a version-compatible transition across API and CLI processes so competing callers cannot hold different inodes)
- (from T6.1 review, resolved in lane B fix) **P2 — A second create can bind an already-provisioned Unix account to a different client.** If provisioning succeeds and the reply or final SQLite commit fails, the panel retains an audit row but no account record. A later create for the same username and disk quota can specify a different client. The agent returns success for the existing Unix account, and the API records the second client as its owner. Persist the intended owner alongside the pending creation and require retries to match it. [API creation](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/services/accounts.py:119) · [Agent retry behavior](/root/LPanel/lanes/api/Lpanel-OSS/agent/crates/agent/src/account.rs:214)
- (from T6.1 review) **P3 — A failure before dispatch can leave a live account marked `deleting`.** The API commits the pending flag before connecting to the agent. When connection setup fails before any request is sent, the account stays pending and plan or suspension changes return `409`. Distinguish pre-dispatch failures from uncertain outcomes and restore the previous pending state for confirmed pre-dispatch failures. The read-only workspace prevented appending this follow-up to `PLAN.md`. [Pending state](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/services/accounts.py:233) · [Connection and send](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/agent.py:105) (resolved in H2b)
- (from T6.2 review, for T6.5) P3 — Preserve the site-create request marker when rebuilding a hosted vhost. Applying a rebuild before the API reconciles a lost create reply can remove the receipt for that creation. The rebuild refuses to run while a site operation is pending, preserving the existing receipt. (resolved in H2b)
- (from T6.2 review) P3 — An expired site dispatch window returns HTTP 422. Return a retryable timeout status when a valid request expires while connecting or waiting for the agent's configuration lock. (resolved in H2b)
- (from T6.3 review, resolved in lane B fix) P3 — Agent-side database deadlines return HTTP 502 while API-side deadlines return HTTP 504.
- (from T6.3 review, for T12.1) Apply restricted-license enforcement to database creation. The admin and client routes have HTTP 402 regression coverage. (resolved in H2a)
- (from T6.3 review, for T12.1) Apply restricted-license enforcement to database creation. The existing database API test verifies HTTP 402. (resolved in H2b)
- (from T6.3 review, resolved in lane B fix) **P2 — Administrators cannot rotate database credentials while an account is suspended.** `reset-password` returns `409` before calling the agent. Suspension disables hosted sites and the Unix login while the MariaDB login stays usable. An administrator responding to leaked credentials must reactivate the hosted sites to rotate the password through the panel. Allow password rotation while suspended and keep the account-deletion guard. [API suspension check](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/services/databases.py:394) · [Agent suspension behavior](/root/LPanel/lanes/api/Lpanel-OSS/agent/crates/agent/src/account.rs:359) · [T6.3 requirements](/root/LPanel/lanes/api/Lpanel-OSS/PLAN.md:269)
- (from T6.3 review) **P3 — Account cleanup can leave orphaned provisioning receipts.** When the schema is already gone and its login remains, account cleanup drops the login but clears receipts only for schemas in its inventory. Remove receipts for the account namespace when cleanup finishes. The read-only workspace prevented adding this T6.3 follow-up to `PLAN.md`. [database.rs:876](/root/LPanel/lanes/api/Lpanel-OSS/agent/crates/agent/src/database.rs:876) · [database.rs:898](/root/LPanel/lanes/api/Lpanel-OSS/agent/crates/agent/src/database.rs:898) · [MariaDB `DROP DATABASE`](https://mariadb.com/docs/server/reference/sql-statements/data-definition/drop/drop-database)
- (from T13.1 review) P3 — Enforce the phpMyAdmin archive size limit during downloads on Debian 12, including when the vendor does not advertise the response length.
- (from T13.1 review) P3 — Recover a phpMyAdmin pool when an old PHP-FPM package leaves its configuration directory behind and a working default FPM is installed.
- (from T13.1 review, for T13.2) P3 — Keep the one-time sign-on token out of nginx logs. Use query-free logging for the token exchange. Keep PHP admission fail-closed when adding access for admins whose session cookies belong to the admin domain. **Deferred in H4b.** T13.2 owns the token exchange and its admin admission path.
- (from T13.1 and H4b reviews) Buffer authorized phpMyAdmin uploads so chunked requests reach FastCGI with the decoded `CONTENT_LENGTH`. nginx terminates uploads at a 30-second total deadline and releases their connection slots. New panel installs enable the nginx Lua module. Activation defers the release switch when phpMyAdmin is installed and nginx Lua support cannot be verified. Renders require a valid Lua-backed candidate for installed copies. (resolved in H4b)
- (from T13.1 review) P3 — Interrupted phpMyAdmin staging leaves `.stage-*` archives and trees that later installs never reclaim (phpmyadmin.rs ~90).
- (from T13.2 review) P3 — Record the launch IP on the phpMyAdmin exchange audit when it differs from the session login IP. (resolved in H2b)
- (from T13.2 review) P3 — Remove the phpMyAdmin router’s import-order dependency so it can be imported before the admin router. Importing the router directly works in the merged code. (resolved in H2b)
- (from T13.2 review, resolved in T13.2) P3 — Treat a PHP session storage warning as a failed sign-on instead of sending a success redirect.
- (from T14.1 review) P3 — Reclaim abandoned tool staging directories after a crash, preserving any referenced by a pending journal (tools.rs).
- (from T14.1 review, for T14.2) P3 — Use a dedicated long RPC timeout for `tools.ensure` and `appinstall.run`. The installer has a 150-second budget and the default AgentClient timeout is 35 seconds.
- (from T12.2 review, resolved in T12.2) Closed signups return HTTP 403 before the API reads or parses the request body.
- (from T12.2 review, for T6.7, extends the T5.5 mail worker follow-up) Refuse signup while the mail worker is disabled, including when `LPANEL_SMTP_FROM` is blank. Verified sender and relay configuration checks in the signup route. (resolved in H2a)
- (from T12.2 review, resolved in T12.2) Failed license status polls preserve the last known status and banner and indicate the refresh failure.
- (from T12.2 review, resolved in T12.2) The License page shows the subscription end and the signed token expiry as separate dates.
- (from T12.2 review, for T6.7) Declare the required signup `X-CSRF-Token` header in the live OpenAPI contract for generated clients. Verified the required header in OpenAPI. (resolved in H2a)
- (from T12.2 review, for T6.7) Let the verified mailbox owner set the initial password. Never activate a password chosen before verification. Verified password setup at token redemption. (resolved in H2a)
- (from T12.2 review, for T6.7) Keep email addresses, plans and domains available while a signup is unverified. A new submission for the same email replaces the unverified submission and sends a fresh link. Verified pending signups and link replacement. (resolved in H2a)
- (from T12.2 review, for T6.7) Snapshot the reviewed plan terms and reject confirmation if they change. Verified confirmation rejects changed terms. (resolved in H2a)
- (from T12.2 review, for T6.7) Rate-limit signup confirmation and serialize token consumption. Confirmation hashes outside the SQLite write transaction and rechecks the link under the write lock. (resolved in the H2a follow-up)
- (from T12.2 review, for T6.7) Purge expired pending signups on a timer. Verified the existing cleanup worker. (resolved in H2a)
- (from H1 security review) P3 — A detached renewal batch can outlast the CLI's six-hour timeout and overlap a later daily run. Bound its runtime in the agent and allow one scheduled batch at a time.
- (from T12.2 review, for T6.7) Declare the required signup `X-CSRF-Token` header in the live OpenAPI contract for generated clients. The signup test checks the generated header contract. (resolved in H6c)
- (from T12.2 review, for T6.7) Let the verified mailbox owner set the initial password. Never activate a password chosen before verification. The confirmation tests cover the mailbox owner's initial password. (resolved in H6c)
- (from T12.2 review, for T6.7) Keep email addresses, plans and domains available while a signup is unverified. A new submission for the same email replaces the unverified submission and sends a fresh link. The signup tests cover replacing an unconfirmed submission. (resolved in H6c)
- (from T12.2 review, for T6.7) Snapshot the reviewed plan terms and reject confirmation if they change. The confirmation tests reject changed plan terms. (resolved in H6c)
- (from T12.2 review, for T6.7) Rate-limit signup confirmation and serialize token consumption before password hashing. Confirmation is rate-limited, and the write transaction rechecks the token after hashing. (resolved in H6c)
- (from T12.2 review, for T6.7) Purge expired pending signups on a timer. The signup cleanup test exercises timed expiration. (resolved in H6c)
- (from H1 security review) P3 — A detached renewal batch can outlast the CLI's six-hour timeout and overlap a later daily run. Bound its runtime in the agent and allow one scheduled batch at a time. **Deferred in H2b.** The agent must own a single scheduled-batch lock and deadline because it can keep working after the CLI disconnects.
- (from H1 security review) P3 — ACME chain validation accepts junk between PEM certificates. Require the next certificate's opening boundary immediately after optional whitespace.
- (from H1 security review) P3 — An unmanaged, unincluded `.off` file with an incomplete directive can abort rebuild preview and apply. Apply strict parsing to active or explicitly included configs.
- (from H1 security review) P3 — ACME renewal can install a certificate before its validity starts. Check both `not_before` and `not_after` before staging the replacement. **Deferred in H1.** The security review fix covers blocking findings.
- (from H1 review, resolved in H1 follow-up 874994f) **P2 — A PHP version switch restarts an active destination service.** The new missing-source branch requests `start`, and `apply_verified` turns that into `restart` when the destination is already active. This can terminate in-flight requests across every pool on that version. Use the existing verified reload path for an active destination and start it only when inactive, as H1’s regression test covers only the inactive case. [site.rs](/root/LPanel/lanes/h1/Lpanel-OSS/agent/crates/agent/src/site.rs:389) · [config_txn.rs](/root/LPanel/lanes/h1/Lpanel-OSS/agent/crates/agent/src/config_txn.rs:3055) · [site/tests.rs](/root/LPanel/lanes/h1/Lpanel-OSS/agent/crates/agent/src/site/tests.rs:1778) · [PLAN.md](/root/LPanel/lanes/h1/Lpanel-OSS/PLAN.md:180) · [PHP-FPM signal behavior](https://github.com/php/php-src/blob/master/sapi/fpm/php-fpm.8.in) · [systemd stop and restart signals](https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html#RestartKillSignal=) (resolved in H1)
- (from H1 review, resolved in H1 follow-up 874994f) **P3 — Finished account cleanup can regain a MariaDB dependency on retry.** H1 records `Complete` after checking residual grants, but every later retry treats that checkpoint as potentially legacy. If home cleanup spans multiple calls and MariaDB is unavailable during the final call, the deletion record stays pending even though SQL cleanup already passed. Store a distinct checkpoint for grant-verified completion and recheck only legacy records. [account.rs](/root/LPanel/lanes/h1/Lpanel-OSS/agent/crates/agent/src/account.rs:625) · [database.rs](/root/LPanel/lanes/h1/Lpanel-OSS/agent/crates/agent/src/database.rs:780) (resolved in H1)
- (from T6.8 review) P3 — Client resource lists hide pending provisioning state. **Deferred in H3b.** H2b owns the site and database API changes that expose pending operations while continuing to reserve quota. The client tables display the pending action from the quota-reserving records. (resolved in H6c)
- (from T6.8 review) P3 — Revoking a domain can block a client's retry when the original site creation succeeded but its reply was lost. Allow a receipt-only retry after revocation. The client API tests cover receipt-only recovery after a revoked assignment. (resolved in H6c)
- (from T6.8 review) P3 — Add owner-scoped database password reset so clients can recover credentials after a lost create response. The client panel calls the owner-scoped reset endpoint and reuses the protected credential display. (resolved in H6c)
- (from T6.7 review) P3 — Paginate the admin orders list so each request reads and serializes a bounded number of rows. **Resolved in H3a.** The endpoint returns at most 50 rows and supplies the cursor in a response header.
- (from T6.8 review) P3 — Add owner-scoped database password reset so clients can recover credentials after a lost create response. **Deferred in H3b.** H2b owns the client API operation and authorization needed by the recovery UI. The client panel and API tests cover password recovery. (resolved in H6c)
- (from T6.7 review) P3 — Paginate the admin orders list so each request reads and serializes a bounded number of rows. The admin order tests cover the bounded cursor. (resolved in H6c)
- (from T6.7 review) P3 — Paginate the admin orders list so each request reads and serializes a bounded number of rows. The API and admin view use an ID cursor with a bounded page size. (resolved in H2a)
- (from T6.8 review) P3 — Client resource lists hide pending provisioning state. Expose the pending operation for sites and databases while continuing to reserve quota. Client panel presentation belongs to H3b. (resolved in H2b)
- (from T6.8 review) P3 — Revoking a domain can block a client's retry when the original site creation succeeded but its reply was lost. Allow a receipt-only retry after revocation. (resolved in H2b)
- (from T6.8 review) P3 — Add owner-scoped database password reset so clients can recover credentials after a lost create response. The client panel button belongs to H3b. (resolved in H2b)
- (from T6.7 review) P3 — Paginate the admin orders list so each request reads and serializes a bounded number of rows. (resolved in H2b)
- (from T6.7 second follow-up, resolved in T8.5b) Verified clients with a rejected first order can submit a replacement from the authenticated client panel without an existing hosting account.
- (from T6.7 review) Pending signups no longer hold plan references, and the cleanup timer removes expired submissions (resolved in T6.7 follow-up).
- (from T6.7 review) Confirmation compares the saved plan identity and terms with the current published plan (resolved in T6.7 follow-up).
- (from T6.7 review) Confirmed pre-dispatch failures release account reservations, and uncertain requests retain their original intent (resolved in T6.7 follow-up).
- (from T12.2 review, for T6.7) The mailbox owner sets the initial password during confirmation (resolved in T6.7 follow-up).
- (from T12.2 review, for T6.7) Unconfirmed signups reserve no email, plan or domain. A fresh submission replaces the previous link (resolved in T6.7 follow-up).
- (from T12.2 review, for T6.7) Confirmation is rate-limited by IP and email. The write transaction rechecks the token after hashing and serializes redemption. (resolved in the H2a follow-up)
- (from T12.2 review, for T6.7) Signup returns 503 while the sender is blank (resolved in T6.7 follow-up).
- (from T12.2 review, for T6.7) A timer purges expired pending signups (resolved in T6.7 follow-up).
- (from T12.2 review, for T6.7) The generated signup contract requires `X-CSRF-Token`, addressing the T6.7 review finding (resolved in T6.7 follow-up).
- (from T12.2 review, for T6.7) Signup checks the license and the local signups setting. The route marks where to wire `require_signups_open` at merge (resolved in T6.7 follow-up).
- (from T7.1a review) P3 — Escape tabs and newlines in `plan list` names so each plan occupies one row. The CLI escapes line breaks and tabs in plan output. (resolved in H6c)
- (from T7.1a review) P3 — Use the installed settings loader for manual `ssl renew` so systemd quoting and `secrets.env` overrides resolve the same agent socket as provisioning. Manual renewal uses the installed settings loader. (resolved in H6c)
- (from T7.1a review, resolved in e515dd0) **P2 — The account-deletion test supplies an incomplete agent reply.** The fixture returns only `{"deleted": true}`, while the service also requires the matching `user` field. An in-memory CLI check confirmed exit code 1 with the fixture reply and exit code 0 with the real agent’s reply shape. Add `"user": "tenant"` to the fixture so the test covers successful deletion. [test_cli_provisioning.py](/root/LPanel/lanes/cli/Lpanel-OSS/api/tests/test_cli_provisioning.py:148), [accounts.py](/root/LPanel/lanes/cli/Lpanel-OSS/api/lpanel/services/accounts.py:326), [account.rs](/root/LPanel/lanes/cli/Lpanel-OSS/agent/crates/agent/src/account.rs:649)
- (from T8.5c review) Signup accepts ordinary ASCII labels with internal double hyphens, such as `ab--cd.example.test`, and still validates punycode labels. (resolved in H3b)
- (from T8.5c review) Pending signups expire and do not prevent deletion of the published plan. (resolved in the T6.7 follow-up, verified in H3b)
- (from T8.5c review) A mailbox owner can replace unconfirmed signup details with a fresh submission. The client panel shows the selected plan terms and primary domain before accepting confirmation. (resolved in the T6.7 follow-up, verified in H3b)
- (from T8.5c review) The public API reports effective signup availability. The landing app shows its closed state on signup deep links when the license is restricted. (verified in H3b)
- (from T8.5c review) P3 — Align signup domain validation with the agent for ASCII labels with hyphens in positions three and four, such as `ab--cd.example.test`. Ordinary ASCII labels may contain interior double hyphens. Encoded international labels still undergo IDNA validation. (resolved in H2a)
- (from T8.5c review) P3 — Expire abandoned, unverified signup orders and release their plan references so admins can delete the affected plans. Migration 0016 removes legacy unverified reservations. New pending signups expire without a plan reference. (resolved in H2a)
- (from T8.5c review, resolved: duplicate backend dropped; T6.7 resubmission replaces pending signups, 8736a57) **P2 — An unauthenticated signup can lock in another person’s order details.** The first signup for an email address stores the submitted name, plan, and primary domain before mailbox verification. A later signup by the mailbox owner returns `202` and silently discards their details. The verification page asks only for a password, so completing verification leaves the original order attached to the now-verified account. Require the mailbox owner to confirm or replace the order details when redeeming the token. [Signup persistence](/root/LPanel/lanes/landing/Lpanel-OSS/api/lpanel/services/signup.py:88) · [Token redemption](/root/LPanel/lanes/landing/Lpanel-OSS/api/lpanel/services/auth.py:304) · [Verification form](/root/LPanel/lanes/landing/Lpanel-OSS/web/src/panel/views/VerifyEmailView.vue:50) Verified that a new submission replaces the pending details and the mailbox owner reviews them before confirming. (resolved in H2a)
- (from T8.5c review) **P3 — The landing page offers signup while a restricted license blocks it.** `/api/public/site` reports the admin toggle as `signups_open`, so visitors can fill in the form and only learn that signup is unavailable after the POST returns `402`. Expose effective signup availability so the landing page can show the closed state up front. [Site settings response](/root/LPanel/lanes/landing/Lpanel-OSS/api/lpanel/routers/public/__init__.py:51) · [Signup form gate](/root/LPanel/lanes/landing/Lpanel-OSS/web/src/landing/PlanView.vue:36) Verified effective availability in `/api/public/site` and HTTP 402 for direct signup. (resolved in H2a)
- (from T9.3) P3 — Remove Lpanel's saved deploy hook from its Certbot renewal profiles during uninstall while retaining the certificates and renewal profiles.
- (from T7.1b review) P3 — Check whether a PHP-FPM service unit exists before treating a remaining `/etc/php/<version>/fpm` directory as an installed version. Doctor checks PHP-FPM unit availability. (resolved in H6c)
- (from T7.1b review, extends the T8.2 updater follow-up) P3 — Have `doctor` detect when `updating` remains after an automatic update has stopped. The doctor test covers stale updating status after the process exits. (resolved in H6c)
- (from T7.1b review) **P2 — `doctor` can report a healthy agent socket that the API cannot use.** The probe runs as root before the CLI switches to `lpanel`. A root-only socket can pass the ping while every API request to the agent fails. The previous `doctor` checked the socket after dropping privileges. I reproduced the false success with a permission mock. Run the ping as `lpanel` and keep root privileges for `nginx -t`. [Probe order](/root/LPanel/lanes/cli2/Lpanel-OSS/api/lpanel/cli.py:346) · [Agent ping](/root/LPanel/lanes/cli2/Lpanel-OSS/api/lpanel/services/doctor.py:56) · [API service identity](/root/LPanel/lanes/cli2/Lpanel-OSS/packaging/systemd/panel/lpanel-api.service:9) (service identity and permission regression coverage resolved in P2 follow-up fix)
- (from T7.1b review) **P2 — A same-schema rollback can strand CLI-approved orders or stop the job worker during recovery.** The CLI queues jobs with null `approver_id` and `ip`. The previous worker rejects both fields. I verified against `HEAD` that a queued job fails without updating the order, leaving it `approved` and ineligible for retry. An interrupted job raises during recovery, where the queue catches only database errors. Preserve a job format the previous worker can read or handle these jobs before switching releases. [Job payload](/root/LPanel/lanes/cli2/Lpanel-OSS/api/lpanel/services/orders.py:52) · [Approval and retry eligibility](/root/LPanel/lanes/cli2/Lpanel-OSS/api/lpanel/services/orders.py:344) · [Worker recovery](/root/LPanel/lanes/cli2/Lpanel-OSS/api/lpanel/services/jobs.py:232) · [Rollback compatibility check](/root/LPanel/lanes/cli2/Lpanel-OSS/scripts/lpanel-activate:698) **Deferred in H2a.** H4a owns rollback compatibility for existing releases. The installer already requires schema compatibility or a matching DB restore. Cross-release job-format handling must preserve local audit attribution and pending provisioning intent. (compatible actor fields and invalid job recovery resolved in P2 follow-up fix)
- (from T7.1b review) **P3 — `doctor` rejects healthy dual-stack DNS.** It compares every A and AAAA answer with one `LPANEL_PUBLIC_IP`. A direct domain with valid IPv4 and IPv6 addresses on the panel fails when either address differs from the configured value. The installer’s direct-domain check accepts the matching IPv4 record. [doctor.py:121](/root/LPanel/lanes/cli2/Lpanel-OSS/api/lpanel/services/doctor.py:121) · [install.sh:554](/root/LPanel/lanes/cli2/Lpanel-OSS/install.sh:554) Doctor DNS tests cover a matching IPv4 address and local IPv6. (resolved in H6c)
- (from T7.1b review) **P3 — CLI settings can resolve to a different database from the API.** The dotenv parser expands `${...}` using the CLI environment, while systemd reads it literally in an `EnvironmentFile` value. I verified the expansion with a custom SQLite path. If both files exist, an order decision can succeed against a different database from the running API. [CLI settings](/root/LPanel/lanes/cli2/Lpanel-OSS/api/lpanel/cli.py:48) · [API environment files](/root/LPanel/lanes/cli2/Lpanel-OSS/packaging/systemd/panel/lpanel-api.service:15) The CLI settings tests cover literal dollar expressions and environment-file precedence. (resolved in H6c)
- (from T8.5a review) P3 — The update status probe briefly takes a shared lock that can cause a concurrent updater start to exit. Use a separate signal to report whether the updater is running. **Resolved in H3a.** The API reads the Linux lock table without acquiring a lock.
- (from T8.5a review) P3 — Large catalogs cannot save plan order when the complete list of plan IDs exceeds the 16 KiB request body limit. **Resolved in H3a.** Bulk reorder accepts up to 256 KiB. Larger requests remain bounded to limit per-request memory and database work.
- (from T8.5a review) P3 — A root-only updater lock can leave **Check now** disabled after an interrupted update. Publish updater liveness through an interface readable by the API service. **Resolved in H3a.** The API checks liveness without opening the lock file.
- (from T8.5a review, resolved: duplicate backend dropped; T6.7 checks the reviewed revision, d44b905) **P2 — An admin can reject an order revision they never reviewed.** Email confirmation can change the plan and domain while keeping the order ID. The rejection form submits only the note, and the API checks only whether the order is pending. Require the reviewed revision on rejection and return `409` when it has changed. [auth.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/auth.py:353) · [OrdersView.vue](/root/LPanel/lanes/admin/Lpanel-OSS/web/src/admin/views/OrdersView.vue:46) · [orders.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/orders.py:259) **Fixed before H3a and verified in H3a.** Existing frontend and API tests cover submitting the reviewed revision and handling a stale decision.
- (from T8.5a review, resolved: duplicate backend dropped; T6.7 reloads plan limits, d44b905) **P2 — Provisioning can apply outdated plan limits.** The worker retains the `Plan` it read at preflight in a session configured with `expire_on_commit=False`. Account and site creation reuse that session, so `db.get()` can pick up the cached disk quota and site limit after an admin has edited the plan. Refresh the plan inside each transaction that reserves a new resource. [orders.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/orders.py:324) · [accounts.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/accounts.py:61) · [sites.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/sites.py:322)
- (from T8.5a review) Admins can delete plans referenced only by abandoned signups or rejected orders. Pending signups expire and rejected orders retain their reviewed terms. (resolved in the T6.7 follow-up, verified in H3b)
- (from T8.5a review) Verified applicants with a rejected first order can submit a corrected order from the client panel. (resolved in T8.5b, verified in H3b)
- (from T8.5b review) Client SSL issuance stays disabled while an administrator-started job is pending. The site exposes pending status separately from the client-visible job link. (resolved in H3b)
- (from T8.5b review) Replacement order options and submissions require a disk quota within the account provisioning range of 1–4,294,967,295 MiB. (resolved in H3b)
- (from T7.1a review) P3 — Escape tabs and newlines in `plan list` names so each plan occupies one row. (resolved in H2b)
- (from T7.1a review) P3 — Use the installed settings loader for manual `ssl renew` so systemd quoting and `secrets.env` overrides resolve the same agent socket as provisioning. (resolved in H2b)
- (from T7.1a review, resolved in e515dd0) **P2 — The account-deletion test supplies an incomplete agent reply.** The fixture returns only `{"deleted": true}`, while the service also requires the matching `user` field. An in-memory CLI check confirmed exit code 1 with the fixture reply and exit code 0 with the real agent’s reply shape. Add `"user": "tenant"` to the fixture so the test covers successful deletion. [test_cli_provisioning.py](/root/LPanel/lanes/cli/Lpanel-OSS/api/tests/test_cli_provisioning.py:148), [accounts.py](/root/LPanel/lanes/cli/Lpanel-OSS/api/lpanel/services/accounts.py:326), [account.rs](/root/LPanel/lanes/cli/Lpanel-OSS/agent/crates/agent/src/account.rs:649) The merged CLI test already includes the matching user field. (resolved in H2b)
- (from T8.5c review) P3 — Align signup domain validation with the agent for ASCII labels with hyphens in positions three and four, such as `ab--cd.example.test`. The signup domain tests cover ASCII labels with internal double hyphens. (resolved in H6c)
- (from T8.5c review) P3 — Expire abandoned, unverified signup orders and release their plan references so admins can delete the affected plans. Migration 0016 and the signup timer tests cover releasing abandoned reservations. (resolved in H6c)
- (from T8.5c review, resolved: duplicate backend dropped; T6.7 resubmission replaces pending signups, 8736a57) **P2 — An unauthenticated signup can lock in another person’s order details.** The first signup for an email address stores the submitted name, plan, and primary domain before mailbox verification. A later signup by the mailbox owner returns `202` and silently discards their details. The verification page asks only for a password, so completing verification leaves the original order attached to the now-verified account. Require the mailbox owner to confirm or replace the order details when redeeming the token. [Signup persistence](/root/LPanel/lanes/landing/Lpanel-OSS/api/lpanel/services/signup.py:88) · [Token redemption](/root/LPanel/lanes/landing/Lpanel-OSS/api/lpanel/services/auth.py:304) · [Verification form](/root/LPanel/lanes/landing/Lpanel-OSS/web/src/panel/views/VerifyEmailView.vue:50)
- (from T8.5c review) **P3 — The landing page offers signup while a restricted license blocks it.** `/api/public/site` reports the admin toggle as `signups_open`, so visitors can fill in the form and only learn that signup is unavailable after the POST returns `402`. Expose effective signup availability so the landing page can show the closed state up front. [Site settings response](/root/LPanel/lanes/landing/Lpanel-OSS/api/lpanel/routers/public/__init__.py:51) · [Signup form gate](/root/LPanel/lanes/landing/Lpanel-OSS/web/src/landing/PlanView.vue:36) The API and landing tests cover closed signup on a restricted license. (resolved in H6c)
- (from T7.1b review) P3 — Check whether a PHP-FPM service unit exists before treating a remaining `/etc/php/<version>/fpm` directory as an installed version. (resolved in H2b)
- (from T7.1b review, extends the T8.2 updater follow-up) P3 — Have `doctor` detect when `updating` remains after an automatic update has stopped. (resolved in H2b)
- (from T7.1b review) **P3 — `doctor` rejects healthy dual-stack DNS.** It compares every A and AAAA answer with one `LPANEL_PUBLIC_IP`. A direct domain with valid IPv4 and IPv6 addresses on the panel fails when either address differs from the configured value. The installer’s direct-domain check accepts the matching IPv4 record. [doctor.py:121](/root/LPanel/lanes/cli2/Lpanel-OSS/api/lpanel/services/doctor.py:121) · [install.sh:554](/root/LPanel/lanes/cli2/Lpanel-OSS/install.sh:554) When the configured IPv4 address matches, the diagnostic also accepts IPv6 addresses assigned to the host. (resolved in H2b)
- (from T7.1b review) **P3 — CLI settings can resolve to a different database from the API.** The dotenv parser expands `${...}` using the CLI environment, while systemd reads it literally in an `EnvironmentFile` value. I verified the expansion with a custom SQLite path. If both files exist, an order decision can succeed against a different database from the running API. [CLI settings](/root/LPanel/lanes/cli2/Lpanel-OSS/api/lpanel/cli.py:48) · [API environment files](/root/LPanel/lanes/cli2/Lpanel-OSS/packaging/systemd/panel/lpanel-api.service:15) The merged EnvironmentFile parser preserves dollar expressions and follows systemd's file precedence. (resolved in H2b)
- (from T8.5a review) P3 — The update status probe briefly takes a shared lock that can cause a concurrent updater start to exit. Use a separate signal to report whether the updater is running. (resolved in H2b)
- (from T8.5a review) P3 — Large catalogs cannot save plan order when the complete list of plan IDs exceeds the 16 KiB request body limit. The atomic reorder route has a dedicated 1 MiB limit. (resolved in H2b)
- (from T8.5a review) P3 — A root-only updater lock can leave **Check now** disabled after an interrupted update. Publish updater liveness through an interface readable by the API service. (resolved in H2b)
- (from T8.5a review, resolved: duplicate backend dropped; T6.7 checks the reviewed revision, d44b905) **P2 — An admin can reject an order revision they never reviewed.** Email confirmation can change the plan and domain while keeping the order ID. The rejection form submits only the note, and the API checks only whether the order is pending. Require the reviewed revision on rejection and return `409` when it has changed. [auth.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/auth.py:353) · [OrdersView.vue](/root/LPanel/lanes/admin/Lpanel-OSS/web/src/admin/views/OrdersView.vue:46) · [orders.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/orders.py:259) The current rejection endpoint requires the reviewed revision and tests cover stale decisions. (resolved in H2b)
- (from T8.5a review, resolved: duplicate backend dropped; T6.7 reloads plan limits, d44b905) **P2 — Provisioning can apply outdated plan limits.** The worker retains the `Plan` it read at preflight in a session configured with `expire_on_commit=False`. Account and site creation reuse that session, so `db.get()` can pick up the cached disk quota and site limit after an admin has edited the plan. Refresh the plan inside each transaction that reserves a new resource. [orders.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/orders.py:324) · [accounts.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/accounts.py:61) · [sites.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/sites.py:322) The merged reservation code refreshes the plan inside the write transaction. (resolved in H2b)
- (from T8.5a review) **P2 — An unverified signup can permanently prevent deletion of a published plan.** Signup creates a pending order with a required plan foreign key before mailbox verification. Rejection retains that reference, so admins still receive `409` when deleting the plan, even if the signup was abandoned and no hosting account was created. Provide a way to expire unverified orders and release their plan references. [signup](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/orders.py:102) · [foreign key](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/models.py:129) · [rejection](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/orders.py:259) · [delete conflict](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/plans.py:118) The merged signup flow keeps unconfirmed submissions out of the orders table, and plan deletion detaches legacy unconfirmed rows. (resolved in H2b)
- (from T8.5a review) **P3 — T8.5a: A verified applicant with a rejected first order has no reapplication path.** A new landing signup returns `202` without creating an order or sending an email. An authenticated reapplication path would let the applicant submit a corrected order while preserving the public endpoint’s uniform response. The read-only workspace prevented adding this follow-up to `PLAN.md`. [orders.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/orders.py:92) · [signup response](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/routers/public/__init__.py:131) The authenticated replacement-order tests cover resubmission after rejection. (resolved in H6c)
- (from T8.5b review) P3 — Disable client SSL issuance while an administrator-started request is pending. Expose the site's pending status separately from the client-visible job link. (resolved in H2b)
- (from T8.5b review) P3 — Replacement orders can offer and accept plans with disk quotas outside the 1–4,294,967,295 MiB provisioning range. Reuse the provisioning eligibility check for both listing and submission. The replacement-plan tests cover the provisioning disk quota bounds. (resolved in H6c)
- (from T8.5b review, resolved in T8.5b follow-up) Replacement orders check the site name and alias index at submission. If provisioning fails before any account is created or reserved, the client can submit a corrected order and the admin can edit and retry or reject the failed order.
- (from T14.1 review, resolved in T14.2) P3 — `tools.ensure` and `appinstall.run` use dedicated AgentClient timeouts that cover installation and cleanup.
- (from T14.2 review, resolved in T14.2) P3 — Scheduled jobs log failures when collected during the batch and at its end.
- (from T14.2 review, resolved in T14.2) P3 — Forced account deletion removes the account’s app manifests.
- (from T14.2 review) P3 — When `site.create` reuses a retained quick-app tree with a narrowed document root, return the resolved root used by the nginx vhost.
- (from T14.3 review, for T16.3) P3 — Verify a fresh load-balanced WordPress install against the private MariaDB listener and node-specific grants when T16.3 lands.
- (from T14.3 review) P3 — Rolling back to an agent with the previous strict manifest decoder can block account deletion because it rejects the WordPress manifest field.
- (from T14.5 review) P3 — Repeated fresh Joomla installs share GitHub's unauthenticated API quota for release metadata. Cache verified release metadata to reduce redundant requests.
- (from T14.5 review) **P3 — Deletion after a panel rollback can orphan Joomla receipts.** An older agent deletes the JSON manifest and skips the `.joomla` sidecar. After upgrading again, cleanup still discovers receipts through their JSON manifests, so an orphan can persist indefinitely. [state.rs](/root/LPanel/lanes/l/Lpanel-OSS/agent/crates/agent/src/appinstall/state.rs:102), [state.rs](/root/LPanel/lanes/l/Lpanel-OSS/agent/crates/agent/src/appinstall/state.rs:287)
- (from T14.5 follow-up) P3 — Coordinate managed Joomla updates with live site writes. File publication exchanges a staged copy, and database rollback restores the pre-update dump. Writes to the live site after the snapshots can require reconciliation.
- (from T14.5 follow-up) P3 — Define a retention policy for Joomla trees the recipe engine quarantines after successful updates.
- (from H3a verification, for H2b) P3 — Synchronize the account deletion check in `test_interrupted_mutations_can_retry_without_plaintext_state` with the pending database create. The test relies on a 250 ms agent timeout and intermittently gets HTTP 502 where it expects the in-progress HTTP 409. The test gates the fake agent's response until the deletion check finishes. (resolved in H6c)
- (from H4b review) P3 — The nginx renderer can mistake the second `{` in a value such as `${{PLACEHOLDER}` for a block opener and emit a duplicate `worker_shutdown_timeout`. nginx validation rejects the candidate and preserves the previous configuration. [nginx tokenizer](https://github.com/nginx/nginx/blob/release-1.22.1/src/core/ngx_conf_file.c#L678)
- (from H4b review) P3 — If the initial Cloudflare feed fetch fails during an install with `--skip-ssl`, activation leaves the next attempt to the daily timer. Until a refresh succeeds, proxied users can share rate-limit buckets keyed by Cloudflare edge IPs.
- (from H4b review) P3 — When the initial nginx config is invalid and phpMyAdmin is absent, determine Lua availability from the repaired candidate so the PHP endpoints can be ready for a future phpMyAdmin install. Renders for installed copies already require validation with Lua enabled.
- (from H4b review) P3 — Document the account portal web-socket cutover in both copies of the licensing contract. Set `LPANEL_ACCOUNT_PORTAL_UPSTREAM_WEB=unix:/run/lpanel-account/web.sock` and run `lpanel-system render` as part of the migration.
- (from H4b review, resolved in H4a 60399aa) **P2 — phpMyAdmin can report a successful install while nginx keeps returning HTTP 503.** A legacy panel without phpMyAdmin or nginx Lua can upgrade because the preflight only checks Lua when phpMyAdmin is already installed. The renderer then writes a 503 handler. A later install from Admin → Tools verifies PHP-FPM directly and reports success, while the nginx handler stays disabled. The new `current` symlink also causes subsequent panel updates to hit the Lua preflight. Make the Lua prerequisite explicit before installation succeeds, verify the served endpoint, and cover this upgrade-to-install sequence. [Activation preflight](/root/LPanel/lanes/h4b/Lpanel-OSS/scripts/lpanel-system:354) · [503 handler](/root/LPanel/lanes/h4b/Lpanel-OSS/scripts/lpanel-system:408) · [Install readiness probe](/root/LPanel/lanes/h4b/Lpanel-OSS/agent/crates/agent/src/phpmyadmin.rs:361)
- (from H4b review) **P3 — The Lua preflight rejects valid quoted module paths.** nginx accepts a quoted `load_module` argument, but the line-based check rejects it. An installed phpMyAdmin can therefore block activation or rollback even when `nginx -T` succeeds and Lua is loaded. Use nginx to validate Lua support in the candidate config. [Module check](/root/LPanel/lanes/h4b/Lpanel-OSS/scripts/lpanel-system:350) · [nginx tokenizer](https://github.com/nginx/nginx/blob/release-1.22.1/src/core/ngx_conf_file.c#L654)
- (from H3b review) P3 — The PHP update response can report `ssl_issue_pending: false` while issuance is pending. Use the same status lookup for both responses or expose the flag only on the site list. A PHP change regression test exercises an administrator-started pending SSL job. (resolved in H6c)
- (from H3b review) P3 — After a password reset revokes an existing session, the login screen can still show signed-in navigation from the cached user. Revalidate the session after successful redemption. The client revalidates the cached session after redeeming the reset link. (resolved in H6c)
- (from T9.3) P3 — Move Lpanel’s renewal hook into Certbot’s deploy hooks directory. Migrate legacy lines only after parser verification and remove only the standalone file on uninstall. (resolved in H4a)
- (from H4a review) P3 — An unrelated malformed Certbot renewal profile can stall uninstall after unit removal. Uninstall removes the standalone hook and leaves all renewal profiles in place. (resolved in H4a)
- (from H4a reviews 0–2, resolved in H4a) Verify a maintenance API and candidate nginx configuration before the shared commit point. Restore prior state on 203/EXEC and nginx 502 before commit. Keep the legacy database pointer usable across rollback round trips.
- (from Claude installer review, resolved in H4a) Move account portal web proxying and installed API health to Unix sockets. Use a privileged loopback health port on nodes and pass GitHub and node enrollment secrets outside argv.
- (from Claude installer review, resolved in H4a) Require signed releases by default, protect local media, and pin bundled uv checksums. Publish once the owner provisions the release public key and CI signing secret.
- (from Claude installer review and H4b, resolved in H4a) Authenticate phpMyAdmin archives with the pinned release key, limit requests per client, and verify nginx’s Lua module and phpMyAdmin handler before reporting installation success.
- (from T8.5a review) P3 — The update status probe briefly takes a shared lock that can cause a concurrent updater start to exit. Use a separate signal to report whether the updater is running. The updater liveness signal replaces the status reader’s shared lock. (resolved in H6c)
- (from T8.5a review) P3 — Large catalogs cannot save plan order when the complete list of plan IDs exceeds the 16 KiB request body limit. The bounded bulk reorder endpoints are tested above the ordinary body limit. (resolved in H6c)
- (from T8.5a review) P3 — A root-only updater lock can leave **Check now** disabled after an interrupted update. Publish updater liveness through an interface readable by the API service. The API reads the updater's root-owned liveness FIFO. (resolved in H6c)
- (from T8.5a review, resolved: duplicate backend dropped; T6.7 checks the reviewed revision, d44b905) **P2 — An admin can reject an order revision they never reviewed.** Email confirmation can change the plan and domain while keeping the order ID. The rejection form submits only the note, and the API checks only whether the order is pending. Require the reviewed revision on rejection and return `409` when it has changed. [auth.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/auth.py:353) · [OrdersView.vue](/root/LPanel/lanes/admin/Lpanel-OSS/web/src/admin/views/OrdersView.vue:46) · [orders.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/orders.py:259) Verified that the route rejects a stale revision with HTTP 409. (resolved in H2a)
- (from T8.5a review, resolved: duplicate backend dropped; T6.7 reloads plan limits, d44b905) **P2 — Provisioning can apply outdated plan limits.** The worker retains the `Plan` it read at preflight in a session configured with `expire_on_commit=False`. Account and site creation reuse that session, so `db.get()` can pick up the cached disk quota and site limit after an admin has edited the plan. Refresh the plan inside each transaction that reserves a new resource. [orders.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/orders.py:324) · [accounts.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/accounts.py:61) · [sites.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/sites.py:322) Verified account and site reservations reload the plan in their write transactions. (resolved in H2a)
- (from T8.5a review) **P2 — An unverified signup can permanently prevent deletion of a published plan.** Signup creates a pending order with a required plan foreign key before mailbox verification. Rejection retains that reference, so admins still receive `409` when deleting the plan, even if the signup was abandoned and no hosting account was created. Provide a way to expire unverified orders and release their plan references. [signup](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/orders.py:102) · [foreign key](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/models.py:129) · [rejection](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/orders.py:259) · [delete conflict](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/plans.py:118) Verified migration 0016 releases legacy reservations and the current signup flow keeps plan terms without a foreign key until confirmation. (resolved in H2a)
- (from T8.5a review) **P3 — T8.5a: A verified applicant with a rejected first order has no reapplication path.** A new landing signup returns `202` without creating an order or sending an email. An authenticated reapplication path would let the applicant submit a corrected order while preserving the public endpoint’s uniform response. The read-only workspace prevented adding this follow-up to `PLAN.md`. [orders.py](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/services/orders.py:92) · [signup response](/root/LPanel/lanes/admin/Lpanel-OSS/api/lpanel/routers/public/__init__.py:131) Verified the authenticated replacement flow allows submitting a corrected order. (resolved in H2a)
- (from T8.5b review) P3 — Disable client SSL issuance while an administrator-started request is pending. Expose the site's pending status separately from the client-visible job link. The API scopes job links to the client and reports the site-wide pending flag, which disables issuance in the UI. (resolved in H6c)
- (from T8.5b review) P3 — Replacement orders can offer and accept plans with disk quotas outside the 1–4,294,967,295 MiB provisioning range. Reuse the provisioning eligibility check for both listing and submission. Listing and submission now apply the account-provisioning disk quota bounds. (resolved in H2a)
- (from H2a security review) P3 — Check relay support before accepting signups with an international sender, or restore ASCII local-part validation for the sender. **Deferred in H2a.** This review fix covers the blocking login regression. The common relay validator requires an ASCII sender local part. (resolved in H6c)
- (from H2a security review) P3 — Use a monotonic deadline for license renewal while the API is running and retain the persisted UTC deadline for restarts. **Deferred in H2a.** This review fix covers the blocking login regression. License refresh scheduling uses monotonic elapsed time and persists the UTC deadline. (resolved in H6c)
- (from H2a security review) P2 — Failed manual license checks preserve the pending automatic renewal deadline, including across API restarts. (resolved in H2a)
- (from H2a security review) P3 — Mail outcome retries can delay API shutdown by roughly 90 seconds. Use one elapsed-time budget across the SQLite retries. **Deferred in H2a.** The review fix covers the blocking license renewal regression. The mail outcome retry budget also limits SQLite's busy waits. (resolved in H6c)
- (from H2b security review) P3 — Include pending SSL job status in the client PHP change response as well as the site list. The PHP response and site list report pending issuance, with API tests for both. (resolved in H6c)
- (from H2b security review, for H3a) P3 — Poll updater liveness while the admin update controls are waiting for a running updater to exit. The admin update view tests cover polling liveness while updates run. (resolved in H6c)
- (from H2b security review) P3 — Legacy plan IDs above `2^53−1` block bulk reordering. Carry plan IDs as decimal strings in the admin catalog and reorder request. Wide catalog IDs use decimal strings and round-trip through both reorder endpoints. (resolved in H6c)
- (from T8.2 review) P3 — An updater download failure can leave the status at `updating` and keep the update controls disabled. Verify that the updater has stopped before unlocking the controls. The update controls recover when liveness polling confirms the updater stopped. (resolved in H6c)
- (from T6.1 review) **P3 — A failure before dispatch can leave a live account marked `deleting`.** The API commits the pending flag before connecting to the agent. When connection setup fails before any request is sent, the account stays pending and plan or suspension changes return `409`. Distinguish pre-dispatch failures from uncertain outcomes and restore the previous pending state for confirmed pre-dispatch failures. The read-only workspace prevented appending this follow-up to `PLAN.md`. [Pending state](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/services/accounts.py:233) · [Connection and send](/root/LPanel/lanes/api/Lpanel-OSS/api/lpanel/agent.py:105) The account tests distinguish a confirmed connection failure from uncertain deletion. (resolved in H6c)
- (from T6.2 review, for T6.5) P3 — Preserve the site-create request marker when rebuilding a hosted vhost. Applying a rebuild before the API reconciles a lost create reply can remove the receipt for that creation. Rebuild rejects pending site mutations before dispatch, preserving their receipts. (resolved in H6c)
- (from T6.2 review) P3 — An expired site dispatch window returns HTTP 422. Return a retryable timeout status when a valid request expires while connecting or waiting for the agent's configuration lock. The site tests distinguish expired dispatch from invalid input. (resolved in H6c)
- (from T13.2 review) P3 — Record the launch IP on the phpMyAdmin exchange audit when it differs from the session login IP. The exchange audit test uses a launch IP distinct from the session login IP. (resolved in H6c)
- (from T13.2 review) P3 — Remove the phpMyAdmin router’s import-order dependency so it can be imported before the admin router. The phpMyAdmin router imports successfully in a fresh Python process. (resolved in H6c)
- (from T9.2 review) P3 — A crash after the verified-rollback candidate is removed but before `.pending-update` is cleared can leave a dangling marker. Recovery steps are in [RELEASING.md](docs/RELEASING.md).
- (from T1.4 review) **P2 — Status publication can block security updates.** A publication error before download or activation now aborts the updater under `set -e`. The API user owns the status directory, so an entry the updater cannot replace can prevent both manual and automatic updates. It can also turn `update.check`’s expected exit code into a publication failure. Use the existing best-effort `publish_status` wrapper for these calls. [lpanel-update](/root/LPanel/Lpanel-OSS/scripts/lpanel-update:298) · [lpanel-update](/root/LPanel/Lpanel-OSS/scripts/lpanel-update:343) · [lpanel-update](/root/LPanel/Lpanel-OSS/scripts/lpanel-update:376) · [install.sh](/root/LPanel/Lpanel-OSS/install.sh:970) (best-effort publication verified already fixed by H4a 60399aa)
- (from T1.4 review) **P2 — A failed activation can leave the rollback backup paired with the wrong release.** If A → B succeeds and B → C fails its health check, automatic recovery restores `current` to B but leaves `previous` pointing to B. The new marker write happens only after a successful health check, so the marker still points to A’s database. A subsequent `--rollback --restore-db` can restore A’s data while running B. Restore the prior `previous` pointer on failure and bind the backup marker to its target release. [lpanel-activate](/root/LPanel/Lpanel-OSS/scripts/lpanel-activate:291) · [lpanel-activate](/root/LPanel/Lpanel-OSS/scripts/lpanel-activate:315) · [lpanel-activate](/root/LPanel/Lpanel-OSS/scripts/lpanel-activate:348) (release pointers and backup binding verified already fixed by H4a 60399aa)
- (from T1.4 review) **P2 — A failed database restore can restart the API against an already replaced database.** `restore_db` replaces the live file before removing SQLite sidecars. If cleanup fails, manual rollback restarts the original release even though the live database has already been replaced with an older snapshot. Keep the original database and sidecars recoverable until the restore completes. [lpanel-activate](/root/LPanel/Lpanel-OSS/scripts/lpanel-activate:166) · [lpanel-activate](/root/LPanel/Lpanel-OSS/scripts/lpanel-activate:352) (durable staging and sidecar failure coverage resolved in P2 follow-up fix)
- (from T2.2 review) P3: Add rotation for hosted logs under `/var/log/nginx/domains/`. Debian's stock logrotate rule covers only the top-level nginx logs. Account for worker access when reopening logs under the root-owned 0700 directory. **Deferred in H1.** H4 owns the logrotate package and the nginx log-reopen policy.
- (from T2.3 review) P3: `lpanel-system` holds the config lock during Cloudflare downloads. Fetch first and recheck under the lock.
- (from T2.5 review) P3: The suspension-format check can reject an update after extraction and leave its `$DEST.tmp` directory behind. Clean up the unpacked release on rejection.
- (from T2.8 fix) P3: add an installer test that activating a release without `nginx.service.d/50-lpanel-probe.conf` strips the `recover-nginx --boot` hook and restores the distro ExecStartPre (lpanel-activate ~207).
- (from T3.2 review) P3 — Rolling back during pending cleanup can make the account record unreadable to the previous agent, whose strict decoder rejects the `database_cleanup_lock` field. **Deferred in H1.** H4 owns downgrade compatibility checks. A target-format capability check must preserve pending cleanup before activation switches releases.
- (from T3 follow-up fix) P3: downgrading to a release before per-account database journals while database work or revocation progress is pending leaves state the old agent cannot read; activation rollback should refuse or convert it. **Deferred in H1.** H4 owns release switching. Choose a compatibility marker and how to handle already-pending SQL recovery.
- (from T4.1 review fix) Existing Certbot HTTP-01 lineages with the previous webroot saved in their renewal settings need to be reconfigured for `/var/lib/lpanel-acme`. **Deferred in H1.** H4 owns Certbot lineage migration and preserving the renewal configuration.
- (from T5.5, for T8.2/T8.3) Add panel pages at `/verify-email` and `/reset-password` that read the emailed `#token` fragment and submit it to the auth API with CSRF protection. T8.5c added client email verification with initial password setup. Both panels have fragment-based verification and reset with CSRF coverage. (resolved in H6c)
- (from T13.1 review, for T13.2) P3 — Keep the one-time sign-on token out of nginx logs. Use query-free logging for the token exchange. Keep PHP admission fail-closed when adding access for admins whose session cookies belong to the admin domain.
- (from T13.1 review) P3 — With request buffering off, chunked POST requests can reach PHP-FPM without `CONTENT_LENGTH` and arrive with an empty body (lpanel-system ~378).
- (from T12.2 review, for T6.7, extends the T5.5 mail worker follow-up) Refuse signup while the mail worker is disabled, including when `LPANEL_SMTP_FROM` is blank. Signup tests cover missing and invalid relay configuration. (resolved in H6c)
- (from T12.2 review, for T6.7) Confirmation is rate-limited by IP and email, and token redemption is serialized before hashing (resolved in T6.7 follow-up).

- (from H5 security review) P3 — Show the last database quota check time in the admin directory when displaying cached quota status. (Resolved in H5.)
- (from T14.6a review, resolved in T14.6a) P3 — Make the generated app administrator password recoverable on retry when the original queue response is lost. Tie the credential handoff to the original request.
- (from T14.6a review, resolved in T14.6a) P3 — Preserve the sanitized install failure reason through reconciliation so a confirmed absent install can report the original timeout or configuration failure.
- (from H6c security review) P3 — After SMTP accepts a message, SQLite busy waits can exhaust the outcome write retries before the three-second deadline and cause duplicate delivery. Use the full retry budget and test a writer that releases its lock within that window. Deferred from the H6c blocking-finding fix.
- (from H6c security review) P3 — Leaving the client password reset page during session revalidation can hide navigation for a still-valid session. Test returning to sign-in while the session check is in flight. Deferred from the H6c blocking-finding fix.
