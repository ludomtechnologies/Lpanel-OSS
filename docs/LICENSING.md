# Licensing (SaaS model)

Lpanel is sold as a subscription. Each **panel server** needs a license key from the author's **account portal** (`account.sampleLpanel.com`, a placeholder: set your real domain in `install.sh` → `LPANEL_ACCOUNT_URL_DEFAULT`).

The account portal is a **separate, private project** (`Lpanel-Account`, see its own `AGENTS.md` and `PLAN.md`). This repo only contains the license **client**: the installer step and the panel's license checks.

This document is mirrored verbatim as `Lpanel-Account/docs/CONTRACT.md`. Both repos also carry identical `docs/contract-fixtures/` directories. Update the document and fixtures together in both repos. Account T2.4 and Lpanel T12.3 test the same request/response cases.

## Who's who

| Person | Where | Can do |
|---|---|---|
| **Author** (you) | Separate LPanel-Author back-office (only you) | See every customer, license and server. **Generate keys manually.** Override any subscription: set plan, period, expiry, lifetime, comp/free, suspend, unsuspend. Release a key from its server. Set prices, and turn payments on later. Everything is audit-logged. |
| **Admin** (your customer, a hosting company) | Account portal, customer area | Register, verify email, log in (optional 2FA). See their licenses: key, status, plan, expiry, bound server and last check-in. Subscribe or renew (free for now). Release a key to move it to a new server. Download invoices (later). |
| **Client** (the admin's customer) | The admin's own Lpanel (panel, landing page) | Never sees the account portal. |

## License rules

- **One key = one panel server.** The key is bound on first activation to a **server fingerprint**: `sha256("lpanel:" + /etc/machine-id + ":" + DMI product UUID)`. Reinstalling on the same server gives the same fingerprint and reuses the key. Moving to a new server requires **Release** in the portal. Count customer-initiated releases in a rolling 30 days, strictly after the latest applicable `release_limit_reset` event; the default limit is 3. `users.release_limit_override` overrides it (NULL uses settings). Resets are recorded per affected license; author releases and panel deactivations do not count.
- **The key never changes.** Renewing extends the same key's subscription, and the panel picks it up at its next check (daily, or "Check now").
- **Periods:** monthly, yearly or lifetime. **Free for now**: every plan is priced at 0 and payments are switched off in the author settings. When payments are switched on, the same keys keep working.
- **Renewal:** extend from `max(now, current_period_end)` by calendar periods: monthly +1 month clamped to month end; yearly +1 year (Feb 29 → Feb 28). Lifetime licenses cannot be renewed: the UI hides renewal and the customer API returns 409 `{"code":"lifetime","message":"Lifetime licenses cannot be renewed"}`.
- **Issuance:** only customer self-service creation requires verified email. Author-issued licenses work for invited/unverified users; panel activation never depends on email verification. `users.max_free_licenses_override` overrides the default free-license cap (NULL uses settings). Invite tokens are hashed, single-use and expire after 7 days; acceptance sets the password and verifies email. Verify/reset tokens expire after 1 hour.
- **Additional servers** (Node.js app, PHP web, load balancer) don't need their own key. They join through the panel. The license says how many may be linked (`max_servers`, unlimited for now).
- **Key format:** `LPK-XXXXX-XXXXX-XXXXX-XXXXX`, 19 random Crockford base32 symbols (approximately 95 random bits) plus one Luhn mod-32 check symbol. Alphabet: `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. After normalization, the checksum detects every single-symbol error and every distinct adjacent swap EXCEPT 0↔Z. Swapping identical symbols and formatting/alias changes are not errors. Property tests must assert this exact guarantee and the undetected 0/Z exception.

### Canonical key normalization

Reference (`Lpanel-Account/tools/license_key_reference.py`), installer, API and fixtures use this exact order:

1. Trim the input.
2. Remove all whitespace and dashes.
3. Uppercase.
4. Strip the optional `LPK` prefix.
5. Map O→0, I→1, L→1.
6. Require exactly 20 Crockford symbols with a valid Luhn mod-32 checksum.
7. Format as `LPK-XXXXX-XXXXX-XXXXX-XXXXX`.

The HMAC lookup input is this canonical form. Store `key_hmac` (HMAC-SHA256 with `ACCOUNT_KEY_PEPPER`), `key_encrypted` (AES-GCM with `ACCOUNT_DATA_KEY`) and `key_last5`. Never put plain keys in logs, error messages, audit details or before/after snapshots. Synthetic keys in fixtures are test data only.

## Activation and checks (contract between panel and portal)

All endpoints are on the account portal and use JSON. Remote requests use HTTPS. Author-server bootstrap uses the local API Unix socket before certificate issuance.

These endpoints use no browser session and no CSRF. Authenticate with the key and fingerprint. Rate limits are **10/min per IP and 30/hour per canonical key**, stored in PostgreSQL across API workers (key buckets use HMAC, not plaintext). Requests without a valid client IP share the `unknown` IP bucket. There is no equal-response-time requirement for unknown keys (404) versus wrong fingerprints (409).

Every panel license endpoint returns **503** `{"code":"not_configured","message":"License signing is not configured"}` until a signing key exists. Every error body has exactly `{"code":"...","message":"..."}`; normalize framework validation errors to this envelope. No error echoes a key. Requests and expected responses for every status are in [contract-fixtures](contract-fixtures/README.md).

| HTTP | Code | Applies to | Meaning |
|---|---|---|---|
| 200 | — | all | Endpoint-specific success body |
| 402 | `expired` | activate, refresh | Subscription expired |
| 403 | `suspended` | activate, refresh | Suspended by the author |
| 404 | `unknown_key` | all | Validly formed key is unknown |
| 409 | `fingerprint_mismatch` | all | Active binding belongs to another fingerprint |
| 409 | `not_activated` | refresh, deactivate | No active binding exists |
| 422 | `validation_error` | all | Malformed JSON, invalid key/checksum or invalid request fields |
| 429 | `rate_limited` | all | Either PostgreSQL rate limit exceeded |
| 503 | `not_configured` | all | Signing key has not been configured |

### `POST /api/v1/licenses/activate`

Called by `install.sh`, and by the panel's "Re-activate" button.

```json
{ "key": "LPK-…", "server_fingerprint": "<64 hex>", "hostname": "srv1", "public_ip": "203.0.113.10",
  "panel_domain": "panel.example.com", "version": "0.4.0", "os": "debian 12", "arch": "amd64" }
```

Send `public_ip` as an IPv4 or IPv6 literal, or as `null` when the server's public IP is unknown. The portal uses the effective connection address for rate limits and audit records.

| HTTP | Meaning | Installer message |
|---|---|---|
| 200 | Active, and now bound to this fingerprint (or already was) | continue |
| 402 | Subscription expired | "Renew at the portal, the key stays the same" |
| 403 | Suspended by the author | "Contact support" |
| 404 | Unknown key | "Copy the key again" |
| 409 | Bound to a different fingerprint | "Release it in the portal first" |
| 422 | Invalid input | "Check the key and request fields" |
| 429 | Rate-limited | "Try again in a few minutes" |
| 503 | Signing not configured | "Try again once the portal is configured" |

The 200 body:

```json
{ "status": "active", "license_token": "<compact JWS>",
  "plan": { "id": "yearly", "name": "Yearly", "period": "yearly" },
  "expires_at": "2027-11-27T00:00:00Z", "max_servers": null }
```

`expires_at` is `null` for lifetime licenses.

After configuration/input/rate-limit checks, unknown key returns 404. For a known key, suspended takes precedence over expired; otherwise no active binding creates one, the same fingerprint updates details, and a different fingerprint returns 409. Activate, refresh and release execute in a transaction with `SELECT ... FOR UPDATE` on the license row. A partial unique index on `activations.license_id WHERE released_at IS NULL` prevents two active bindings.

### `POST /api/v1/licenses/refresh`

The panel calls this daily at a random time, plus on "Check now". Body: `{ "key", "server_fingerprint", "version", "stats": { "accounts", "sites", "apps", "servers" } }`. It returns the same shape and status checks as activate, except it never creates a binding: no active activation returns 409 `not_activated`. On success it updates `last_seen_at`, version and stats and issues a fresh token. This is how a renewal reaches the panel.

### `POST /api/v1/licenses/deactivate`

Called when uninstalling with `--purge`. Body: `{"key":"LPK-…","server_fingerprint":"<64 hex>"}`. It frees the key when the fingerprint matches, without the portal's customer release limit, even if expired or suspended. Success is **200 `{"status":"released"}`**. No active activation returns 409 `not_activated`; a different fingerprint returns 409 `fingerprint_mismatch`. Configuration, validation, unknown-key and rate-limit errors follow the common table. It does not return 402 or 403.

### The license token

A compact JWS signed with **Ed25519**. Protected header (the `kid` identifies a release-shipped public key):

```json
{ "alg": "EdDSA", "kid": "account-2026-01" }
```

Claims:

```json
{ "iss": "https://account.sampleLpanel.com", "sub": "<key id>", "fp": "<server fingerprint>",
  "plan": "yearly", "status": "active", "exp_sub": 1827360000, "max_servers": null,
  "iat": 1795000000, "exp": 1797592000 }
```

- `exp_sub` is when the subscription ends (absent for lifetime). For subscriptions, `exp = min(iat + token_lifetime_days, exp_sub + grace_days)`; for lifetime licenses, `exp = iat + token_lifetime_days`. Day settings are converted to seconds for NumericDate claims. **`token_lifetime_days` is capped at 30, a hard ceiling validated in settings.** Thus offline trust never exceeds 30 days from issue or the subscription's grace deadline.
- The panel verifies **offline**, selecting only a public key shipped in its release at `/opt/lpanel/current/packaging/license-keys/<kid>.pem`. Reject missing/unknown or unsafe `kid` values, wrong algorithms/signatures and fingerprint mismatches. Never fetch a verification key from the network. Private signing keys exist only on the portal server and offline recovery copies, never in the DB, logs or backups.
- The panel stores the token in `/etc/lpanel/license.token` and the key in `/etc/lpanel/secrets.env` (`LPANEL_LICENSE_KEY`).

### Signing-key rotation

There is no key-discovery endpoint. Panels trust only release-shipped keys. Coordinate rotation in this order:

1. Generate a new private signing key with a distinct `kid` (file mode 0600), retaining the old active signer.
2. Ship an Lpanel release containing **old + new** public keys in `packaging/license-keys/<kid>.pem`.
3. Wait until refresh stats show panels on that version (or a later version carrying both keys).
4. Switch the portal to sign with the new key and its `kid`.
5. Drop the old public key in a later Lpanel release, after tokens signed with it no longer need to be trusted.

The portal CLI `account signing-key generate|export-public|rotate|status` supports preparation without immediately switching the signer. `status` prints the active key ID when the selector, audit record, and key can be verified. Export the public key into the matching `<kid>.pem`; private keys never enter the public repo.

### Events and audit

The complete set of `license_events` types is `created`, `activated`, `activation_denied`, `refreshed`, `refresh_denied`, `deactivated`, `renewed`, `plan_changed`, `expiry_set`, `extended`, `lifetime_granted`, `suspended`, `unsuspended`, `released`, `release_limit_reset`, `label_changed`, `key_regenerated`, `key_disclosed`, `owner_changed`.

Known-license activation/refresh decisions use their success/denial event types. Panel deactivation uses `deactivated`; customer/author portal release uses `released`. Every license state change and license-related author action writes an event and audit row with actor, before/after values and IP, in the same transaction as the change. Unknown-key attempts go to **audit_log only**, action `license_activation_failed`, endpoint, `key_last5` if parseable and IP; never to `license_events`. Author actions unrelated to a license are audit-only. No snapshot contains the plain key.

Revision `0014` emits a system `owner_changed` event for each license moved from a separate bootstrap owner to the surviving system owner during credential retirement. The event identifies the moved `license_id`. Its `before` and `after` each contain only the numeric `user_id` of the previous and new owner, respectively. `actor_user_id`, `actor_author_id` and `ip` are null. In the same transaction, `audit_log` records `license_owner_changed` with the license ID as the text `target`, the same snapshots in `details.before` and `details.after`, and null `user_id`, `actor_author_id` and `ip`.

## What the panel does with the license

| State | When | Effect |
|---|---|---|
| **Active** | valid token, subscription not ended | everything works |
| **Grace** | valid, unexpired token and subscription ended within `grace_days` (default 7), or portal unreachable while token remains valid and unexpired; never beyond subscription grace | everything works. A yellow banner for admins says "renew at the portal" |
| **Restricted** | grace over, token expired, or a valid token with status `suspended` | **Clients' sites, apps, databases and email keep running.** Admins can still log in and see the License page. Blocked: creating accounts, sites, apps or servers, landing-page signups, and panel updates. A red banner links to the portal |

When the admin renews in the portal, "Check now" (or the next daily check) restores **Active** immediately. Nothing is reinstalled and the key is the same.

Never taking clients' websites offline is deliberate. Your customers' customers did nothing wrong, and a dead site is the fastest way to lose a customer for good.

## Portal implementation and recovery requirements

- Account T0.1 creates the initial Alembic migration for the full portal data model, including unique `users.email`, unique `licenses.key_hmac`, and the active-activation index above. Revision `0014` retires the legacy portal author login and preserves its licenses under a disabled, credential-free system owner.
- The separate back-office uses `lpanel-author author create --email EMAIL` for a fresh author and reads the password from stdin. First author login must enroll TOTP before any author page works. Author sessions expire after 30 minutes idle. `lpanel-author author reset-2fa` clears TOTP, forces re-enrollment and revokes author sessions. Any password change/reset revokes all sessions for that user. Existing legacy installations transfer the author identity on portal revision `0013` before upgrading to `0014`. Persist portal `login_history(id, user_id, ip, user_agent, success, at)`, `users.terms_version` and `users.terms_accepted_at`.
- The planned `deploy/compose.yml` includes a `worker` service running `account worker`: expiry reminders, email outbox with retries/backoff and T6.2 monitoring alerts. Dedupe reminders by `notifications_sent(license_id, kind, period_end)` UNIQUE, committed with outbox insertion. Host cron runs `deploy/backup.sh` for nightly age-encrypted DB backups to S3-compatible storage.
- `ACCOUNT_DATA_KEY`, `ACCOUNT_KEY_PEPPER`, the private signing key and the age identity are **NEVER inside the backup**. Store offline recovery copies in a password manager and on paper. T6.1 must prove database restore, key lookup/decryption, token signing/verification and backup decryption using those offline copies.
- Standalone portal deployment commands use `docker compose --env-file deploy/.env -f deploy/compose.yml`. Create `.env`, run `run --rm api account signing-key generate` (mounted secrets volume, 0600), then run `up -d`. See the Lpanel-Account README for deployment commands. All panel license endpoints return 503 `not_configured` until the signer exists. Configure `ACCOUNT_PANEL_ALERT_EMAIL` in `deploy/.env` or the root-owned co-host `account.env` to receive panel monitoring alerts.

## Author server

The author can host Lpanel and the account/licensing portal on the same server with `install.sh --with-account-portal`. This mode installs Docker and clones the private `Lpanel-Account` repo into `/opt/lpanel-account/src`, using its `deploy/cohost/{install,license,update}.sh` scripts. Nginx, managed by `lpanel-system`, terminates HTTPS for a distinct Account Portal Domain and proxies `/api/` to `unix:/run/lpanel-account/api.sock`. With web socket mode enabled, nginx proxies `/` to `unix:/run/lpanel-account/web.sock`. These are configured in `/etc/lpanel/lpanel.conf` as `LPANEL_ACCOUNT_PORTAL_DOMAIN`, `LPANEL_ACCOUNT_PORTAL_UPSTREAM_API` and `LPANEL_ACCOUNT_PORTAL_UPSTREAM_WEB`.

The co-host API listens only on the Unix socket. The installer passes `--api-socket /run/lpanel-account/api.sock`. Enable the web socket with `--web-socket /run/lpanel-account/web.sock` on co-host install or update. The web container in socket mode has no TCP listener or published port. The deprecated `--web-port` keeps legacy installs on loopback (default `127.0.0.1:8201`). The containers use the numeric GID of the host's nginx group (`www-data` on Debian and Ubuntu). On startup they recreate their sockets as `root:www-data` with mode `0660`, in directories with the same ownership and mode `0750`. Nginx replaces forwarded address and scheme headers with its client address and scheme. The API trusts forwarded headers only on this listener. Customer account endpoints also use a shared `unknown` rate-limit bucket when the client IP is missing or invalid.

Prepare an Ed25519 private signing key in PEM format outside the repo. **Its matching public key must be committed as `packaging/license-keys/<kid>.pem` BEFORE the Lpanel release is tagged**, with `<kid>` matching the portal signer's protected JWS header. The installer checks that the selected release trusts the supplied key and refuses to proceed otherwise. Never commit the private key. The existing offline verification and signing-key rotation rules apply to author installs too.

After downloading `install.sh`, run:

```bash
sudo bash install.sh --with-account-portal \
     --signing-key /root/lpanel-signing.key \
     --account-domain account.example.com --admin-email you@example.com \
     --admin-domain admin.example.com --panel-domain panel.example.com \
     --mail-host mail.example.com --landing-domain example.com
```

All five domains must be distinct and point to the server for certificate issuance. The installer prompts for a GitHub token with read-only Contents access to the private repo, or reads it from `LPANEL_ACCOUNT_GITHUB_TOKEN` in its environment. It stores the token in `/etc/lpanel-account/github.token` and copies the private signing key to `/etc/lpanel-account/secrets/signing.key`, both root-only (0600). Portal configuration lives in `/etc/lpanel-account` and data in `/var/lib/lpanel-account`.

The installer obtains the host license from the portal's root-only `deploy/cohost/license.sh provision-host --fingerprint FP --label LABEL` command. The command uses the disabled system owner on current portals. On older portals that expose only `issue-author`, the installer creates the legacy portal author if needed, then calls `issue-author --email EMAIL --fingerprint FP --label LABEL`. For an existing legacy author with a different address from the panel admin, pass `--author-email EMAIL` explicitly. Provisioning errors stop the install.

Host provisioning reuses bootstrap licenses for the same fingerprint even after plan changes. It records reuse as a `key_disclosed` event and audit row, refuses suspended or expired bootstrap licenses, and asks the operator to resolve multiple live bootstrap bindings. With no existing bootstrap license to reuse, it issues a lifetime author-bootstrap license. The installer then activates through `http://localhost/api/v1/licenses/activate` on `/run/lpanel-account/api.sock` before the public HTTPS certificate exists. It stores the canonical key and signed token in the usual panel locations. Remote activation and refresh use the portal's HTTPS URL. Lifetime licenses have no subscription expiry, and their signed tokens still expire within 30 days and need normal refreshes.

Add `--with-author --author-domain author.example.com` to deploy the private `LPanel-Author` back-office on a distinct host name with a compatible co-hosted portal. On a fresh back-office, run `/opt/lpanel-author/src/deploy/cohost/author.sh create --email EMAIL` as root with the password on stdin. This wrapper invokes `lpanel-author author create`. Use the companion cutover flow to register the new author for portal operations. If you already have a legacy portal author, import that identity while the portal is still on revision `0013`. Upgrade to `0014` after verifying author sign-in with TOTP, management actions and panel refresh and completing the rollback window.

Update the portal separately from Lpanel:

```bash
sudo lpanel-account-update --check   # check the private repo for new commits
sudo lpanel-account-update           # fast-forward and redeploy the portal
```

The updater uses the saved read-only GitHub token and calls `deploy/cohost/update.sh` to build, migrate, restart and health-check the portal. On failure it restores the previous code revision and attempts to redeploy it. Its log is `/var/log/lpanel/account-update.log`.

Run `deploy/cohost/signing-key.sh` from the private account checkout to manage co-host signing keys. It runs the CLI in the API container as the API user and reads the installer-generated `account.env`. Pass `--config-dir DIR` to use a directory other than `/etc/lpanel-account`.

```bash
sudo deploy/cohost/signing-key.sh generate --kid account-2026-02
sudo deploy/cohost/signing-key.sh export-public --kid account-2026-02 > account-2026-02.pem
# Switch after the Lpanel release carrying both public keys has rolled out.
sudo deploy/cohost/signing-key.sh rotate --kid account-2026-02
sudo deploy/cohost/signing-key.sh status
```

**A compromise of this hosting server can expose the private signing key**, allowing an attacker to forge license tokens trusted by released panels. Consider moving the portal to its own VPS later. The migration requires only pointing the existing Account Portal Domain's DNS to that VPS and restoring the portal DB onto a deployment provisioned with the existing secrets from offline recovery copies; panels keep the same portal URL and license keys. The DB backup does not contain the signing key, data key or pepper, so preserve those recovery copies separately as required above.

## The admin opens their site to clients

After installing (license active), the admin:

1. logs in at `https://<admin>/` (`LPANEL_ADMIN_DOMAIN`); clients use `https://<panel>/` (`LPANEL_PANEL_DOMAIN`)
2. sets branding, plans and limits, SMTP sender and terms
3. turns on **"Open signups"**. The landing page shows a "Coming soon" page until this is on.

## Be aware: licensing in an open-source repo

This repo is public (`Lpanel-OSS`), so anyone can fork it and remove the license check. Licensing in open code works as a **commercial agreement, not DRM**. What keeps paying customers paying is what only you provide:
- the official update channel and signed releases
- the quick app installer catalog
- support
- the account portal itself

Options if you want stronger protection:
- keep the license check open but make premium features a separate private add-on (open-core)
- publish under a license that forbids commercial use without a subscription. AGPL plus a commercial license is a common pairing, though AGPL still allows self-hosting.

This is a business and legal decision. Talk to a lawyer about the license text. (I'm not a lawyer.)
