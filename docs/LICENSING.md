# Licensing (SaaS model)

Lpanel is sold as a subscription. Each **panel server** needs a license key from the author's **account portal** (`account.sampleLpanel.com`, a placeholder: set your real domain in `install.sh` → `LPANEL_ACCOUNT_URL_DEFAULT`).

The account portal is a **separate, private project** (`Lpanel-Account`, see its own `AGENTS.md` and `PLAN.md`). This repo only contains the license **client**: the installer step and the panel's license checks.

## Who's who

| Person | Where | Can do |
|---|---|---|
| **Author** (you) | Account portal, author area (role `author`, only you) | See every customer, license and server. **Generate keys manually.** Override any subscription: set plan, period, expiry, lifetime, comp/free, suspend, unsuspend. Release a key from its server. Set prices, and turn payments on later. Everything is audit-logged. |
| **Admin** (your customer, a hosting company) | Account portal, customer area | Register, verify email, log in (optional 2FA). See their licenses: key, status, plan, expiry, bound server and last check-in. Subscribe or renew (free for now). Release a key to move it to a new server. Download invoices (later). |
| **Client** (the admin's customer) | The admin's own Lpanel (panel, landing page) | Never sees the account portal. |

## License rules

- **One key = one panel server.** The key is bound on first activation to a **server fingerprint**: `sha256("lpanel:" + /etc/machine-id + ":" + DMI product UUID)`. Reinstalling on the same server gives the same fingerprint and reuses the key. Moving to a new server requires **Release** in the portal (rate-limited, e.g. 3 per 30 days, which the author can override).
- **The key never changes.** Renewing extends the same key's subscription, and the panel picks it up at its next check (daily, or "Check now").
- **Periods:** monthly, yearly or lifetime. **Free for now**: every plan is priced at 0 and payments are switched off in the author settings. When payments are switched on, the same keys keep working.
- **Additional servers** (Node.js app, PHP web, load balancer) don't need their own key. They join through the panel. The license says how many may be linked (`max_servers`, unlimited for now).
- **Key format:** `LPK-XXXXX-XXXXX-XXXXX-XXXXX`, Crockford base32 (no I, L, O, U). The last group carries a checksum so typos are caught before any network call. The installer accepts lowercase, spaces and missing dashes.

## Activation and checks (contract between panel and portal)

All endpoints are on the account portal, over HTTPS, JSON.

### `POST /api/v1/licenses/activate`

Called by `install.sh`, and by the panel's "Re-activate" button.

```json
{ "key": "LPK-…", "server_fingerprint": "<64 hex>", "hostname": "srv1", "public_ip": "203.0.113.10",
  "panel_domain": "panel.example.com", "version": "0.4.0", "os": "debian 12", "arch": "amd64" }
```

| HTTP | Meaning | Installer message |
|---|---|---|
| 200 | Active, and now bound to this fingerprint (or already was) | continue |
| 402 | Subscription expired | "Renew at the portal, the key stays the same" |
| 403 | Suspended by the author | "Contact support" |
| 404 | Unknown key | "Copy the key again" |
| 409 | Bound to a different fingerprint | "Release it in the portal first" |
| 429 | Rate-limited | "Try again in a few minutes" |

The 200 body:

```json
{ "status": "active", "license_token": "<compact JWS>",
  "plan": { "id": "yearly", "name": "Yearly", "period": "yearly" },
  "expires_at": "2027-11-27T00:00:00Z", "max_servers": null }
```

`expires_at` is `null` for lifetime licenses.

### `POST /api/v1/licenses/refresh`

The panel calls this daily at a random time, plus on "Check now". Body: `{ "key", "server_fingerprint", "version", "stats": { "accounts", "sites", "apps", "servers" } }`. It returns the same shape as activate. This is how a renewal reaches the panel.

### `POST /api/v1/licenses/deactivate`

Called when uninstalling with `--purge`. It frees the key without the portal's release limit.

### The license token

A compact JWS signed with **Ed25519** (`alg: EdDSA`). Claims:

```json
{ "iss": "https://account.sampleLpanel.com", "sub": "<key id>", "fp": "<server fingerprint>",
  "plan": "yearly", "status": "active", "exp_sub": 1827360000, "max_servers": null,
  "iat": 1795000000, "exp": 1797592000 }
```

- `exp_sub` is when the subscription ends (absent for lifetime). `exp` is when this token stops being trusted: at most 30 days after `iat`, so a panel that can't reach the portal keeps working for up to 30 days.
- The panel verifies it **offline** with the author's public key, shipped in releases as `packaging/license-public.pem`. The private key exists only on the account portal server.
- The panel stores the token in `/etc/lpanel/license.token` and the key in `/etc/lpanel/secrets.env` (`LPANEL_LICENSE_KEY`).

## What the panel does with the license

| State | When | Effect |
|---|---|---|
| **Active** | valid token, subscription not ended | everything works |
| **Grace** | subscription ended < 7 days ago, or portal unreachable and token not yet expired | everything works. A yellow banner for admins says "renew at the portal" |
| **Restricted** | grace over, token expired, or a valid token with status `suspended` | **Clients' sites, apps, databases and email keep running.** Admins can still log in and see the License page. Blocked: creating accounts, sites, apps or servers, landing-page signups, and panel updates. A red banner links to the portal |

When the admin renews in the portal, "Check now" (or the next daily check) restores **Active** immediately. Nothing is reinstalled and the key is the same.

Never taking clients' websites offline is deliberate. Your customers' customers did nothing wrong, and a dead site is the fastest way to lose a customer for good.

## The admin opens their site to clients

After installing (license active), the admin:

1. logs in at `https://<panel>/admin`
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
