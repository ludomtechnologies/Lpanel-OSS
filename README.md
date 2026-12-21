# LUDOM PANEL

An open-source web hosting control panel with an admin panel, a client panel and a public landing page for your hosting plans. It installs on a fresh server and updates itself from GitHub releases. Extra servers can be linked to run clients' Node.js apps, add PHP web servers, or **load balance** sites. Each panel server needs a license key from the account portal (free for now).

| | |
|---|---|
| Web stacks | nginx + PHP-FPM, or OpenLiteSpeed (`.htaccess`, LSCache) behind nginx |
| Tools | phpMyAdmin (single sign-on), quick installer for WordPress, Laravel and Joomla, customized Roundcube webmail (v1.3) |
| Scaling | Node.js app servers, extra PHP web servers, and load balancers for PHP sites and Node.js apps |
| Licensing | One key per server from `account.sampleLpanel.com`. Monthly, yearly or lifetime. Renewing keeps the same key. See [docs/LICENSING.md](docs/LICENSING.md) |

> **Status:** early development. The installer and update system are in place. The panel itself is being built in milestones (see [PLAN.md](PLAN.md)).

## Requirements

- A **fresh** server running Debian 12/13 or Ubuntu 24.04/26.04 LTS (x86_64 or arm64)
- 1 GB RAM or more, and 5 GB free disk
- Root access
- Four distinct DNS names pointing at the server's IP (A records), ideally set up before you install:

| Asked by the installer | Example | Used for |
|---|---|---|
| **Admin Panel Domain** | `admin.domain.com` | Admin panel and staff login at `/` |
| **Client Panel Domain** | `panel.domain.com` | Client panel and client login at `/` |
| **Mail Server Host** | `mail.domain.com` | SMTP hostname. Panel email (signups, password resets, invoices) is sent from here |
| **Landing Page Domain** | `domain.com` | Public site showing your plans, packages and signup |

## Install

```bash
curl -fsSL https://github.com/ludomtechnologies/Lpanel-OSS/releases/latest/download/install.sh -o install.sh
sudo bash install.sh
```

The installer first asks what to install on this server:

1. **Panel server**: the main server (admin panel, client panel, landing page, websites, databases, mail)
2. **Additional server**: a separate VM that links to your panel as a Node.js app server, an extra PHP web server and/or a load balancer (see [Additional servers](#additional-servers))

For a panel server it asks for:

- your **license key**, from the account portal → Licenses
- the **Admin Panel Domain**, **Client Panel Domain**, **Mail Server Host** and **Landing Page Domain**
- the **PHP web server** for client sites: nginx + PHP-FPM, or OpenLiteSpeed

It checks DNS and activates the license, shows a summary and asks you to confirm. It then:

- installs nginx, PHP-FPM, the selected MySQL-compatible server, Postfix, certbot and PowerDNS
- downloads and verifies the latest LUDOM PANEL release
- starts the services and creates an admin account
- requests Let's Encrypt certificates for every domain whose DNS already points at the server

At the end it prints the admin login and the DNS records still needed (MX, SPF, reverse DNS). The login is also saved to `/root/lpanel-credentials.txt`.

Non-interactive install:

```bash
sudo bash install.sh --license-key LPK-XXXXX-XXXXX-XXXXX-XXXXX \
     --admin-domain admin.domain.com --panel-domain panel.domain.com \
     --mail-host mail.domain.com --landing-domain domain.com \
     --web-stack fpm --admin-email you@domain.com --yes
```

Other options: `--channel beta`, `--version X.Y.Z`, `--no-auto-update`, `--skip-ssl`. Run `bash install.sh --help` for the full list.

### MySQL-compatible server

MariaDB is the default. Add `--mysql-provider percona` to a fresh panel install
to use Percona Server for MySQL 8.4 LTS. The installer uses Percona's signed APT
repositories, disables Percona telemetry and configures Unix socket connections. Both
providers support database management, phpMyAdmin, quick apps and account backups.
Percona hosting account usernames can have up to 15 characters so the full
database login suffix fits within MySQL's 32-character limit.
The API and backup manifests use the existing `mariadb` engine ID for
MySQL-compatible databases on either provider.
Restoring MySQL-compatible databases through account backups requires the same
enforced XFS project quota on `/var/lib/mysql` for either provider.

Existing panels keep their installed provider on updates, and LUDOM PANEL does not
migrate databases between providers. Choose the provider on a fresh server
before creating accounts. On a Percona panel, updates and rollbacks require a
release that supports Percona. Use `--mysql-provider percona` again to retry
a fresh Percona install. If database provisioning fails, the installer
restores the prior configuration and service state. It removes newly
installed provider packages and bootstrap data. APT keeps downloaded
archives and shared distribution dependencies for the retry.

Using Cloudflare? See [Cloudflare setup](docs/CLOUDFLARE.md) for proxied DNS, real client IPs, `--cloudflare-token` / `LPANEL_CLOUDFLARE_TOKEN`, Full (strict) certificates, account-portal WAF rules and upload limits. Mail must stay DNS-only.

For DNS hosting on the panel server, see [Authoritative DNS setup](docs/DNS.md).

Enable optional FTPS under **Admin → Tools**. FTP passwords use Argon2id with `m=7168` KiB (7 MiB), `t=5`, and `p=1`. Pure-FTPd allows up to 50 connections total and four per source IP. Its 512 MiB memory cap covers 350 MiB for up to 50 concurrent password checks and leaves 162 MiB for the daemon, workers, and TLS.

For plan-based client shell access, see [Jailed SSH setup](docs/JAILED-SSH.md).

For client invoices and Stripe payments, see [Hosting billing setup](docs/BILLING.md).

Authoritative DNS is enabled on new panel servers. The installer defaults to
`ns1` and `ns2` under the Client Panel Domain’s parent and prints the DNS-only
A records to create. Allow inbound UDP and TCP port 53. Use
`--dns-nameservers "ns1.example.net ns2.example.net"` to choose your nameservers
or `--no-dns` to skip setup. Existing panels can enable it under **Admin → Domain settings**
or with `sudo lpanel dns enable`. [Authoritative DNS setup](docs/DNS.md)

## Author install

The LUDOM PANEL author can install the panel and the private account/licensing portal together on one server. Using the downloaded installer:

```bash
sudo bash install.sh --with-account-portal \
     --signing-key /root/lpanel-signing.key \
     --account-domain account.domain.com --admin-email you@domain.com \
     --admin-domain admin.domain.com --panel-domain panel.domain.com \
     --mail-host mail.domain.com --landing-domain domain.com
```

Before tagging the LUDOM PANEL release, commit the Ed25519 signing key's **public key** as `packaging/license-keys/<kid>.pem`. Keep the private PEM key outside the repo. The installer asks for a GitHub token with read-only Contents access to `Lpanel-Account` (or reads `LPANEL_ACCOUNT_GITHUB_TOKEN` from its environment); the portal must provide its `deploy/cohost/` scripts. Point the additional account domain at this server too. No existing license key is needed: the local portal issues and activates a lifetime author license for this server.

Use `sudo lpanel-account-update --check` to check for portal updates and `sudo lpanel-account-update` to apply them. See [Author server](docs/LICENSING.md#author-server) for bootstrap details and the signing-key risk of hosting customer sites and the portal together.

The private author back-office can run on the same server at its own domain. Add `--with-author --author-domain author.domain.com` to a new co-host install, or run `sudo bash install.sh --with-author --author-domain author.domain.com` on an existing co-host. The back-office has its own repository token and updater. Use its local CLI to create a fresh author, or import the existing portal author during cutover. [Author back-office setup](docs/AUTHOR-SITE.md)

## Additional servers

Add VMs as **Node.js app servers**, **PHP web servers** (so busy sites can be load balanced) or **load balancers**. See [docs/NODES.md](docs/NODES.md) and [docs/LOAD-BALANCING.md](docs/LOAD-BALANCING.md).

Run clients' Node.js apps on separate VMs. They can sit on a private network behind the same public IP as the panel (the panel connects to their local IP), or be VPSes with their own public IPs. Either way the panel talks to them over mutual TLS and monitors a heartbeat every 15 seconds.

1. In the panel: **Admin → Servers → Add server** to get a one-time join token.
2. On the new VM: run the installer above and choose **Additional server**. Pick what it does (Node.js apps / PHP web server / load balancer) and enter the panel URL and the token. Then choose how the panel reaches this server (private or public IP) and how visitors reach the apps (through the panel, or directly).

Nodes always run the same LUDOM PANEL version as their panel and update with it. Full details: [docs/NODES.md](docs/NODES.md). *(Node app hosting is on the roadmap: the installer side is ready, and the panel features arrive in v1.1 and v1.2.)*

## PostgreSQL

Enable PostgreSQL in **Admin → Databases**. The agent installs the distribution
packages and creates a dedicated cluster on the panel server.

Choose **PostgreSQL** when creating a database, then configure the local application
with the generated login and password. Use Unix socket directory `/run/postgresql`
and port `55432` in the connection settings. MySQL-compatible and PostgreSQL databases share the
account's database count limit and naming rules. Each PostgreSQL login has the
plan's database connection limit. Account backups include PostgreSQL dumps and
support restoring them when the cluster has sufficient storage headroom.

See [PostgreSQL operation and limits](docs/POSTGRESQL.md).

## Updates

New versions are published as [GitHub releases](https://github.com/ludomtechnologies/Lpanel-OSS/releases). Every server checks daily and installs updates on its channel automatically. Each update is checksum-verified (and signature-verified, if signing is set up), the database is backed up first, and the server rolls back automatically if the new version fails its health check.

```bash
lpanel-update --check                 # is there an update?
lpanel-update                         # update now
lpanel-update --version 1.2.3         # install a specific version
lpanel-update --rollback              # go back to the previous version
lpanel-system ssl                     # retry SSL certificates after fixing DNS
lpanel-system status                  # DNS and certificate status of the panel's domains
```

To turn automatic updates off or switch channels, edit `LPANEL_AUTO_UPDATE` and `LPANEL_UPDATE_CHANNEL` in `/etc/lpanel/lpanel.conf`. Major versions and releases marked `[manual-update]` are never applied automatically.

Maintainers: see [docs/RELEASING.md](docs/RELEASING.md) for how to publish a release and set up release signing.

### Replace a license key

In the account portal, regenerate the license key and copy the new value. In the panel, open **Admin → License → Replace key**, paste the new key, and confirm with your current administrator password. The panel activates the replacement for this server before saving it. The License page shows the resulting state and the new masked key. A portal refusal leaves the installed key and token in place.

From a root terminal, run `lpanel license replace-key` and enter the key at the hidden prompt. To automate the operation, supply the key on standard input.

## Uninstall

Run `sudo bash /opt/lpanel/current/uninstall.sh` to remove the panel services, installed release, panel nginx vhosts, and phpMyAdmin pool and temporary mount. Hosted PHP sites, databases, and `/var/lib/lpanel` are kept by default. The installer credentials remain at `/root/lpanel-credentials.txt`. The remaining nginx default rejects requests for unmatched domains.

Add `--purge` to also delete managed hosting accounts, their sites and databases, and the panel's data, database backups, logs, caches, service users and groups, and installer credentials. Purge requires the configured SQLite database to be within the paths uninstall manages. Distribution packages remain installed.

`/etc/lpanel` is retained by default and with `--purge`. Add `--purge-config` to remove it, including the license key, panel secret, and node CA private key. If any retained hosted site uses files under `/etc/lpanel`, deleting that directory also requires `--purge`. Both purge options require typing the configured Client Panel Domain.

If uninstall stops after preflight, run `sudo bash /var/lib/lpanel-uninstall/uninstall.sh` to resume with the recorded options, even if the installed release is gone. The panel API stays stopped across reboots once maintenance is active.

## Server layout

| Path | What |
|---|---|
| `/opt/lpanel/releases/X.Y.Z/` | installed releases (the last 3 are kept) |
| `/opt/lpanel/current` | symlink to the active release |
| `/etc/lpanel/lpanel.conf` | domains, update settings |
| `/etc/lpanel/secrets.env` | generated secrets (root:lpanel 0640) |
| `/var/lib/lpanel/panel.db` | panel database (SQLite) |
| `/var/lib/lpanel/backups/` | DB backups taken before each update |
| `/var/log/lpanel/` | install and app logs |

## Hosting quotas

Plans set disk, inode, monthly bandwidth, and dedicated IP allowances for each account.
Reseller allocations include suspended accounts and accounts still being provisioned.
Disk and inode charges include any verified filesystem usage above the account's limit.
A previous limit remains reserved until the agent confirms the change. Monthly bandwidth already used
continues to count after an allowance is lowered or an account is deleted.

Disk and inode limits use Linux user quotas on the filesystem that holds the account home.
The panel reports whether kernel enforcement is available. The disk report also includes
MariaDB usage, which the panel measures separately and uses for disk overage alerts.
A blank inode limit leaves inodes unlimited.

Monthly bandwidth counts completed response body bytes from the panel's hosted nginx
vhosts. Accounting starts when those vhosts first use the quota log, and each month
starts at midnight UTC. The monthly cap is a soft limit. After the next scan detects
that an account has reached the cap, nginx blocks new requests and continues serving
ACME challenges. Long-running responses already in progress can finish and can push
usage above the cap. When the scan records more than 90% usage, each new hosted HTTP
response is limited to 256 KiB/s after its first 1 MiB. Quota refusals do not count
toward usage. A plan with 0 GB has no bandwidth allowance.

The agent reads compact quota logs in the protected nginx domains directory and
reclaims accounted blocks on filesystems that support sparse-file hole punching.
External rotation of these quota logs should rename and reopen them and retain the
uncompressed `.1` file until accounting catches up. Bandwidth changes apply together
on the next quota scan without reloading nginx. Vhost and dedicated-IP configuration
updates use a graceful reload.

To offer dedicated IPs, set `LPANEL_DEDICATED_IPS` in `/etc/lpanel/lpanel.conf` to a
space-separated list of addresses already configured on the server. Keep the panel's
public and private addresses out of the pool. Restart the API and agent after changing
the pool. Set the plan's dedicated IP allowance to 1, assign an address from the account
list, and point the hosted domains' DNS records to that address. The account list shows
when the nginx change is pending. An address remains reserved until the agent confirms
its release.

## Development

The panel is built with a Rust root agent (`agent/`), a Python/FastAPI API (`api/`) and a Vue + TypeScript frontend (`web/`). Coding agents and contributors should read [AGENTS.md](AGENTS.md) and [PLAN.md](PLAN.md).

## Panel user deletion

In **Admin → Clients**, choose **Delete** and confirm. On the server, use `sudo lpanel user list` to find the ID and `sudo lpanel user delete <id>` to delete a panel user. Deletion revokes sessions, API keys, and email links for the user and preserves audit and login history. The panel refuses deletion while the user has hosting accounts, pending provisioning, orders, or reseller dependencies. An administrator cannot delete their own user from the panel. Both entry points protect the last active administrator.

## Outbound email delivery

In the admin panel, open **Settings → Email delivery** to use an authenticated SMTP relay for outgoing Postfix mail, including panel and co-hosted portal notifications. Mail hosting can be disabled. Enter the provider's SMTP host, username, and password. Port 587 uses STARTTLS and port 465 uses TLS from connection start. Leave the password blank when editing to keep the saved credential.

If Postfix already has manually configured outbound settings, confirm adoption to replace those settings. Disabling the managed relay removes its credentials and returns Postfix to its remaining configuration. Use **Send test email** to see the queue ID and the delivery result reported by the mail log. A pending result means Postfix has yet to report a final observation within the test window.

On the server, use `sudo lpanel mail relay show`, `sudo lpanel mail relay test --to admin@example.com`, or `sudo lpanel mail relay disable`. To configure it, run `sudo lpanel mail relay set --host smtp.example.com --port 587 --username relay-user --password-file /root/relay-password`. Use a root-owned 0600 file, or pass `--password-file -` to read from stdin. Add `--adopt-existing` to replace manually configured settings.

For a panel install, supply `--smtp-relay smtp.example.com:587 --smtp-relay-user relay-user --smtp-relay-password-file /root/relay-password`. Providing these options adopts the current outbound settings. With IPv6 and a port, use brackets around the address.
