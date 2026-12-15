# Load balancing

LUDOM PANEL can spread a site's traffic over several servers. This works for **PHP sites** hosted on the main server (WordPress, Laravel, Joomla, any PHP) and for **Node.js apps**. It is opt-in per site or app. Single-server sites are unaffected.

Status: the installer side exists (`install.sh` → Additional server → types `web`, `app`, `lb`). The rest is milestone MLB (LB1–LB9) in `PLAN.md`.

## Server types

| Type | Installed with | What it does |
|---|---|---|
| **Main** (panel) | `install.sh` → Panel server | Panel, database (MariaDB), Redis, mail, primary copy of PHP sites. Can also act as the load balancer. |
| **web** | `install.sh` → Additional server → PHP web server | Runs replicas of the main server's PHP sites. Uses the same PHP stack as the main server (nginx + PHP-FPM or OpenLiteSpeed). |
| **app** | `install.sh` → Additional server → Node.js app server | Runs instances of clients' Node.js apps (see `docs/NODES.md`). |
| **lb** | `install.sh` → Additional server → Load balancer | Dedicated entry point. Terminates HTTPS and spreads requests over web and app servers. Needs its own public IP. |

One server can have several types (e.g. `web,app`). All of them link to the panel the same way: join token, mutual TLS, heartbeat.

## Topology

```
                    visitors
                       │  DNS: example.com → load balancer IP
             ┌─────────▼──────────┐
             │ Load balancer      │  nginx: HTTPS (cert pushed from the panel), health checks,
             │ (main server or lb)│  round robin / least connections / sticky (ip hash)
             └──┬─────────┬───────┘
     TLS :8088  │         │  TLS :8088 (private network preferred)
        ┌───────▼──┐  ┌───▼──────┐  ┌──────────┐
        │ main     │  │ web1     │  │ web2     │   PHP site replicas
        │ (primary)│  │ (replica)│  │ (replica)│
        └────┬─────┘  └────┬─────┘  └────┬─────┘
             │  MariaDB :3306, Redis :6379 (private network, TLS, firewall: web servers only)
             └─────────────┴─────────────┘
```

## How a load-balanced PHP site works

| Concern | Design |
|---|---|
| **Where the files live** | The **main server is the primary**. It is the copy that SFTP, the file manager, the quick app installer, Git deploys and backups write to. Replicas get changes pushed by the agent: an inotify watcher with a 2 s debounce, plus a full `rsync --delete` every 10 minutes. The push runs over SSH with a key restricted to `rrsync` and the panel's IP. |
| **Files written by the app** (uploads, caches) | Per-site **write routing**: requests that change files (WordPress `/wp-admin`, `/wp-login.php`, `/wp-json` POST, `xmlrpc.php`; Joomla `/administrator`; Laravel admin paths, configurable) always go to the primary, and the result syncs out. For apps that write files on normal visitor requests, enable **shared storage**: the site's writable directories (e.g. `wp-content/uploads`, `storage/app/public`) are NFS-mounted from the primary. |
| **Database** | All replicas connect to MariaDB on the main server over the private network with TLS. The quick app installer writes the **private IP** as `DB_HOST` for load-balanced sites. The main server's firewall opens 3306 to web servers only. (Read replicas are a later option.) |
| **Sessions** | PHP sessions move to Redis on the main server (`session.save_handler = redis`) for load-balanced sites, so users stay logged in whichever server answers. Laravel uses `SESSION_DRIVER=redis`. |
| **Cron jobs** | Run only on the primary. |
| **PHP version and extensions** | The agent keeps them identical on every server in the pool. A replica with a mismatch is taken out of rotation and flagged. |
| **OpenLiteSpeed** | If the main server uses OpenLiteSpeed, every web server in the pool does too (the panel tells the web server at join). `.htaccess` files sync like any other file. |

## How a load-balanced Node.js app works

- The client (within plan limits) or the admin sets **instances**, for example 3, and the servers they may run on.
- Each instance runs on a different app server where possible. Deploys roll out one instance at a time, so there is no downtime and a failed health check stops the rollout.
- Apps must be **stateless**: sessions in Redis or a database, files in object storage. The panel shows this requirement when instances > 1.

## The load balancer

- **Where:** the main server's nginx (default, no extra server needed), or one or more `lb` servers. With two lb servers, use DNS with both IPs (simple), or a floating IP with keepalived (later milestone).
- **Algorithms:** round robin (default), least connections, or sticky by client IP (`ip_hash`) for apps that keep session state in memory.
- **Health:** passive checks (`max_fails=3 fail_timeout=10s`) plus the panel's heartbeat. When a server goes offline, the panel re-renders every load balancer's upstreams without it within one heartbeat cycle, and adds it back when it recovers. **Drain** mode (stop sending new requests, wait, then do maintenance) is available per server.
- **TLS:** the panel issues Let's Encrypt certificates for load-balanced domains. HTTP-01 challenges are forwarded from every load balancer to the panel's ACME webroot. The panel then pushes the certificates to every load balancer over the agent channel, and renews them centrally.
- **Trust:** load balancers talk to web and app servers on port 8088 over TLS with the panel CA. Each server's firewall accepts 8088 only from the panel and the current load balancers. The panel keeps that list up to date (`node.set_trusted_ips`).
- **Real client IP:** load balancers send `X-Forwarded-For`, and backends trust it only from load balancer IPs (`set_real_ip_from`).

## Limits and honest caveats

- PHP apps that write files on normal visitor requests need **shared storage** (NFS), or they will behave inconsistently. WordPress with write routing works without NFS for typical sites.
- The database is still one server. Load balancing scales the web tier, not MariaDB. DB replication is a later milestone.
- A load balancer on the main server is a single point of failure for the domains it serves. Use two lb servers for redundancy.
