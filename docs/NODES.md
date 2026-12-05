# Additional servers (Node.js app servers, PHP web servers, load balancers)

The main (panel) server hosts PHP sites, databases and the panels. **Additional servers** are separate VMs linked to it. The admin chooses one or more types per server:

- **app**: runs clients' JavaScript apps (Next.js, Nuxt, Express/Fastify/Nest, Remix, SvelteKit, Astro SSR, or plain `node server.js`)
- **web**: an extra PHP web server so the main server's sites can be load balanced
- **lb**: a load balancer in front of web and app servers

All types link the same way (join token, mutual TLS, heartbeat), as described below. Load balancing itself is described in [LOAD-BALANCING.md](LOAD-BALANCING.md). Internally these are all "nodes": role `node`, agent `lpanel-node`, with `LPANEL_NODE_TYPES` listing the types.

Use **Admin → Servers** to enroll nodes and check heartbeat status. The installer configures the node and its firewall. App hosting, detailed server metrics and load balancing are tracked in `PLAN.md`.

## Adding a node

1. In the panel: **Admin → Servers → Add server**. Copy the install command and the one-time **join token** (valid 1 hour). The token is shown only when created.
2. Install `curl` and `minisign` on the new VM (fresh Debian 12/13 or Ubuntu 24.04/26.04). Run the command shown in the panel. It verifies the signed release checksum manifest and the installer's SHA-256 before starting the installer with `sudo`. The installer asks for:
   - **What the server does**: Node.js app server, PHP web server, load balancer (one or more)
   - **Join token**
   - **Server name**
   - **How the panel connects to this server.** Pick a detected private IP (same LAN, VPC or VPN), the public IP, or type another address. For a forwarded address, the installer binds to the node's local IPv4. If the node has several local IPv4 addresses, choose the forwarding destination when prompted or pass `--node-bind-address IP`.
   - **How website visitors reach the apps:** through the panel server, or directly to this server's public IP.
3. The installer checks it can reach the panel and installs the **same Lpanel version as the panel**. It then links to the panel, locks down the firewall, and waits until the panel's heartbeat reaches it. If the install is interrupted before activation, rerun it on the same server with the same token and enrollment settings before the token expires. The installer keeps the original key and CSR locally for that retry.

For non-interactive installation, put the token in a mode-0600 file and redirect it to the installer’s stdin.
```bash
sudo bash install.sh --role node --panel-url https://panel.domain.com --join-token-stdin \
     --node-name node1 --node-network private --node-ingress via-panel --yes < /root/lpanel-join.token
```

## The two network setups

### A) Many servers behind one public IP (private network)

```
                    Internet
                       │  one public IP 203.0.113.10
                 ┌─────▼──────────────────────────┐
                 │ Router / NAT → panel server    │
                 │ Panel server   10.0.0.2        │  nginx :80/:443 for ALL domains
                 └──┬──────────────┬──────────────┘
      mTLS :7443 +  │              │  mTLS :7443 +
      app proxy     │              │  app proxy
      :8088 (TLS)   ▼              ▼  :8088 (TLS)
        ┌────────────────┐  ┌────────────────┐
        │ node1 10.0.0.5 │  │ node2 10.0.0.6 │   apps on 127.0.0.1:<port>
        └────────────────┘  └────────────────┘
```

- **Network:** `private`. The panel connects to `10.0.0.5:7443`.
- **Ingress:** `via-panel`. App domains point at the **panel's** public IP. The panel's nginx terminates HTTPS (Let's Encrypt) and proxies to `node:8088` over TLS. The node's nginx then routes by hostname to the app.
- If the node can't reach `panel.domain.com` because of hairpin NAT, the installer asks for the panel's private IP (`--panel-ip 10.0.0.2`) and connects directly. TLS is still verified against the panel's domain.
- The installer detects this setup on its own: when the node's public IP equals the panel's, it only offers private-network options and via-panel ingress.

### B) Each server has its own public IP

```
           Internet
     ┌────────┴──────────┐
     ▼                   ▼
 Panel 198.51.100.2   node1 198.51.100.7    nginx :80/:443 for its own app domains
     │                   ▲
     └── mTLS :7443 ─────┘   (internet, panel IP allow-listed)
```

- **Network:** `public`. The panel connects to `198.51.100.7:7443` over the internet, authenticated both ways with mutual TLS. Only the panel's IPs pass the node firewall.
- If a gateway forwards port 7443, advertise its IP with `--node-address`. The node listens on the forwarding destination. Use `--force` when the node shares the panel's public IP and port 7443 is forwarded to the node.
- **Ingress:** `direct` (default) or `via-panel`. With `direct`, app domains point at the node's own IP, and the node gets Let's Encrypt certificates itself. Choose `via-panel` if you want every domain to point at the panel.
- Mixed fleets are fine: some nodes private, some public.

Private networking between VPSes at different providers works too. Put them on a WireGuard or Tailscale network (those `10.x` / `100.64.x` addresses are detected as private) and choose `private`.

## Security model

| Piece | How |
|---|---|
| Trust root | The panel creates its own **Node CA** at install (`/etc/lpanel/pki/ca.pem`, key root-only). The CA private key never leaves the panel. Only the root agent signs with it. |
| Join token | `LPN1.<ca-pin>.<secret>`. `ca-pin` is the base64url SHA-256 of the CA certificate. The node refuses to link if the CA the panel returns doesn't match the pin, which stops a man-in-the-middle from issuing its own certificates. `secret` is single-use, expires after 1 hour, and only its hash is stored in the panel. |
| Node identity | The node generates its key locally (`/etc/lpanel/pki/node.key`, 0600). Only a CSR is sent. The panel signs it and **pins the node certificate's fingerprint** in its DB. |
| Panel → node | HTTPS with mutual TLS on port 7443. The node accepts only client certs signed by the panel CA with CN `lpanel-panel`. The panel accepts only the pinned node cert. |
| Firewall | `lpanel-node-firewall` loads an nftables table `inet lpanel_node`. Port 7443 (agent) accepts only the panel's IPs (`LPANEL_PANEL_SOURCE_IPS`). Port 8088 (app/web proxy) accepts the panel plus the current load balancers (`LPANEL_PROXY_SOURCE_IPS`). Both lists come from the panel at join and are updated by `node.set_trusted_ips`. Other rules (SSH, ufw) are untouched. |
| App isolation | Each client account is a Linux user on the node. Each app runs as its own systemd unit with that user, `MemoryMax`, `CPUQuota`, `TasksMax`, `ProtectSystem=strict`, and write access to its own directory only. |
| Removing a node | **Admin → Servers → Remove** deletes the registration and its pinned fingerprint. To retire the node locally, run `systemctl disable --now lpanel-node lpanel-node-firewall` on the node. |

## Heartbeat monitoring

- The panel calls `GET /v1/heartbeat` on every node every **15 s** over mTLS.
- A node goes **online → degraded** after 1 missed beat and **→ offline** after 3 (about 45 s). A verified heartbeat brings the node online.
- The Servers page shows the reported agent version and the time of the last verified heartbeat.
- Each node's daily `lpanel-update` timer follows the panel's version.

Planned M10 heartbeat extensions include richer node metrics, history, offline and recovery email, and immediate update notifications.

- For R8.1 charts, the heartbeat can carry a `monitoring` object with `at` (Unix seconds) and `values` (the metric map returned by the panel agent's `monitoring.sample` RPC). After authenticating the peer against the enrolled certificate pin, T10.3 can validate this object as a `Sample` and pass it to `record_server_sample` in its write transaction. Use `node:<enrolled ID>` and the enrolled display name for the server identity.

## Join API (panel side)

`POST /api/nodes/join` (public, rate-limited; the token is the authentication)

```json
{
  "token": "LPN1.<pin>.<secret>", "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----…",
  "name": "node1", "hostname": "node1.internal",
  "types": ["app", "web"], "network": "private", "address": "10.0.0.5", "port": 7443,
  "proxy_port": 8088, "ingress": "via-panel",
  "public_ip": "203.0.113.10", "private_ips": ["10.0.0.5"],
  "os": "debian 12", "arch": "amd64", "version": "0.4.0", "cpus": 4, "memory_mb": 7940
}
```

→ `201`

```json
{
  "node_id": "nd_8f2k…", "node_cert_pem": "…", "ca_cert_pem": "…",
  "panel_source_ips": ["10.0.0.2", "203.0.113.10"],
  "proxy_source_ips": ["10.0.0.2", "203.0.113.10", "10.0.0.20"], "web_stack": "fpm",
  "install_secret": "…", "heartbeat_interval": 15
}
```

`GET /api/nodes/join/status` with `Authorization: Bearer <install_secret>` (valid 1 h) returns `{"status":"pending|online|unreachable","last_error":"…"}`. The installer polls this until the first heartbeat succeeds.

While the join token is still valid, resubmitting the same token, CSR, and enrollment settings returns the original node ID, certificate, and install secret. The panel counts the registration once and rejects attempts to enroll a different identity with the same token.

## Node agent API (node side — implemented in M10/M11)

Base URL `https://<address>:7443`, mutual TLS only. It uses the same JSON envelope as the local agent (`{"id","op","params"}` → `{"id","ok","result"|"error"}`).

| Endpoint | Purpose |
|---|---|
| `GET /v1/heartbeat` | Metrics and status (see above) |
| `POST /v1/ops` | `node.info`, `node.update`, `runtime.list/install/remove`, `account.ensure/delete`, `app.create/deploy/start/stop/restart/delete/env_set/status`, `proxy.render`, `ssl.issue` (direct ingress) |
| `PUT /v1/artifacts/{id}` | Streaming upload of an app's source archive (zip/tar.gz, max size from plan) |
| `GET /v1/apps/{id}/logs?follow=1` | Streamed build and runtime logs (server-sent events) |
| `GET http://127.0.0.1:743/health` | Local-only `{"status":"ok","version":"X.Y.Z"}` for the updater's health check |

R3.3 uses `POST /v1/ops` with `dns.replicate` on nodes enrolled in the DNS cluster. See [DNS clustering](DNS.md#dns-clustering) for setup and withdrawal.

## How client apps will work (M11)

1. **Create app:** the client picks a name, a node (or "auto": the online node with the most free memory that the plan allows), and a domain. Framework is auto-detected or chosen.
2. **Deploy:** upload a zip/tar.gz, or connect a Git repo (HTTPS plus a deploy key, with an optional webhook for push-to-deploy).
3. **Build** on the node as the app's user in a resource-limited `systemd-run` scope: install with the detected package manager (`npm ci`, `pnpm install --frozen-lockfile`, `yarn install --immutable`, `bun install`), then the build command.
4. **Run** as `lpanel-app-<id>.service` with `PORT` set, on `127.0.0.1:<port>`. Deploys are blue/green: start the new release on a second port, wait for its health check, switch nginx, then stop the old one. That gives zero downtime and makes rollback a single click.

| Detected by | Build | Start |
|---|---|---|
| `next` dependency | `next build` | `next start -p $PORT` (or `node .next/standalone/server.js` when `output: 'standalone'`) |
| `nuxt` dependency | `nuxt build` | `node .output/server/index.mjs` (`PORT`/`NITRO_PORT`) |
| `@remix-run/*`, `@sveltejs/kit`, `astro` (SSR adapter) | `npm run build` | framework's node entry |
| `"start"` script | `npm run build` if present | `npm start` |
| static build (Vite/CRA/Astro static, no server) | `npm run build` | none: nginx serves `dist/` or `build/` |

The Node.js version comes from `engines.node`, `.nvmrc` or `.node-version`, or the client chooses it. Official Node.js builds are downloaded from nodejs.org on demand, verified against `SHASUMS256.txt`, and shared by all apps on the node in `/opt/lpanel/runtimes/node-<version>/`. Environment variables are stored encrypted in the panel and written to a root-owned `EnvironmentFile` per app. Plans set the limits: number of apps, memory and CPU per app, build minutes, and upload size.
