# Hosted apps and Redis

## Set up the server

Open **Server → App runtimes** in the admin panel. You can also reach this page from **Settings** or the server setup checklist.

- **Node.js**. Choose an LTS line and select **Install Node.js**. The terminal shows progress while the panel downloads and verifies the latest release in that line. You can install more than one line. Select **Allow Node.js apps** to let clients create apps. Before removing a version, remove every app configured to use it, including stopped apps.
- **Port-mode networking**. Select **Install port-mode networking** if the panel reports it as required. **Install Node.js** also installs this prerequisite. The panel simulates and journals installation of the distribution's `slirp4netns` package and adds `iproute2` if needed. The helper uses the panel's existing `nftables` tool. This prerequisite also applies to Python apps in port mode. On upgrade, installing the prerequisite lets the agent reconcile previously enabled port-mode apps.
- **Python**. Select **Allow Python apps** to make detected Python 3 versions available. The dependency installer uses Python's venv module. On existing hosts where this module is missing, install the distribution's `python3-venv` package before offering dependency installs.
- **Redis**. Select **Install Redis** to install the distribution package. The panel disables and masks the package's default service and verifies that Redis can start privately with ACLs and report readiness to systemd. Select **Enable Redis provisioning** when the server is ready.

Node.js and Python provisioning start off on existing panels. An enabled feature with a missing runtime appears in the admin needs-attention list. In **Plans**, you can allow Node.js apps, Python apps and Redis independently, and set CPU, memory, process and build-time limits. Both the server setting and the plan must allow new apps or caches. Changing these permissions preserves existing services and their management controls.

**Account resource limits** in **Plans** apply on the panel server to the account's PHP-FPM pool, cron jobs, jailed sessions, hosted runtimes and app installs together. Blank limits leave those resources uncapped at the account level. A blank I/O weight uses the system default. Individual workload limits still apply. The hosting quota worker reconciles changes for existing accounts on its two-minute scan. CPU percentage is relative to one core, and I/O bandwidth applies to the block device backing `/home`. The client **Resource usage** page and the admin **Accounts** list show current memory and tasks and cumulative CPU time and I/O for each reporting cgroup. On upgrade, unlimited accounts keep their shared PHP-FPM pools and legacy port-app slices while the preceding release lacks account-slice support. Applying explicit account limits can make a release without that support ineligible for rollback.

System runtimes are detected under `/usr/bin`. Panel-installed Node.js lives in `/opt/lpanel/runtimes/node/<version>/bin/node`. Administrator-installed Python can live in `/opt/lpanel/runtimes/python/<version>/bin/python3`. Use a complete `major.minor.patch` directory name for manually installed versions. Runtime binaries and their parent directories must be root-owned and writable only by root.

## Create and run an app

Open your website's **Apps & WordPress** tab and select **New app** under **Hosted apps**. Set the app name to the directory you use under `apps/` in your hosting account home. Choose `/` for the whole site or a path such as `/store` if your app handles requests at that path. nginx terminates HTTPS and forwards the original request path.

| Template | Start command | First steps |
| --- | --- | --- |
| Express | `node server.js` for the starter or `npm run start` for your project | Create the hello app directly or upload your own project. The starter responds immediately and uses Express once you install dependencies. |
| Next.js | `npm run start` | Upload your project, install dependencies and run its build. Set the site's path to match any configured Next.js base path. |
| Nuxt | `node .output/server/index.mjs` | Upload your project, install dependencies and run its build. |
| Blank Node.js | `node server.js` by default | Upload your files and enter different start arguments if your entry file has another name. |
| Existing upload | Suggested from `package.json` | The wizard checks the named directory for Express, Next.js or Nuxt dependencies. |

Advanced settings accept start arguments as a JSON array and environment variables as a JSON object with string values. For a Python app, the default entry file is `main.py`. A Python app that has installed dependencies starts with its own virtual environment.

### Listening modes

**Port (recommended)** sets `PORT` and `HOST=127.0.0.1` for the app. Most Node.js frameworks already read `PORT`. The port is private to the app and cannot be reached from the server network. Use the website's usual HTTPS address to reach the app.

**Socket (fd 3)** passes a listening socket to the app. In Node.js, call `server.listen({ fd: 3 })`. For Python with Gunicorn installed, example start arguments are `["-m", "gunicorn", "--bind", "fd://3", "main:app"]`. Existing apps keep this mode.

Starting an app requires a complete HTTP 2xx, 3xx or 4xx response to `HEAD /` with `Host: localhost`. The panel rolls back unsuccessful start or route changes. Uploaded projects stay stopped until you start them, and the panel adds their route after the first successful start. Removing an app keeps its files.

### Install dependencies and build

Select the app under **Hosted apps**. For Node.js, **Install dependencies** runs `npm ci` when an npm lockfile exists and `npm install` otherwise. The panel uses Corepack for pnpm and Yarn projects that declare a package manager in `package.json`. **Build** runs the project's `build` script. For Python, **Install dependencies** creates `.venv` inside the app directory and installs `requirements.txt` there.

Only one dependency or build job runs at a time per app. The terminal shows the job's recent output and has a **Cancel job** button. Builds can download dependencies over the network. By default they receive 256 MiB, one CPU, up to 64 tasks and five minutes, with plan overrides. App environment values are not passed to builds. Do not print credentials from files or package-manager configuration in build scripts.

## Redis cache

Enable Redis for a site from **Hosted apps**. All sites on the same account share one cache. The panel provides the Unix socket path, ACL username and password. Redis accepts Unix socket connections only. Cached data lives in memory and can disappear after the service or server stops. Redis uses at most half the service's memory budget for cached data, capped at 256 MiB.

## Isolation and release verification

Each port-mode app has its own network namespace. nginx and the agent's HTTP probe use a root-owned, nginx-group Unix socket. The unprivileged launcher forwards those connections to the app's loopback TCP port. The launcher verifies that the inherited listener belongs to a different network namespace and that the app's outbound interface exists before running app code. Systemd blocks namespace operations and fixed binds except the allocated IPv4 TCP port. An app can request an ephemeral port for outbound traffic. Other accounts cannot bind or connect to its private port.

Port mode supports outbound IPv4 and IPv6 TCP and UDP over the host's available routes. It uses `slirp4netns` with a packet socket confined to the helper's mount namespace. Systemd owns the guest namespace while the network helper runs as the account user. The host assigns UDP source ports independently for each app's flows. Older distro versions of `pasta` can reuse guest UDP source ports on the host. A short privileged setup opens the guest TAP and loopback listeners and applies a guest-only firewall. The helper then drops privileges before relaying any traffic. The firewall accepts replies, related traffic and IPv6 neighbor discovery on the TAP. The helper reports readiness before the app starts. If the helper exits, systemd stops the app. Both services share the app's CPU, memory and task budget.

The host's resolver configuration stays visible to the app. Configured loopback DNS stubs are relayed over TCP and UDP to the same host address on port 53. Restart a port-mode app after changing the host's loopback stub addresses. Guest `127.0.0.1` and `::1` reach MariaDB/MySQL on TCP 3306 and the account-specific SMTP relay on TCP 587. SMTP requires mailbox credentials and STARTTLS. Use the configured mail hostname for TLS certificate validation. TCP 25 is reserved for panel and trusted system mail on the host. Services still apply their usual authentication, and filesystem Unix sockets such as MariaDB's socket remain subject to account permissions. The guest has no general host loopback mapping. The panel API and agent use filesystem Unix sockets on deployed panels, with their existing permissions and peer checks. A loopback-only TCP panel listener has no relay. Routable host services, including public nginx, retain the network exposure and authentication available to an ordinary tenant shell.

Build jobs run separately under the account's slice with network access, resource limits and a private temporary directory.

Node.js release archives come from `nodejs.org` for Linux x64 or arm64. The agent verifies the detached signature of `SHASUMS256.txt` with `gpgv` in a private temporary directory using the bundled public keyring. It checks the SHA-256 of the exact archive named in the signed manifest, validates the unpacked layout and publishes it with a directory rename. No keys are fetched during installation. The bundle contains the active keyring from the pinned Node.js release-keys repository and Marco Ippolito's public certificate, fetched by the full fingerprint listed in the Node.js README. [Pinned Node.js release keyring](https://github.com/nodejs/release-keys/tree/55afc97b126f104b8d265b4501f0b945230a33f0/gpg-only-active-keys), [Node.js releaser fingerprints](https://github.com/nodejs/node#release-keys), [Marco Ippolito public certificate](https://keys.openpgp.org/vks/v1/by-fingerprint/F97B429D4DB00B9643F6A4C645D265CD0412B8B5)

| Releaser | Primary fingerprint |
| --- | --- |
| Antoine du Hamel | `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356` |
| Juan José Arboleda | `DD792F5973C6DE52C432CBDAC77ABFA00DDBF2B7` |
| Marco Ippolito | `F97B429D4DB00B9643F6A4C645D265CD0412B8B5` |
| Rafael Gonzaga | `890C08DB8579162FEE0DF9DB8BEAB4DFCF555EF4` |
| Richard Lau | `C82FA3AE1CBEDC6BE46B9360C43CEC45C17AB93C` |
| Ruy Adorno | `108F52B48DB57BB0CC439B2997B01419BD92F80A` |
| Stewart X Addison | `655F3B5C1FB3FA8D1A0CA6BDE4A7D232B936D2FD` |
| Ulises Gascón | `A363A499291CBBC940DD62E41F10027AF002F8B0` |

Release switches are blocked when the target cannot read an app's persisted configuration. This check includes stopped apps.

The live Debian and Ubuntu VM suite should verify dual-stack HTTPS and UDP, DNS with direct resolvers and TCP/UDP loopback stubs, MariaDB over both localhost addresses and its Unix socket, and Postfix on each installed loopback port. It should also verify simultaneous UDP flows from different accounts, private ingress through nginx, rejection of cross-account and host TCP ingress, lack of a relay to panel-only TCP ports, and fail-closed start and shutdown when the network helper is missing or exits.
