# Hosted apps and Redis

## Set up the server

Open **Server → App runtimes** in the admin panel. You can also reach this page from **Settings** or the server setup checklist.

- **Node.js**. Choose an LTS line and select **Install Node.js**. The terminal shows progress while the panel downloads and verifies the latest release in that line. You can install more than one line. Select **Allow Node.js apps** to let clients create apps. Before removing a version, remove every app configured to use it, including stopped apps.
- **Python**. Select **Allow Python apps** to make detected Python 3 versions available. The dependency installer uses Python's venv module. On existing hosts where this module is missing, install the distribution's `python3-venv` package before offering dependency installs.
- **Redis**. Select **Install Redis** to install the distribution package. The panel disables and masks the package's default service and verifies that Redis can start privately with ACLs and report readiness to systemd. Select **Enable Redis provisioning** when the server is ready.

Node.js and Python provisioning start off on existing panels. An enabled feature with a missing runtime appears in the admin needs-attention list. In **Plans**, you can allow Node.js apps, Python apps and Redis independently, and set CPU, memory, process and build-time limits. Both the server setting and the plan must allow new apps or caches. Changing these permissions preserves existing services and their management controls.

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

Each app and build runs as its hosting account user. Port-mode apps run in separate network namespaces with only loopback and with systemd bind rules scoped to their allocated IPv4 TCP port. There is no host TCP listener. nginx and the agent's HTTP probe use a root-owned, nginx-group Unix socket. The unprivileged launcher forwards accepted connections to the app's loopback TCP port inside its namespace. It compares the network namespace cookies of the inherited listener and a new socket before starting app code and fails closed if they match or cannot be read. Another tenant cannot occupy or connect to an app's port. Port-mode app processes have no external IP network access. They can still use filesystem Unix sockets that their account is allowed to access. Build jobs run separately under the account's slice with network access, resource limits and a private temporary directory.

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
