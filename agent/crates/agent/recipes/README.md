# Quick app recipes

Add a TOML file named `wordpress.toml`, `laravel.toml`, or `joomla.toml` in
this directory. Cargo embeds these files into the agent binary. The fixtures
exercise the engine with fake downloads, commands, and database operations.

`appinstall.run` takes `site_id` as an object with the hosting account
`user` and primary `domain`. Callers resolve the API's numeric site ID to this
identity before invoking the agent. Send the admin password as a UTF-8 line
immediately after the JSON request line on the Unix socket. The password must
be 12–128 bytes (12–72 for Joomla) and contain no control characters. The agent closes the
connection after the final response.

Pass the hosting plan's `max_db_user_connections` as `max_user_connections`
to cap concurrent connections for the new database login. It accepts integers
from 1 to 100 and defaults to 20 when omitted.

The agent sends JSON-lines progress events with the same request `id`,
`event` set to `progress`, a one-based `step`, and the step `kind`. Step
zero is used for `publish` and `rollback`. The final line uses the normal
agent success or error envelope.

| Step | Fields and behavior |
| --- | --- |
| `download` | `url` and `checksum_url` are HTTPS templates. The checksum source supplies a bare SHA-256 or a SHA-256 list naming the archive. With `checksum_format = "github_release"`, it supplies stable release metadata with a SHA-256 digest for the exact asset. Older Joomla releases provide the digest in the release notes. The agent verifies the archive before making it available to extraction. |
| `composer_project` | Installs Laravel and its production dependencies through the verified Composer PHAR. The launcher fetches the exact Git commit hashes published in Composer package metadata and verifies the objects before checkout. It disables Composer plugins and scripts during installation. |
| `wordpress_litespeed` | On OpenLiteSpeed, verifies and installs the current LiteSpeed Cache package from WordPress.org. |
| `wordpress_download` | Fetches the pinned WordPress tarball and its published SHA-1 over HTTPS under a non-tenant UID. Extraction reads a protected copy whose complete contents match the checksum. |
| `extract` | Unpacks the verified `.tar` or `.tar.gz` in the workspace as the site user. `strip_components` defaults to zero. |
| `create_database` | Creates `db_name` and a local login of the same name with a generated password. |
| `run` | `argv` is an array starting with an absolute PHP, WP-CLI, or Composer executable. Optional `stdin` is a template. `timeout_seconds` and `memory_mb` default to 60 and 256. Optional `when` accepts `open_lite_speed` or `load_balanced`. |
| `write_file` | `path` is workspace-relative. `contents` is templated. `private = true` writes with mode 0600 and enables secret variables. The parent must exist and the file must be new. |
| `set_docroot` | `path` is a workspace-relative directory. This step is available on root installs and updates the site's nginx configuration transactionally. A `public` document root sends routes without a matching file or directory to `/index.php`. |
| `cron` | `argv` uses the same format as `run`. `every_minutes` accepts 1–60. A panel systemd timer runs due commands as each site user. |
| `queue_worker` | When the caller opts in, the agent starts a persistent Laravel database queue worker in a systemd service under the site UID and GID. |
| `cleanup` | Removes a workspace-relative `path` as the site user. |

Each step uses a `[[steps]]` table and a `kind` field. Templates get
`app`, `version`, `path`, `domain`, `url`, `site_user`, `db_name`, `db_user`,
`db_host`, `admin_user`, `admin_email`, and `locale`. The `stdin` and private
file templates also get `admin_password` and, after database creation,
`db_password`. Keep secrets in these fields. A root install requires an
empty document root or Lpanel's default placeholder. A subfolder install
requires an existing parent and a free target under the active document root.

## Laravel

Laravel accepts Composer constraints such as `^12.0` or `*` and returns the
resolved project version. The installer uses the CLI binary matching the site's
managed PHP-FPM pool and checks Composer's production dependencies with that
version and the pool's FPM INI and module configuration.

The trusted RPC caller supplies `queue_limits` with the hosting plan's positive
integer `memory_mb`, `cpu_percent`, and `tasks_max`. They apply to both
`schedule:run` and the optional queue worker. The shared timer dispatches
`schedule:run` each minute as a standalone service with a 65-second run window
for sub-minute tasks.

Pass `queue_worker: true` to configure Laravel's database queue and start the
site's persistent systemd worker. With the default `queue_worker: false`,
Laravel initially runs queued jobs synchronously. The
`appinstall.set_queue_worker` RPC takes `site_id` and `enabled` and controls
the service. The application can select the database queue through its own
`.env` configuration. The worker runs in the account slice and recycles after
a 30-second worker window. It allows up to 45 seconds per job and 65 seconds
for shutdown. Suspension stops the worker before the account change commits,
reactivation starts opted-in workers, and deletion removes the unit.

Laravel requires Composer from `tools.ensure` and `/usr/bin/git`. Fresh panel
installs and panel activation on upgrade install the distro's Git package.

## WordPress

Pass a version such as `6.8` or `6.8.3` and a locale such as `en_US`.
The optional `load_balanced` flag writes the first valid IPv4 address in
`LPANEL_PRIVATE_IPS` to `DB_HOST` after setup through the local socket.
The load-balancing deployment provides remote database connectivity.

The client lists installations through `GET /api/client/sites/{site_id}/apps`.
WordPress management and administrator login use the returned opaque
`installation_id`. Discovered IDs bind to the installation directory's device
and inode. A replaced directory needs a fresh discovery.

`GET /api/client/sites/{site_id}/wordpress/{installation_id}` inspects core and
extensions without refreshing WordPress update transients or writing panel
state. `POST /api/client/sites/{site_id}/wordpress` accepts the installation ID
and a typed change, and returns a job tracked at `GET /api/client/jobs/{id}`.
Requests are budgeted per account. Writes require CSRF and are audited.

WordPress installs made by the recipe disable WordPress's background updater.
The manager reports native automatic updates on existing installs and can
disable them. Lpanel stores its own daily update policies for minor core
releases, all core releases, and individual plugins and themes in the panel
database. Scheduled jobs use the same package verification and application
path as manual jobs. Existing agent manifests with daily or weekly schedules
continue to use the verified updater.

The agent downloads archives as the site user, copies them to protected
staging, and verifies the archives with WordPress.org checksums. It verifies
the extracted tree before publication. Extension updates check the verified
package headers against the site's PHP and WordPress versions. An active
extension must pass a loopback front-page check before its replacement
commits. A failed check restores the old extension files.

Core updates support single-site installations on local PHP-FPM with a
dedicated local transactional database. The agent enables maintenance and
drains PHP-FPM requests before recording file identities and taking a database
dump. The exchange retains the old files and preserves `wp-content` and
`wp-config.php`. Commit requires an SQL-error-free database migration, WP-CLI
core checksum verification, and a loopback front-page response from the new
version. Recovery uses durable phases to finish a verified update or verify
the rollback of both files and database before releasing maintenance. A
root-owned per-account dump area retains backups while recovery needs them
and sweeps abandoned dumps after seven days.

## Joomla

Joomla uses the site domain as its site name and the requested admin username
as the administrator's display name. It requires a release with a published
SHA-256 checksum. The Joomla CLI installer sets its own default language.
The recipe moves the log and temporary directories into `.lpanel-joomla`
before publication. The directories are mode 0700, and nginx denies HTTP
requests to hidden paths at the site root and in subfolders. Before
publication, the recipe connects with the generated database login and
checks the core schema, administrator account, and removal of `installation/`.

`appinstall.update` takes the same `site_id` object and the installed app's
`path`. For a managed Joomla installation, it uses Joomla's configured
update channel to select the release and verifies the official ZIP against
its published SHA-256. It snapshots the Joomla tree and local database, then
runs `core:update` as the site user on the staged tree with the verified ZIP.
The agent publishes the tree only after the CLI reports completion and the
installed version and local database connection are verified. Failed updates
leave the original tree in place or restore it through the engine's journal.
The agent restores the database from its private dump and retains the
recovery record for retry if restoration fails. The result includes
`updated` and, when updated, the resulting `version`.

The backup is capped at 256 MiB. Managed updates require a local recipe
database and a site tree that can be copied without following symlinks.
Schedule updates during a quiet period because rollback restores the
database to its pre-update snapshot.
