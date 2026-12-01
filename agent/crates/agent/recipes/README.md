# Quick app recipes

Add a TOML file named `wordpress.toml`, `laravel.toml`, or `joomla.toml` in
this directory. Cargo embeds these files into the agent binary. The official
recipes are delivered in T14.3–T14.5. The fixtures exercise the engine with
fake downloads, commands, and database operations.

`appinstall.run` takes `site_id` as an object with the hosting account
`user` and primary `domain`. Callers resolve the API's numeric site ID to this
identity before invoking the agent. Send the admin password as a UTF-8 line
immediately after the JSON request line on the Unix socket. The password must
be 12–128 bytes and contain no control characters. The agent closes the
connection after the final response.

The agent sends JSON-lines progress events with the same request `id`,
`event` set to `progress`, a one-based `step`, and the step `kind`. Step
zero is used for `publish` and `rollback`. The final line uses the normal
agent success or error envelope.

| Step | Fields and behavior |
| --- | --- |
| `download` | `url` and `checksum_url` are HTTPS templates. The checksum source supplies a bare SHA-256 or a SHA-256 list naming the archive. The agent verifies the archive before making it available to extraction. |
| `composer_project` | Installs Laravel and its production dependencies through the verified Composer PHAR. The launcher fetches the exact Git commit hashes published in Composer package metadata and verifies the objects before checkout. It disables Composer plugins and scripts during installation. |
| `extract` | Unpacks the verified `.tar` or `.tar.gz` in the workspace as the site user. `strip_components` defaults to zero. |
| `create_database` | Creates `db_name` and a local login of the same name with a generated password. |
| `run` | `argv` is an array starting with an absolute PHP, WP-CLI, or Composer executable. Optional `stdin` is a template. `timeout_seconds` and `memory_mb` default to 60 and 256. |
| `write_file` | `path` is workspace-relative. `contents` is templated. `private = true` writes with mode 0600 and enables secret variables. The parent must exist and the file must be new. |
| `set_docroot` | `path` is a workspace-relative directory. This step is available on root installs and updates the site's nginx configuration transactionally. A `public` document root sends routes without a matching file or directory to `/index.php`. |
| `cron` | `argv` uses the same format as `run`. `every_minutes` accepts 1–60. A panel systemd timer runs due commands as each site user. |
| `queue_worker` | When the caller opts in, the timer starts a bounded Laravel database queue worker in a transient systemd service under the site UID and GID. |
| `cleanup` | Removes a workspace-relative `path` as the site user. |

Each step uses a `[[steps]]` table and a `kind` field. Templates get
`app`, `version`, `path`, `domain`, `url`, `site_user`, `db_name`, `db_user`,
`db_host`, `admin_user`, `admin_email`, and `locale`. The `stdin` and private
file templates also get `admin_password` and, after database creation,
`db_password`. Keep secrets in these fields. A root install requires an
empty document root or Lpanel's default placeholder. A subfolder install
requires an existing parent and a free target under the active document root.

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
