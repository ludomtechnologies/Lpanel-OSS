# Quick app recipes

Add a TOML file named `wordpress.toml`, `laravel.toml`, or `joomla.toml` in
this directory. Cargo embeds these files into the agent binary. The fixtures
exercise the engine with fake downloads, commands, and database operations.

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
| `wordpress_litespeed` | On OpenLiteSpeed, verifies and installs the current LiteSpeed Cache package from WordPress.org. |
| `wordpress_download` | Fetches the pinned WordPress tarball and its published SHA-1 over HTTPS under a non-tenant UID. Extraction reads a protected copy whose complete contents match the checksum. |
| `extract` | Unpacks the verified `.tar` or `.tar.gz` in the workspace as the site user. `strip_components` defaults to zero. |
| `create_database` | Creates `db_name` and a local login of the same name with a generated password. |
| `run` | `argv` is an array starting with an absolute PHP, WP-CLI, or Composer executable. Optional `stdin` is a template. `timeout_seconds` and `memory_mb` default to 60 and 256. Optional `when` accepts `open_lite_speed` or `load_balanced`. |
| `write_file` | `path` is workspace-relative. `contents` is templated. `private = true` writes with mode 0600 and enables secret variables. The parent must exist and the file must be new. |
| `set_docroot` | `path` is a workspace-relative directory. This step is available on root installs and updates the site's nginx configuration transactionally. |
| `cron` | `argv` uses the same format as `run`. `every_minutes` accepts 1–60. A panel systemd timer runs due commands as each site user. |
| `cleanup` | Removes a workspace-relative `path` as the site user. |

Each step uses a `[[steps]]` table and a `kind` field. Templates get
`app`, `version`, `path`, `domain`, `url`, `site_user`, `db_name`, `db_user`,
`db_host`, `admin_user`, `admin_email`, and `locale`. The `stdin` and private
file templates also get `admin_password` and, after database creation,
`db_password`. Keep secrets in these fields. A root install requires an
empty document root or Lpanel's default placeholder. A subfolder install
requires an existing parent and a free target under the active document root.

## WordPress

Pass a version such as `6.8` or `6.8.3` and a locale such as `en_US`.
The optional `load_balanced` flag writes the first valid IPv4 address in
`LPANEL_PRIVATE_IPS` to `DB_HOST` after setup through the local socket.
The load-balancing deployment provides remote database connectivity.

`appinstall.update` takes the same `site_id` object and installed `path`.
`appinstall.set_schedule` also takes `schedule` set to `daily`, `weekly`,
or `null` to disable. Daily and weekly updates first run after the selected
interval. The timer rechecks the manifest under the configuration lock and
holds that lock until launch. The agent downloads update archives as the site
user, copies them to protected staging, and verifies them with WordPress.org's
core archive checksum or plugin SHA-256 file manifest. The agent extracts the
verified ZIPs with `unzip` in an isolated scope and verifies the extracted
files before publication.

Each updated plugin directory and each core entry is exchanged atomically
with its staged replacement. The core exchange preserves `wp-content` and
`wp-config.php`. The transaction retains the old entries through
`wp core update-db` and restores them if it fails or is interrupted. Recovery
clears the WordPress updater lock as the site user. Suspension and deletion
verify that the update scope has stopped, mark the install for repair, and
continue. Only one WordPress update can run per hosting account.

Clients can queue these operations at
`POST /api/client/sites/{site_id}/wordpress/update` and
`PUT /api/client/sites/{site_id}/wordpress/schedule`. These routes use the
numeric site ID and default the request body's `path` to `/`. Both return
a job that clients can track through `GET /api/client/jobs/{id}`. A client can
have one outstanding update and one outstanding schedule change across all
their sites. Identical requests reuse the existing job. A different request
of the same kind receives HTTP 429 until the outstanding job finishes.
