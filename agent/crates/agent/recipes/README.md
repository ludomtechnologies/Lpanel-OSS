# Quick app recipes

Add a TOML file named `wordpress.toml`, `laravel.toml`, or `joomla.toml` in
this directory. Cargo embeds these files into the agent binary. The official
recipes are delivered in T14.3–T14.5. The fixtures exercise the engine with
fake downloads, commands, and database operations.

`appinstall.run` takes `site_id` as an object with the hosting account
`user` and primary `domain`. Callers resolve the API's numeric site ID to this
identity before invoking the agent. Send the admin password as a UTF-8 line
immediately after the JSON request line on the Unix socket. The password must
be 12–128 bytes (12–72 for Joomla) and contain no control characters. The agent closes the
connection after the final response.

The agent sends JSON-lines progress events with the same request `id`,
`event` set to `progress`, a one-based `step`, and the step `kind`. Step
zero is used for `publish` and `rollback`. The final line uses the normal
agent success or error envelope.

| Step | Fields and behavior |
| --- | --- |
| `download` | `url` and `checksum_url` are HTTPS templates. The checksum source supplies a bare SHA-256 or a SHA-256 list naming the archive. With `checksum_format = "github_release"`, it supplies stable release metadata with a SHA-256 digest for the exact asset. Older Joomla releases provide the digest in the release notes. The agent verifies the archive before making it available to extraction. |
| `extract` | Unpacks the verified `.tar` or `.tar.gz` in the workspace as the site user. `strip_components` defaults to zero. |
| `create_database` | Creates `db_name` and a local login of the same name with a generated password. |
| `run` | `argv` is an array starting with an absolute PHP, WP-CLI, or Composer executable. Optional `stdin` is a template. `timeout_seconds` and `memory_mb` default to 60 and 256. |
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
