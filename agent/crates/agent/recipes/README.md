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
requests to hidden paths at the site root and in subfolders.

`appinstall.update` takes the same `site_id` object and the installed app's
`path`. The agent verifies that the active site has a Joomla install recorded
there and returns a conflict for managed updates. Update support requires
recoverable rollback of both the installation files and database, plus a
protected update archive verified against official Joomla release metadata.
