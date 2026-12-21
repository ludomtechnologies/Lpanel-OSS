# Releasing LUDOM PANEL (and how auto-update works)

Every GitHub release is an update. Servers check once a day (`lpanel-update.timer`, around 03:00–06:00 server time), download the release for their CPU, verify it, and switch to it. Activation rolls back when it can safely restore the previous release.

## Unreleased

- The admin and client panels use flatter surfaces, clearer control borders, and the LUDOM PANEL wordmark. The storefront shares the new wordmark and icons. Existing branding settings continue to supply the site name and same-origin logo.
- Product copy in the panels, emails, installer, and command help uses LUDOM PANEL. Automation can continue to use the existing commands, service names, and configuration paths.

## v0.1.0-beta.10 fixes

- Hosted mail can publish on Ubuntu 26.04. Postfix receives the staged configuration's host path. The agent also uses child-visible paths for standalone nginx and PHP-FPM validation, the ModSecurity probe and PowerDNS replica exports.
- Account quota sync and site traffic collection accept Ubuntu's root-owned `/var/log` with mode `0775` when its write group is the dedicated system `syslog` group. `lpanel doctor` identifies an unsafe hosted log directory and the rejected path.

## Release signing setup

Release publishing, installation and updates require a minisign signature. Generate the key on the owner's workstation.

```bash
minisign -G -W -p lpanel.pub -s lpanel.key
```

Replace the placeholder at `packaging/release.pub` with the complete public file. Save the contents of `lpanel.key` in the GitHub Actions repository secret `MINISIGN_KEY` and keep an offline backup. The workflow verifies the signed manifest against the public key and embeds that key in the standalone installer. Provision existing servers with the trusted public key at `/etc/lpanel/release.pub` and install `minisign` before their first signed update. Key changes require securely provisioning the replacement public key on those servers.

For a deliberately unsigned development release, give the installer or updater `--allow-unsigned` for that invocation. The tool logs the exception and still checks SHA-256. A supplied signature must verify.

## Cutting a release

```bash
git switch main && git pull
git tag -a v0.1.0 -m "LUDOM PANEL 0.1.0"
git push origin v0.1.0
```

The `Release` workflow then:
1. checks the tag is semver,
2. builds and tests the web app, then the agent and API on amd64 and arm64 runners,
3. uses the packaged Python interpreter and API wheels offline and runs `lpanel db migrate` twice against a temporary SQLite database on each architecture before uploading its tarball,
4. writes `SHA256SUMS` (also covering `install.sh`) and signs it with `MINISIGN_KEY`,
5. publishes the GitHub release with generated notes.

| Tag | Release type | Who gets it automatically |
|---|---|---|
| `v1.4.0` | normal ("Latest") | servers on the `stable` channel |
| `v1.5.0-beta.1` | pre-release | only servers on the `beta` channel |
| `v2.0.0` (major bump) | normal | nobody automatically; admins run `lpanel-update` |
| tag message contains `[manual-update]` | normal | nobody automatically |

During 0.x, a minor bump (`0.3.x` → `0.4.0`) counts as a major bump and also needs a manual update.

Use `[manual-update]` for releases that need admin attention (big migrations, config changes):
```bash
git tag -a v1.6.0 -m "LUDOM PANEL 1.6.0 [manual-update]"
```

## What a release tarball must contain

```
lpanel-X.Y.Z-linux-ARCH/
  VERSION                 X.Y.Z (must match the tag)
  bin/lpanel-agent        Rust root agent for the panel server (static musl build)
  bin/lpanel-node         Rust node agent for Node app servers (static musl build)
  bin/uv                  bundled uv, used to build the Python venv on the server
  api/python/             standalone CPython used to build and run the panel venv
  api/wheels/*.whl        the `lpanel` wheel plus all dependency wheels (offline install)
  api/PYTHON_VERSION      exact bundled version, e.g. 3.12.16
  web/panel/              admin + client panel build (served at the Panel Domain)
  web/landing/            landing page build (served at the Landing Page Domain)
  scripts/                lpanel-update, lpanel-activate, lpanel-system, lpanel-node-firewall
  packaging/systemd/panel/  unit files for the panel server
  packaging/systemd/node/   unit files for Node app servers
  packaging/license-keys/<kid>.pem  license-token verification keys (public only)
  install.sh
```

`scripts/build-release.sh` builds exactly this. `lpanel-activate` refuses a release missing anything its role needs. The same tarball serves both roles: a node simply ignores `api/` and `web/`.

The release builder pins the CPython build and SHA-256 digest for each architecture and checks the downloaded archive before extracting it. Activation builds its venv from the bundled interpreter and wheels with uv in offline mode. [Astral CPython release](https://github.com/astral-sh/python-build-standalone/releases/tag/20261124)

## Install or update from local media

Copy the release tarball, its `SHA256SUMS` and `SHA256SUMS.minisig` into a root-owned directory. The directory and files must be writable only by root. Keep the original `lpanel-VERSION-linux-ARCH.tar.gz` filename. For an unsigned fixture, generate `SHA256SUMS` with `sha256sum` and pass `--allow-unsigned`.

```bash
sudo bash install.sh --local-release /mnt/releases/lpanel-0.1.0-beta.1-linux-amd64.tar.gz
sudo lpanel-update --local /mnt/releases/lpanel-0.1.0-beta.2-linux-amd64.tar.gz
```

These commands verify the archive and check its role-specific layout in a private staging directory before applying host configuration or enrolling a node. The installer uses `minisign` to verify signed media before applying host configuration.

Local panel installs and updates require a release with bundled Python and the offline preflight check. The preflight installs the packaged wheels in a scratch environment and checks that the CLI can read the shipped migration head. Package installation, license activation and node enrollment still need their usual services. The optional author portal setup still fetches its own repository.

Local updates run manually and use the standard license, activation and rollback checks. If you supply `--version` with a local path, it must match the archive's version. An explicit local update with the same `VERSION` installs the supplied build in a separate release directory and keeps the former active build as the rollback target.

On a disconnected server, disable the GitHub update timer with `sudo systemctl disable --now lpanel-update.timer` after installation.

## License-token verification keys

License-token signing uses Ed25519 separately from the minisign release-signing key above. Commit only public license keys in `packaging/license-keys/<kid>.pem`; JWS tokens carry the matching protected `kid` header. Panels trust only keys shipped in the installed release, with no network key discovery. See [LICENSING.md](LICENSING.md) for token bounds and the shared portal contract.

Rotate in order: generate a new portal key without changing the signer → ship a LUDOM PANEL release containing old + new public keys → wait until refresh stats show panels on that version (or a later version carrying both) → switch portal signing to the new `kid` → remove the old public key in a later release after its tokens no longer need trust. Do not switch the signer before panels receive the new public key. Keep private signing keys offline in a password manager and on paper as well as the protected portal file; never put them in release artifacts or database backups.

## What happens on a server during an update

1. `lpanel-update` looks up the newest release on the server's channel and compares semver.
2. It downloads the tarball and `SHA256SUMS`, verifies the signature and the checksum, and rejects unsafe archive paths.
3. It extracts the candidate in a private directory, sets root ownership and removes group and world write permissions, then checks the layout of local media. It publishes the candidate under `/opt/lpanel/releases/` and uses a separate directory if either release link refers to the version path or it already exists.
4. The activator builds the venv offline, snapshots units and records `.pending-update`. It stops the API, snapshots SQLite, migrates or restores the database, and starts the candidate API with `LPANEL_MAINTENANCE=1`. Health and read-only routes remain available, and write requests return 503 while background workers are idle.
5. Activation checks the service PID and version through its Unix socket and through nginx. The nginx recovery journal retains the old configuration until the database metadata, links and timers are synced. The journal's durable commit decision authorizes the normal API restart. Earlier failures restore the previous release, database, nginx configuration and units. Later failures report `needs_attention` and retain the committed release and database.
6. It keeps the last 3 releases and the last 10 DB backups.

Panel updates require a valid signed token for the configured server fingerprint. The privileged checker applies portal refusals and signed subscription grace when deciding whether updates are allowed. The updater holds the agent's configuration lock through activation, and unresolved recovery guards block activation. Panel releases must check the license before migration and recheck it under the license lock at the release switch. If the final check denies the switch, activation restores the existing database or removes the database that migration created.

Panel DB backups are stored in `/var/lib/lpanel-agent/update-backups/`. The single-line `last-switch-db` marker remains readable by earlier releases. The `last-switch-db-releases` marker binds that backup to both release paths, including builds with the same version. If only the legacy marker exists, activation verifies the restored Alembic revision before allowing the switch to commit. The installed updater retains the maintenance-capable driver when selecting a legacy release.

### Rolling back account resource limits

A release without account resource limits can be selected directly when plans
are unlimited. When limits have been applied, run
`sudo lpanel-activate --remove-account-limits` on the panel before rolling back.
It pauses limit reconciliation, moves PHP pools back to their distro masters,
returns port-mode apps to their original app slices, and removes account slice
settings and dedicated unit drop-ins. Active PHP and app workers restart during
the migration. Suspended pools stay disabled, and an intentional Services stop
remains in effect. Plan settings stay in SQLite until the release switch.

If the command stops on an account, fix the reported problem and rerun it.
After it succeeds, use the usual `lpanel-activate --rollback` flow. To keep the
current release and resume applying plan limits, run
`sudo lpanel-activate --resume-account-limits`.

If a switch is interrupted with the systemd drop-in `50-lpanel-db-rollback.conf` present, inspect the nginx recovery journal's `decision` before handling the database. A committed decision retains the selected database. With the selected configuration and units verified, remove the drop-in, run `systemctl daemon-reload`, and start the API normally. Verify nginx health before clearing pending update state.

Preflight failures report `blocked` and leave the updater ready for another attempt. If a release switch is interrupted after the marker is written or rollback cannot be verified, `/opt/lpanel/releases/.pending-update` points to the retained target and blocks new switches. The updater clears the marker before discarding a candidate after verified recovery. To resolve a pending switch, inspect the update logs and the `current` and `previous` links, recover the host if necessary, and verify service health before removing the pending-update symlink. Keep any release referenced by `current` or `previous`.

Existing panels with phpMyAdmin need the nginx Lua module loaded before activation can verify the handler. Fresh panel installations include the distro package `libnginx-mod-http-lua`. Check that Nginx lists it in `nginx -T` before updating an existing phpMyAdmin panel.

The admin panel can show `/var/lib/lpanel/update-status.json`. The updater logs publication failures and preserves the result of the check or release switch.

## Node app servers

Nodes don't follow a channel. Their `lpanel-update` asks the panel which version it runs (`GET /api/health`) and installs exactly that version, including a downgrade if the panel rolled back. After the panel updates, it also tells online nodes to update right away (M10). A node only swaps the `lpanel-node` binary, firewall script and units, and health-checks `http://127.0.0.1:743/health`. Client apps keep running during a node update.

## Pulling a bad release

- Publish a fixed release (`vX.Y.Z+1`) as soon as possible. That's what servers will pick up.
- On a server that already took the bad release: `lpanel-update --rollback`. If the bad release changed the DB schema, you also need `--restore-db`, which loses changes made since the update.
- Marking the bad GitHub release as a pre-release stops `stable` servers that haven't updated yet from getting it.
