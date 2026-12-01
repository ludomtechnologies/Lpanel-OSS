# Releasing Lpanel (and how auto-update works)

Every GitHub release is an update. Servers check once a day (`lpanel-update.timer`, around 03:00–06:00 server time), download the release for their CPU, verify it, and switch to it with automatic rollback if the new version doesn't come up healthy.

## One-time setup: release signing key (strongly recommended)

Without a signature, anyone who gets write access to the repo (a stolen token, a compromised account) can push root code to every server. Sign releases:

```bash
# on your own machine, NOT on a server
minisign -G -W -p lpanel.pub -s lpanel.key      # -W = no password, so CI can sign
```

1. GitHub → repo **Settings → Secrets and variables → Actions → New repository secret**
   Name `MINISIGN_KEY`, value: the full contents of `lpanel.key`.
2. Copy the **second line** of `lpanel.pub` (the one starting with `RW…`) into `LPANEL_PUBKEY=""` near the top of `install.sh`, then commit.
3. Keep `lpanel.key` backed up offline. If it leaks, generate a new key, update both places, and reinstall `/etc/lpanel/release.pub` on existing servers.

Servers installed with a key **refuse unsigned or wrongly signed releases**. Servers installed without a key only check SHA-256 checksums.

## Cutting a release

```bash
git switch main && git pull
git tag -a v0.1.0 -m "Lpanel 0.1.0"
git push origin v0.1.0
```

The `Release` workflow then:
1. checks the tag is semver,
2. builds and tests the web app, then the agent and API on amd64 and arm64 runners,
3. uses the packaged Python interpreter and API wheels offline and runs `lpanel db migrate` twice against a temporary SQLite database on each architecture before uploading its tarball,
4. writes `SHA256SUMS` (also covering `install.sh`) and signs it if `MINISIGN_KEY` is set,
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
git tag -a v1.6.0 -m "Lpanel 1.6.0 [manual-update]"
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

Copy the release tarball for the server's CPU and its `SHA256SUMS` into the same directory. Keep the original `lpanel-VERSION-linux-ARCH.tar.gz` filename. If the installer or server has a release signing key configured, also copy the matching `SHA256SUMS.minisig`. For an unsigned test build, generate the manifest in the output directory with `sha256sum lpanel-0.1.0-beta.1-linux-amd64.tar.gz > SHA256SUMS`.

```bash
sudo bash install.sh --local-release /mnt/releases/lpanel-0.1.0-beta.1-linux-amd64.tar.gz
sudo lpanel-update --local /mnt/releases/lpanel-0.1.0-beta.2-linux-amd64.tar.gz
```

These commands verify the archive and check its role-specific layout in a private staging directory before applying host configuration or enrolling a node. On a fresh install with signing enabled, `minisign` must already be available so the installer can verify the signature before installing packages.

Local panel installs and updates require a release with bundled Python and the offline preflight check. The preflight installs the packaged wheels in a scratch environment and checks that the CLI can read the shipped migration head. Package installation, license activation and node enrollment still need their usual services. The optional author portal setup still fetches its own repository.

Local updates run manually and use the standard license, activation and rollback checks. If you supply `--version` with a local path, it must match the archive's version. An explicit local update with the same `VERSION` installs the supplied build in a separate release directory and keeps the former active build as the rollback target.

On a disconnected server, disable the GitHub update timer with `sudo systemctl disable --now lpanel-update.timer` after installation.

## License-token verification keys

License-token signing uses Ed25519 separately from the minisign release-signing key above. Commit only public license keys in `packaging/license-keys/<kid>.pem`; JWS tokens carry the matching protected `kid` header. Panels trust only keys shipped in the installed release, with no network key discovery. See [LICENSING.md](LICENSING.md) for token bounds and the shared portal contract.

Rotate in order: generate a new portal key without changing the signer → ship an Lpanel release containing old + new public keys → wait until refresh stats show panels on that version (or a later version carrying both) → switch portal signing to the new `kid` → remove the old public key in a later release after its tokens no longer need trust. Do not switch the signer before panels receive the new public key. Keep private signing keys offline in a password manager and on paper as well as the protected portal file; never put them in release artifacts or database backups.

## What happens on a server during an update

1. `lpanel-update` looks up the newest release on the server's channel and compares semver.
2. It downloads the tarball and `SHA256SUMS`, verifies the signature (if the server has a key) and the checksum, and rejects unsafe archive paths.
3. It extracts the candidate in a private directory, sets root ownership and removes group and world write permissions, then checks the layout of local media. It publishes the candidate under `/opt/lpanel/releases/` and uses a separate directory if either release link refers to the version path or it already exists.
4. `lpanel-activate` builds the panel venv offline and snapshots the systemd units. Immediately before the first live change it records `.pending-update`. It then stops the panel API, backs up SQLite, migrates the DB, switches `current`, installs units, restarts services, and verifies the new release's health. Local updates of older node builds can use the installed activator to perform this sequence. Older GitHub releases without this recovery protocol get the marker at handoff to their activator.
5. If activation fails, it attempts to restore the DB, switch `current` back, and restart the old version. After a verified rollback, it removes the failed candidate and that attempt's database backup.
6. It keeps the last 3 releases and the last 10 DB backups.

Panel updates require a valid signed token for the configured server fingerprint. The privileged checker applies portal refusals and signed subscription grace when deciding whether updates are allowed. The updater holds the agent's configuration lock through activation, and unresolved recovery guards block activation. Panel releases must check the license before migration and recheck it under the license lock at the release switch. If the final check denies the switch, activation restores the existing database or removes the database that migration created.

Panel DB backups and the rollback marker are stored in `/var/lib/lpanel-agent/update-backups/`. A rollback with `--restore-db` requires a backup recorded there. Panel targets must support the shared activation lock.

Preflight failures report `blocked` and leave the updater ready for another attempt. If activation is interrupted after the marker is written or rollback cannot be verified, `/opt/lpanel/releases/.pending-update` points to the retained candidate and blocks new updates. After a verified rollback, a crash between removing the candidate and clearing the marker can leave a dangling symlink. Inspect the update logs and the `current` and `previous` links, recover the host if necessary, and verify service health before removing the pending-update symlink. Keep any release referenced by `current` or `previous`.

The admin panel can show `/var/lib/lpanel/update-status.json`. If publishing final status fails after activation or rollback succeeds, the updater logs the publication error and exits successfully.

## Node app servers

Nodes don't follow a channel. Their `lpanel-update` asks the panel which version it runs (`GET /api/health`) and installs exactly that version, including a downgrade if the panel rolled back. After the panel updates, it also tells online nodes to update right away (M10). A node only swaps the `lpanel-node` binary, firewall script and units, and health-checks `http://127.0.0.1:7444/health`. Client apps keep running during a node update.

## Pulling a bad release

- Publish a fixed release (`vX.Y.Z+1`) as soon as possible. That's what servers will pick up.
- On a server that already took the bad release: `lpanel-update --rollback`. If the bad release changed the DB schema, you also need `--restore-db`, which loses changes made since the update.
- Marking the bad GitHub release as a pre-release stops `stable` servers that haven't updated yet from getting it.
