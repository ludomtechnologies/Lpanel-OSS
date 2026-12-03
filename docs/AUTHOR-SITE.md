# Author back-office on a co-hosted portal

Install an OSS release with author support and a compatible co-hosted Lpanel-Account portal. The author deployment uses the portal's PostgreSQL and operations Unix sockets. The companion LPanel-Author release must include its `deploy/cohost/` scripts and support the portal schema revision in use.

On a new server, add `--with-author --author-domain author.example.com` to the `--with-account-portal` installer command. On a server already running the co-hosted portal, add the back-office with the downloaded installer:

```sh
sudo bash install.sh --with-author --author-domain author.example.com
```

Use a hostname distinct from the panel, mail, landing and account domains. The hostname and its subdomains must be clear of hosted sites and aliases. For DNS-only service, point it at the panel server and allow HTTP-01 validation on port 80. For Cloudflare-proxied service, select Full (strict) and supply a DNS-01 token through the existing `LPANEL_CLOUDFLARE_TOKEN` option or credential file. The issuer tries the shared `/etc/lpanel/cloudflare.ini` first. If it cannot issue for the author zone, the add-on installer can use the supplied token in a separate root-owned `0600` credential under `/etc/lpanel-author/`. Certbot uses that file for the author certificate and its renewals. Other domains retain their existing renewal credentials. The HTTPS vhost responds with HTTP 503 until an origin certificate is available and initial author ingress passes both web and API checks through local nginx. If issuance is deferred or fails, run `sudo lpanel-system ssl author.example.com` after DNS and certificate credentials are ready. Shared certificate reloads and panel releases preserve a pending author vhost and verify nginx independently of author application health. [Cloudflare setup](CLOUDFLARE.md)

Install `openssh-client` on the host. Before running the installer, provision a Git SSH allowed-signers file from a trusted copy of the release signing public key. For example, save a line of the form `release@example.com namespaces="git" ssh-ed25519 <public-key>` in `author-allowed-signers` and install it as root.

```sh
sudo install -d -m 0700 -o root -g root /etc/lpanel-author
sudo install -m 0600 -o root -g root author-allowed-signers /etc/lpanel-author/allowed_signers
```

Sign the deployable tip of `main` with an allowed key using Git SSH signing. The host verifies the candidate and the rollback revision against the local signer file. Keep the previous key trusted during rotation until a revision signed by the replacement key is deployed and any pending recovery is resolved.

The installer prompts without echoing for a separate, fine-grained GitHub token with read-only Contents access to `ludomtechnologies/LPanel-Author`. Automated installations can pass `LPANEL_AUTHOR_GITHUB_TOKEN` in the installer's environment. A rerun can reuse the stored token or verify and replace it with a new token. When retrying before the author domain is enabled, the installer fetches and verifies the current `main` revision and requires a fast-forward from any existing checkout. Keep `/etc/lpanel-author/github.token` and any staged token files out of deployment backups and container mounts. The host updater uses the token only for GitHub requests.

## Updates and diagnostics

```sh
sudo lpanel-author-update --check
sudo lpanel-author-update
sudo lpanel doctor
```

`--check` returns 0 when current and 10 when a trusted fast-forward update is available. An update requires the web and API paths to be healthy through the author HTTPS vhost before it changes the checkout. The updater records the previous revision, deploys the signed candidate, and verifies both sockets and HTTPS paths before recording its commit. Any failed step before commit triggers a redeploy and verification of the previous revision. The next invocation rolls back an interrupted uncommitted update and exits after recovery. For a committed update it cleans up the journal and keeps the deployed revision. The portal updater refuses to change the shared schema while author rollback is pending. Keep all mutable deployment data outside `/opt/lpanel-author/src`. The wrappers expect a clean checkout and recovery discards partial checkout changes. The co-host deployment scripts own migrations, compatibility checks and data recovery. Review `/var/log/lpanel/author-deploy.log` if deployment fails. Run portal and author updates through their host wrappers so both use `/etc/lpanel-account/.lpanel-update.lock`.

`sudo lpanel doctor` checks name resolution, the local origin certificate, socket permissions, container TCP listeners, API/web health through nginx, and the API's schema and protocol report. nginx requires the author hostname in both TLS SNI and the HTTP Host header. It uses the original connection peer for forwarding and login rate limits in DNS-only mode. In Cloudflare-proxied mode it uses nginx's trusted Cloudflare client address. Run `sudo lpanel-system render` after switching proxy modes so nginx reevaluates the DNS records. Author authentication, mandatory TOTP and account lockout are enforced by LPanel-Author.

## Companion deployment interface

- `/opt/lpanel-author/src/deploy/cohost/install.sh` receives `--domain`, `--config-dir`, `--api-socket` and `--web-socket`. It must support retrying an incomplete installation. The updater invokes `deploy/cohost/update.sh --config-dir /etc/lpanel-author` and uses the same command to redeploy after rollback. `deploy/cohost/author.sh` is the entry point for author account management.
- The local Compose `api` and `web` services use `network_mode: none` and bind the author socket directory. `/run/lpanel-author` is a root-owned `www-data` directory with mode `0750` or `0755`. `api.sock` and `web.sock` are `root:www-data` and mode `0660`.
- The web socket returns HTTP 200 at `/`. A compatible API returns HTTP 200 at `/health` with `code` set to `null`, `protocol_version` set to the integer `1`, the observed `author_revision`, and matching `portal_revision` and `operations_revision` values. The API verifies its compatibility matrix and reports HTTP 503 when the schema or portal operations protocol is incompatible. Keep the health response fixture identical in Lpanel-OSS and LPanel-Author. [Health response fixture](author-health-fixture.json)
