# Cloudflare

LUDOM PANEL recognizes system domains resolving to Cloudflare's published IPv4 or IPv6 ranges as **proxied by Cloudflare — OK** during installation. This detects the proxy; it cannot verify that the origin address configured in Cloudflare is this server. Check that address in Cloudflare's DNS dashboard.

## Choose proxy status per domain

| Domain | Cloudflare DNS setting | Notes |
|---|---|---|
| Admin Panel (`admin.example.com`) | Proxied or DNS-only | Proxying adds Cloudflare protection; consider upload limits below. |
| Client Panel (`panel.example.com`) | Proxied or DNS-only | Use DNS-only when clients need uploads above the Cloudflare limit. |
| Landing Page (`example.com`, `www.example.com`) | Proxied or DNS-only | Keep authenticated/API responses out of cache rules. |
| Account Portal (`account.example.com`, author server only) | Proxied or DNS-only | If proxied, configure the license API exception below. |
| Mail Server Host (`mail.example.com`) | **DNS-only (grey cloud)** | The MX target must resolve directly to the server. Cloudflare's ordinary HTTP proxy does not carry SMTP, IMAP or POP3. |
| Hosted customer websites | Proxied or DNS-only | Global real-IP restoration applies to these vhosts too. Their certificate provisioning remains the agent's responsibility. |

Keep server addresses used for node mTLS connections DNS-only as well; these connections do not use Cloudflare's HTTP proxy.

## TLS and certificates

Set **SSL/TLS → Overview → Full (strict)**. The origin needs a valid, unexpired certificate matching the hostname, issued by a public CA or Cloudflare Origin CA. The initial self-signed fallback does not satisfy Full (strict). See [Cloudflare's Full (strict) requirements](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/).

For automatic Let's Encrypt certificates on proxied system domains, provide a scoped Cloudflare API token. Certbot requires **Zone → DNS → Edit**, restricted to the zones used by these domains; see the [Certbot Cloudflare plugin credentials](https://certbot-dns-cloudflare.readthedocs.io/en/stable/#credentials). LUDOM PANEL installs `python3-certbot-dns-cloudflare`, stores `dns_cloudflare_api_token` in `/etc/lpanel/cloudflare.ini` as root, mode **0600**, and passes only the credentials filename to Certbot.

The installer accepts `--cloudflare-token TOKEN` or `LPANEL_CLOUDFLARE_TOKEN` in its environment. If any system domain is proxied and no token was supplied, an interactive install offers an optional hidden prompt; Enter skips it. Prefer that prompt or an environment variable to avoid putting the token in shell history/process arguments. For example, after downloading the installer:

```bash
read -rsp 'Cloudflare DNS API token: ' LPANEL_CLOUDFLARE_TOKEN; echo
export LPANEL_CLOUDFLARE_TOKEN
sudo --preserve-env=LPANEL_CLOUDFLARE_TOKEN bash install.sh
unset LPANEL_CLOUDFLARE_TOKEN
```

With credentials present, `sudo lpanel-system ssl` uses `certbot --dns-cloudflare` for proxied domains, including a certificate whose apex is DNS-only but whose `www` is proxied. Direct domains retain HTTP-01 through the shared ACME webroot. Both methods use the same `lpanel-system render` deploy hook; Certbot records the authenticator and credentials path for renewal. The token must cover every zone requested. This installer option configures system-domain certificates, not the agent's customer-site ACME operations.

To add credentials later, install the plugin with `sudo apt-get install python3-certbot-dns-cloudflare`, create `/etc/lpanel/cloudflare.ini` using a root editor with the line `dns_cloudflare_api_token = YOUR_TOKEN`, set ownership to `root:root` and mode to `0600`, then run `sudo lpanel-system ssl`.

Without a token, LUDOM PANEL skips automatic certificate requests for proxied names and prints guidance to provide one or install a **Cloudflare Origin Certificate**. Generate an Origin Certificate covering the proxied hostname in Cloudflare, then install its certificate chain and private key in the paths below (replace the example domain and source filenames):

```bash
sudo install -d -m 0700 /etc/lpanel/ssl/system/admin.example.com
sudo install -m 0644 origin.pem /etc/lpanel/ssl/system/admin.example.com/fullchain.pem
sudo install -m 0600 origin.key /etc/lpanel/ssl/system/admin.example.com/privkey.pem
sudo lpanel-system render
```

LUDOM PANEL prefers an existing Let's Encrypt certificate, then this manual certificate, then the self-signed fallback. Manual certificates persist across renders and need manual renewal. Origin CA certificates are for Cloudflare-to-origin traffic; browsers and non-Cloudflare clients do not trust them directly. Use a publicly trusted certificate for DNS-only names, particularly mail. See [Cloudflare Origin CA](https://developers.cloudflare.com/ssl/origin-configuration/origin-ca/).

## Real client IPs and portal limits

`lpanel-system render` writes `/etc/nginx/conf.d/lpanel-00-realip.conf` at nginx's HTTP scope, so it covers admin, client, landing, account and hosted-site vhosts. It sets `real_ip_header CF-Connecting-IP` and trusts only CIDRs downloaded over HTTPS from [Cloudflare IPv4 ranges](https://www.cloudflare.com/ips-v4) and [Cloudflare IPv6 ranges](https://www.cloudflare.com/ips-v6). Both lists must be nonempty and contain valid public CIDRs of the correct family before they replace the cache at `/var/lib/lpanel/cloudflare-ips.txt`. Failed downloads or validation retain the last good list. If no list is available on first install, no proxy IPs are trusted until a refresh succeeds.

The panel firewall matches the peer IP of an inbound connection. On proxied domains the peer is a Cloudflare edge, so LUDOM PANEL’s per-IP denies cannot filter individual visitors. Configure visitor IP blocks in Cloudflare. When a firewall policy uses Cloudflare exceptions, the refresh applies nginx’s verified edge ranges to the allowed HTTP(S) ports. Explicit firewall denies take precedence over edge and panel access exceptions.


The daily `lpanel-cloudflare-ips.timer` refreshes both lists. nginx configuration is replaced atomically, tested with `nginx -t`, and reloaded only after validation succeeds. A rejected configuration or failed reload restores the previous configuration and cache. To refresh or inspect manually:

```bash
sudo lpanel-system cloudflare-ips
sudo systemctl status lpanel-cloudflare-ips.timer
sudo journalctl -u lpanel-cloudflare-ips.service
sudo lpanel-system status
```

The account portal's **per-IP rate limits depend on this real-IP configuration**: nginx forwards its normalized `$remote_addr` through the trusted Unix-socket API proxy. Without the Cloudflare trust list, many customers can share a Cloudflare edge address and exhaust the same rate-limit bucket. Direct requests from untrusted IPs cannot override the peer IP by supplying `CF-Connecting-IP`. Keep Cloudflare's Pseudo IPv4 setting from overwriting client IP headers if you need the original IPv6 address.

## Account portal WAF exception

License activation and refresh are server-to-server JSON requests and cannot solve browser challenges. On the **account portal's zone**, create a WAF custom rule before challenge/block rules, matching only the portal host and license API path:

```text
(http.host eq "account.example.com" and starts_with(http.request.uri.path, "/api/v1/licenses/"))
```

Choose **Skip** for the managed WAF/challenge features and remaining custom rules that would challenge these requests. Select Super Bot Fight Mode and Browser Integrity Check where applicable. Keep the exception scoped to this path; the portal still validates license keys/fingerprints and enforces its own PostgreSQL-backed IP/key limits. Configure a cache bypass for the same path so clients always receive the live JSON response. Cloudflare documents the [available Skip options](https://developers.cloudflare.com/waf/custom-rules/skip/options/).

Free Bot Fight Mode cannot be skipped with a custom WAF rule. If it challenges the license API, disable it for that zone or use DNS-only for the account portal. See [Bot Fight Mode considerations](https://developers.cloudflare.com/bots/get-started/bot-fight-mode/).

## Upload limits

Cloudflare caps each request body on proxied domains: **100 MB on Free and Pro**, **200 MB on Business**; Enterprise limits depend on configuration. The zone's Maximum Upload Size setting can lower the limit. A larger request receives HTTP 413 before it reaches LUDOM PANEL. See [Cloudflare's current upload limits](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/4xx-client-error/error-413/).

LUDOM PANEL's admin/client nginx vhosts allow 256 MiB and the account portal allows 8 MiB, with additional application limits. The smallest limit on the request path applies. Use DNS-only with a publicly trusted origin certificate for large panel uploads, or split requests only when the application supports it. Raising nginx's limit alone cannot raise Cloudflare's limit.
