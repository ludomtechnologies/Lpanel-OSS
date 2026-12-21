# Page cache

On nginx 1.24 or later with PHP-FPM, a site can enable shared caching for anonymous requests. The agent checks the nginx version because older versions can expose only the first instance of a repeated upstream header to a map. The renderer needs to evaluate all Cache-Control and Vary fields. [nginx 1.22 header variables](https://github.com/nginx/nginx/blob/release-1.22.1/src/http/ngx_http_variables.c) · [nginx 1.24 header variables](https://github.com/nginx/nginx/blob/release-1.24.0/src/http/ngx_http_variables.c)

## Storage and plan changes

Mount a dedicated, persistent XFS filesystem with enforced project quotas (`prjquota`) at `/var/cache/lpanel-page-cache`. Keep its root directory root-owned and traversable by nginx. Reserve at least 256 MiB of free space beyond expected cache usage. Disable the caches before removing the mount.

The database stores the site’s enabled setting and profile. The allowance is derived from the current plan’s disk limit at apply time. An enabled site gets one twentieth of the plan’s disk limit in whole MiB, with a minimum of 1 MiB and a maximum of 256 MiB. The nginx eviction target is 75% of the hard block allowance. XFS also enforces a separate inode limit of 256 inodes per MiB.

Plan edits and moves between plans commit to the database before the reconciler publishes cache changes. Each plan’s affected vhosts and quota updates are validated and applied together. If the transaction fails, the journal restores the previous vhosts, cache generations, and quota limits. The site settings show reconciliation failures and the panel retries using the latest committed plan. The agent releases unused project reservations after their cache trees are removed and XFS reports zero remaining usage. Maintenance resumes from a persisted registry cursor.

## Where requests and responses are eligible

Only GET and HEAD requests with an empty effective body can look up a cache entry. HEAD can read an entry populated by GET. Any Cookie or Authorization value bypasses the cache. So do range requests, query strings, request cache directives, and the other request headers listed in the renderer. The query allowlist is empty. Sites that use directory password protection pause page caching.

Applications opt in with `Cache-Control: public`, a positive `s-maxage`, or a positive `X-Accel-Expires` value. Set these fields only on responses safe to share across anonymous visitors, including visitors on different IP addresses. The WordPress profile also permits anonymous HTML without one of those opt-in fields. It excludes WordPress admin, REST API, login, cron, comment, trackback, signup, activation, and XML-RPC URLs, plus WooCommerce cart, checkout, account, API, AJAX, authorization, payment, and receipt URLs. Storefronts with custom routes for private pages must mark those responses private.

Only 200, 301, and 404 responses with an explicit Content-Length of 0 to 99,999 bytes qualify. Set-Cookie and Cache-Control private, no-store, or no-cache make responses ineligible. Vary is limited to Accept, Accept-Language, and Accept-Encoding. The writer checks the eligibility rules again on the response it receives from PHP.

## Why a cache write cannot truncate the page

The public FastCGI location reads the effective request body before cache lookup. It has `fastcgi_no_cache 1`, `fastcgi_store off`, and `fastcgi_max_temp_file_size 0`. On a completed, eligible GET miss, nginx’s `post_action` replays the request to PHP through a separate, worker-only Unix listener. A cold public GET can therefore execute PHP twice. The application’s cacheable GET routes should be safe to repeat. The private listener admits up to eight fills per site and its failures occur on a separate connection after the client response has been sent. [FastCGI request handling](https://github.com/nginx/nginx/blob/release-1.26.3/src/http/modules/ngx_http_fastcgi_module.c) · [nginx request finalization and post-action](https://github.com/nginx/nginx/blob/release-1.26.3/src/http/ngx_http_request.c)

The writer uses `fastcgi_cache_path ... use_temp_path=off min_free=256m`. Cache temporary files and published entries share the same hard project quota. `fastcgi_max_temp_file_size 0` prevents ordinary response spooling. nginx exempts cache writes from that setting and can abort a response on a temporary-file write error. The private writer isolates that abort from the public FastCGI response. [FastCGI cache and buffering directives](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_cache_path) · [nginx temporary-file writes](https://github.com/nginx/nginx/blob/release-1.26.3/src/event/ngx_event_pipe.c)

## Purging

Purge URL matches the exact raw path, including the case of its percent-encoded bytes. The longest cached or individually purgeable path is 1,024 bytes. For example, `/news%2Ftoday` and `/news%2ftoday` use different keys. Purge all invalidates both spellings and every other previously cached path on the site.
