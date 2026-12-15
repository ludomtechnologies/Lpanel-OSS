# Authoritative DNS

LUDOM PANEL can publish native zones for hosted site domains and aliases on the panel server. Enable the feature after provisioning a dedicated PowerDNS Authoritative instance on that server. Existing domains can keep their current DNS provider. Creating a zone in LUDOM PANEL leaves registrar delegation unchanged.

## Enable on a panel server

1. Install the distribution packages `pdns-server`, `pdns-backend-bind` and `bind9-dnsutils`. PowerDNS serves the zones, and the agent uses `dig` to verify the SOA over loopback after each change.
2. Use the distribution's dedicated `pdns` service group and keep tenant users out of it. Set `/etc/powerdns/lpanel` and its `zones` subdirectory to `root:pdns` mode `0750`. Set `/etc/powerdns/lpanel/named.conf` and any existing zone files to `root:pdns` mode `0640`. Create an empty registry on initial setup and preserve its contents on upgrades. Remove any extended access or default ACLs from the managed paths. If upgrading from the earlier world-readable layout, restrict the parent directory first, then update the registry and zone file permissions before starting the updated worker. The agent rejects DNS changes when the managed paths it uses are insecure. [PowerDNS service permissions](https://doc.powerdns.com/authoritative/upgrading.html#systemd-service-and-permissions)
3. Configure the default PowerDNS instance with the BIND backend. Use the following settings in its effective configuration and replace the example public IP with the server's DNS listen addresses. Port 53 on `127.0.0.1` must reach this instance for verification. Allow UDP and TCP port 53 on the public DNS addresses. Leave the PowerDNS control socket local and inaccessible to tenants.

   ```ini
   launch=bind
   bind-config=/etc/powerdns/lpanel/named.conf
   bind-check-interval=0
   local-address=127.0.0.1,192.0.2.53
   local-port=53
   disable-axfr=yes
   dnsupdate=no
   primary=no
   secondary=no
   api=no
   webserver=no
   ```

4. Start or restart `pdns.service` and check that its default local control socket responds to `pdns_control ping`. Set `LPANEL_DNS_ENABLED=true` and `LPANEL_DNS_NAMESERVERS` in `/etc/lpanel/lpanel.conf`. Supply one to eight distinct, space-separated, fully qualified nameserver hostnames. Set these hostnames up in a provider-managed domain outside the hosted zones. Each name used for public delegation must resolve to an authoritative listener for this server's zones.
5. Optionally set `LPANEL_DNS_IPV4` and `LPANEL_DNS_IPV6` to the addresses for new zones' apex A and AAAA records. The configured public IP supplies a default for its address family. Review the default template in **Admin → DNS**. It also uses the panel mail host for MX and SPF when configured, and authorizes Let's Encrypt through CAA. Save a template suited to your web and mail routing before delegating customer traffic. Template edits apply to new zones.
6. Restart `lpanel-api.service`. The DNS worker backfills hosted domains and aliases and publishes new ones as they are provisioned. Check for **Published** in **Admin → DNS** and query the public authoritative listener before updating delegation at the registrar. Include the required existing records when moving an already delegated zone.

The client editor accepts a relative name or `@`, a TTL from 60 to 86400 seconds and up to 100 editable records per zone. Enter MX values as `priority host`, SRV as `priority weight port host`, and CAA as `flags tag value`. Use fully qualified hostnames for targets. In a template, `@` can also stand in for the new zone's apex when used as a record target. Enter TXT as plain text. LUDOM PANEL handles quoting, splits long values into DNS character strings and limits the total TXT size at each name so the records fit in one TCP response. Apex NS and SOA are managed by the system.

LUDOM PANEL excludes zones that overlap panel or nameserver hostnames. An account can publish a zone only if its subtree contains no names held by another account. This includes pending hosted names, legacy wildcard aliases, legacy spellings canonicalized with the web namespace, and account mail domains where that namespace is present. The worker checks ownership when it claims a change. After acquiring its configuration lock, the agent asks the API to confirm the same ownership generation before changing any files. The API checks the current namespace and holds the SQLite write lock through the apply.

LUDOM PANEL disallows nested managed zones because the editor does not support child delegation. It keeps an existing eligible zone when a new hostname overlaps it. If both names are new, the parent gets the zone. Add records for a nested hostname through the parent zone when the account manages that parent. The worker verifies withdrawal of an overlapping zone before publishing its replacement. Deleted hosting domains and aliases stay reserved until verified withdrawal, even when the worker is disabled or a withdrawal fails. Allow for the remaining TTL of previously published records when reassigning a domain.

SQLite stores the desired zone records and verified publication receipts. The agent stages each change with a configuration backup and validates the entire candidate set before reload. It checks the PowerDNS control replies and queries the authoritative SOA serial before committing. A failed apply restores the previous files and verifies the previous live SOA if reload was attempted. The worker retries queued changes. For recovery from loss of the PowerDNS files, restore a consistent copy of the zone directory and registry with the corresponding panel database. Setting `LPANEL_DNS_ENABLED=false` stops reconciliation and disables editing. It leaves already published primary zones serving. Replica serving leases still expire locally. Migrate delegation before retiring PowerDNS. [PowerDNS BIND backend](https://doc.powerdns.com/authoritative/backends/bind.html) · [PowerDNS whole-set validation](https://doc.powerdns.com/authoritative/manpages/pdnsutil.1.html#zone-check-all-exit-on-error)

A release rollback with `--restore-db` requires an empty managed PowerDNS registry and zone directory. Migrate delegation and verify withdrawal before restoring a database backup. With the activation lock held, LUDOM PANEL clears publication receipts and dispatch leases in the staged database before installing it. Restored zones remain pending until the worker verifies a fresh apply or withdrawal. Automatic recovery from a failed activation restores the database snapshot from the same locked switch, during which PowerDNS storage cannot change. A schema-compatible rollback that keeps the current database also keeps the DNS ownership reservations.

## DNSSEC

DNSSEC is optional on the existing PowerDNS BIND backend. Start with a dedicated metadata database containing no keys for zones managed by LUDOM PANEL. As root, create the key snapshot directory and metadata database once. Preserve both on upgrades.

```sh
install -d -o root -g root -m 0700 /etc/powerdns/lpanel/keys
pdnsutil create-bind-db /etc/powerdns/lpanel/dnssec.sqlite3
chown root:pdns /etc/powerdns/lpanel/dnssec.sqlite3
chmod 0640 /etc/powerdns/lpanel/dnssec.sqlite3
```

Add these settings to the same PowerDNS instance that serves the zone registry. PowerDNS reads the metadata database while the agent updates the keys. Keep PowerDNS API writes, dynamic updates, and BIND automatic reloads disabled as described above. The metadata file and its parent must have no extended ACLs.

```ini
bind-dnssec-db=/etc/powerdns/lpanel/dnssec.sqlite3
bind-dnssec-db-journal-mode=DELETE
```

Restart PowerDNS and set `LPANEL_DNSSEC_ENABLED=true` in `/etc/lpanel/lpanel.conf`, then restart the API. In **Admin → DNS**, select a published zone and enable DNSSEC. The agent generates an ECDSA P-256 key-signing key (KSK) and zone-signing key (ZSK). It checks the authoritative DNSKEY set, validates its signature against the KSK, and validates the SOA and NSEC signatures against each active ZSK. All signatures must be within their validity windows. The panel displays the SHA-256 DS after the previous unsigned DNSKEY cache window expires. Query the public authoritative endpoints before publishing that DS at the registrar. Clients can read the verified DS for their own zones.

LUDOM PANEL schedules a new ZSK after 90 days. Both ZSKs sign for at least 48 hours before LUDOM PANEL retires the old one. Resolvers continue to validate through the KSK and the DS already at the registrar. The agent journals the root-only key snapshots alongside zone files and applies the per-zone key rows in one SQLite transaction. Recovery restores the previous files and reconciles the key rows before contacting PowerDNS, which lets the agent recover a hot SQLite journal even if the daemon is down. If the control socket is unavailable during replay, the agent attempts to start `pdns.service` and verifies the restored answers before clearing the transaction journal. Back up the key snapshots and metadata database alongside the zone files and the corresponding panel database. Keep those backups private.

To disable DNSSEC, record the current parent DS TTL, remove the DS at the registrar, and verify that all of the parent's authoritative servers have stopped serving it. In the zone details, confirm removal and enter the old TTL in seconds. Enter zero if you never published a DS. Signing continues for at least the old DS TTL or 48 hours, whichever is longer. LUDOM PANEL keeps a retiring signed zone reserved and serving during that wait. If you are moving the zone to another provider, verify the new delegation before withdrawing the old zone. Turning off `LPANEL_DNSSEC_ENABLED` closes enrollment. Existing signing, scheduled rollovers and pending withdrawals continue while the DNS worker is enabled. [PowerDNS DNSSEC modes](https://doc.powerdns.com/authoritative/dnssec/modes-of-operation.html) · [DNSSEC rollover timing](https://www.rfc-editor.org/rfc/rfc6781.html)

## DNS clustering

A joined LUDOM PANEL server can serve authoritative replicas alongside its existing roles. The panel remains the zone editor and source of truth. Replicas use the existing certificate-pinned node channel on TCP 7443. Clients still query the public nameserver addresses on UDP and TCP 53.

1. Join the server from **Admin → Servers**. On the joined server, provision the dedicated PowerDNS instance and directory layout described under **Enable on a panel server**. Use an empty managed registry and zone directory. Keep AXFR, secondary mode, dynamic updates and the HTTP API disabled. Provision the BIND metadata database as described under **DNSSEC** so the node can serve presigned zones. No signing keys are needed on the node.
2. On the node create `/etc/powerdns/lpanel/replicas` as `root:root` mode `0700`. Install the optional serving-lease units below before starting PowerDNS. Set `LPANEL_NODE_DNS_ENABLED=true` in the node's `/etc/lpanel/lpanel.conf` and restart `lpanel-node.service`. Keep the flag and lease units in place until all replicas on the node have been withdrawn.
3. Give the node an external nameserver hostname under a provider-managed domain. Verify that its A and AAAA records point to the appropriate authoritative listeners, and that both UDP and TCP 53 reach PowerDNS. Keep `LPANEL_DNS_NAMESERVERS` for the panel's listeners. Set `LPANEL_DNS_CLUSTER_NODES="nd_<id>=ns2.dns.example.net"` in the panel's `/etc/lpanel/lpanel.conf`. Use **Copy ID** on the Servers page to get the joined node ID. Separate multiple entries with spaces. All names must be distinct and the total of panel and node names must be at most eight. Restart `lpanel-api.service`.
4. In **Admin → DNS**, open a zone to see each replica's verified SOA serial, state and any refresh error. A nameserver joins the zone's NS set after its node verifies a copy of the current primary snapshot. Query the public listeners directly before updating delegation at the registrar.

The panel renews a replica's serving lease every five minutes and requests a new receipt after a primary change. A replica that stays behind the primary for five minutes becomes stale, even if it still answers DNS. The panel removes it from the zone's NS set and drains cached advertisements. A receipt must also cover the upcoming NS TTL and one retry interval. On the node, each verified copy gets a 30-minute serving lease. For signed copies the lease ends at least ten minutes before the earliest RRSIG expiration. The timer checks for expired leases about every ten seconds. Use synchronized clocks on the panel and nodes. A node rejects overlapping or unmanaged zones and fences older requests after expiry or withdrawal. Keep the replica fence directory with the zone files, registry and metadata database during a restore.

To retire a nameserver, remove it from the parent delegation first and wait out the previous delegation TTL. Remove the node's entry from `LPANEL_DNS_CLUSTER_NODES` and restart the API. LUDOM PANEL verifies removal on the primary and checks the other replicas that could still advertise the name. After those copies have refreshed or expired, LUDOM PANEL waits out the 300-second in-zone NS TTL and verifies withdrawal. Re-advertisement resets the wait. Keep the node reachable until **Admin → DNS** no longer shows its replicas. The Servers page blocks removal while the node is configured or has outstanding replicas. A retiring hosted name remains reserved until withdrawal succeeds on all nodes that may hold it.

### Serving leases on joined nodes

Install these files once on each dedicated replica server. The `pdns.service` drop-in starts the timer with PowerDNS and prunes expired snapshots before opening the DNS listeners. The timer runs independently of `lpanel-node.service` and uses the currently active release. If it cannot complete an expiry check, it stops the dedicated PowerDNS listener. Use a dedicated instance so this failure affects only replicas. Routine replica updates and withdrawals require live PowerDNS. A maintenance stop is respected.

```sh
release=/opt/lpanel/current
install -d /etc/systemd/system/pdns.service.d
install -m 0644 "$release"/packaging/powerdns/lpanel-dns-expiry{.service,.timer,-failed.service} /etc/systemd/system/
install -m 0644 "$release/packaging/powerdns/lpanel-replica-leases.conf" /etc/systemd/system/pdns.service.d/
systemctl daemon-reload
systemctl restart pdns.service
```

The node prunes legacy snapshots without a serving lease at the first startup check. The panel can publish fresh copies after the timer and listener are running. PowerDNS's BIND backend has a documented SOA-expiry limitation. LUDOM PANEL enforces these serving deadlines independently of SOA expiry. [PowerDNS BIND backend expiry](https://github.com/PowerDNS/pdns/issues/11185)

### Signed replicas

For signed zones, the panel reads a TSIG-protected snapshot over loopback. Enable this on the panel before adding DNS replicas for signed zones. Keep the transfer key and DNSSEC signing keys on the panel. The replica receives public DNSKEY and RRSIG records over mTLS and verifies DNSKEY, SOA and authenticated denial answers before acknowledging publication. It refreshes signatures periodically. DS display waits until every currently advertised or draining replica has verified the matching DS and cleared its DNSKEY cache window, or has completed verified withdrawal. [PowerDNS presigned mode](https://doc.powerdns.com/authoritative/dnssec/modes-of-operation.html) · [PowerDNS TSIG](https://doc.powerdns.com/authoritative/tsig.html)

During a ZSK rollover, the 48-hour cache wait runs from the last verification of a zone signed by both keys across the primary and advertised replicas. If a draining replica never verifies both keys, its cache wait starts when LUDOM PANEL confirms withdrawal. Zone edits can publish while both keys remain active. [RFC 6781 §4.1.1.2](https://www.rfc-editor.org/rfc/rfc6781.html#section-4.1.1.2)

With the DNSSEC storage from the prior section already provisioned, create a dedicated HMAC-SHA256 key named `lpanel-dns-export` in the BIND metadata database and a matching root-only BIND key file at `/etc/powerdns/lpanel/keys/cluster-transfer.key`. This example generates the key without placing it in a command-line argument. Run it once on the panel while PowerDNS is stopped.

```sh
python3 - <<'PYKEY'
import base64
import os
import secrets
import sqlite3
from contextlib import closing

directory = "/etc/powerdns/lpanel"
name = "lpanel-dns-export"
secret = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
with closing(sqlite3.connect(f"{directory}/dnssec.sqlite3")) as db, db:
    db.execute(
        "INSERT INTO tsigkeys(name, algorithm, secret) VALUES (?, ?, ?)",
        (name, "hmac-sha256", secret),
    )
    path = f"{directory}/keys/cluster-transfer.key"
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as keyfile:
        keyfile.write(f'key "{name}" {{ algorithm hmac-sha256; secret "{secret}"; }};\n')
        keyfile.flush()
        os.fsync(keyfile.fileno())
PYKEY
```

On the panel, set `disable-axfr=no`, `allow-axfr-ips=` and `domain-metadata-cache-ttl=0` in the dedicated PowerDNS configuration. Leave per-zone IP transfer ACLs unset. Enable `workaround-11804=yes` on builds that offer it so PowerDNS sends one record per AXFR chunk. This prevents an oversized chunk from aborting a transfer for a large TXT-heavy zone. On builds without that setting, use a build that can transfer the intended zones. The agent requires a successful, authenticated transfer with matching opening and closing SOAs and a complete record count. Failed or truncated exports appear as replica refresh errors. [PowerDNS AXFR chunking setting](https://doc.powerdns.com/authoritative/settings.html#workaround-11804)

The export client connects to loopback. With this single-listener-instance setup, a copy of the export credential can authorize AXFR on **any reachable TCP listener of that instance** for every zone with a `TSIG-ALLOW-AXFR` grant for the key. PowerDNS checks valid TSIG grants before source-IP ACLs. Treat both the key file and the metadata database as transfer credentials. To revoke access immediately, remove the key from PowerDNS as well as disabling LUDOM PANEL export. Turning off `LPANEL_DNS_CLUSTER_SIGNED` alone leaves persisted grants until each zone's next signing transaction. [PowerDNS authorization order](https://github.com/PowerDNS/pdns/blob/auth-4.7.3/pdns/tcpreceiver.cc#L420-L470) · [Per-zone transfer authorization](https://doc.powerdns.com/authoritative/domainmetadata.html#tsig-allow-axfr)

On the nodes, keep `disable-axfr=yes` and set `domain-metadata-cache-ttl=0` so verification immediately sees the committed presigned metadata. Restart PowerDNS after changing those settings. Set `LPANEL_DNS_CLUSTER_SIGNED=true` on the panel and restart the agent and API.
