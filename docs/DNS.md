# Authoritative DNS

Lpanel can publish native zones for hosted site domains and aliases on the panel server. Enable the feature after provisioning a dedicated PowerDNS Authoritative instance on that server. Existing domains can keep their current DNS provider. Creating a zone in Lpanel leaves registrar delegation unchanged.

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

The client editor accepts a relative name or `@`, a TTL from 60 to 86400 seconds and up to 100 editable records per zone. Enter MX values as `priority host`, SRV as `priority weight port host`, and CAA as `flags tag value`. Use fully qualified hostnames for targets. In a template, `@` can also stand in for the new zone's apex when used as a record target. Enter TXT as plain text. Lpanel handles quoting, splits long values into DNS character strings and limits the total TXT size at each name so the records fit in one TCP response. Apex NS and SOA are managed by the system.

Lpanel excludes zones that overlap panel or nameserver hostnames. An account can publish a zone only if its subtree contains no names held by another account. This includes pending hosted names, legacy wildcard aliases, legacy spellings canonicalized with the web namespace, and account mail domains where that namespace is present. The worker checks ownership when it claims a change. After acquiring its configuration lock, the agent asks the API to confirm the same ownership generation before changing any files. The API checks the current namespace and holds the SQLite write lock through the apply.

Lpanel disallows nested managed zones because the editor does not support child delegation. It keeps an existing eligible zone when a new hostname overlaps it. If both names are new, the parent gets the zone. Add records for a nested hostname through the parent zone when the account manages that parent. The worker verifies withdrawal of an overlapping zone before publishing its replacement. Deleted hosting domains and aliases stay reserved until verified withdrawal, even when the worker is disabled or a withdrawal fails. Allow for the remaining TTL of previously published records when reassigning a domain.

SQLite stores the desired zone records and verified publication receipts. The agent stages each change with a configuration backup and validates the entire candidate set before reload. It checks the PowerDNS control replies and queries the authoritative SOA serial before committing. A failed apply restores the previous files and verifies the previous live SOA if reload was attempted. The worker retries queued changes. For recovery from loss of the PowerDNS files, restore a consistent copy of the zone directory and registry with the corresponding panel database. Setting `LPANEL_DNS_ENABLED=false` stops reconciliation and disables editing. It leaves already published zones serving, so migrate delegation before retiring PowerDNS. [PowerDNS BIND backend](https://doc.powerdns.com/authoritative/backends/bind.html) · [PowerDNS whole-set validation](https://doc.powerdns.com/authoritative/manpages/pdnsutil.1.html#zone-check-all-exit-on-error)

A release rollback with `--restore-db` requires an empty managed PowerDNS registry and zone directory. Migrate delegation and verify withdrawal before restoring a database backup. With the activation lock held, Lpanel clears publication receipts and dispatch leases in the staged database before installing it. Restored zones remain pending until the worker verifies a fresh apply or withdrawal. Automatic recovery from a failed activation restores the database snapshot from the same locked switch, during which PowerDNS storage cannot change. A schema-compatible rollback that keeps the current database also keeps the DNS ownership reservations.

## DNSSEC

DNSSEC is optional on the existing PowerDNS BIND backend. Start with a dedicated metadata database containing no keys for zones managed by Lpanel. As root, create the key snapshot directory and metadata database once. Preserve both on upgrades.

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

Lpanel schedules a new ZSK after 90 days. Both ZSKs sign for at least 48 hours before Lpanel retires the old one. Resolvers continue to validate through the KSK and the DS already at the registrar. The agent journals the root-only key snapshots alongside zone files and applies the per-zone key rows in one SQLite transaction. Recovery restores the previous files and reconciles the key rows before contacting PowerDNS, which lets the agent recover a hot SQLite journal even if the daemon is down. If the control socket is unavailable during replay, the agent attempts to start `pdns.service` and verifies the restored answers before clearing the transaction journal. Back up the key snapshots and metadata database alongside the zone files and the corresponding panel database. Keep those backups private.

To disable DNSSEC, record the current parent DS TTL, remove the DS at the registrar, and verify that all of the parent's authoritative servers have stopped serving it. In the zone details, confirm removal and enter the old TTL in seconds. Enter zero if you never published a DS. Signing continues for at least the old DS TTL or 48 hours, whichever is longer. Lpanel keeps a retiring signed zone reserved and serving during that wait. If you are moving the zone to another provider, verify the new delegation before withdrawing the old zone. Turning off `LPANEL_DNSSEC_ENABLED` closes enrollment. Existing signing, scheduled rollovers and pending withdrawals continue while the DNS worker is enabled. [PowerDNS DNSSEC modes](https://doc.powerdns.com/authoritative/dnssec/modes-of-operation.html) · [DNSSEC rollover timing](https://www.rfc-editor.org/rfc/rfc6781.html)

## R3.3 clustering design

Keep SQLite as the single writer for DNS intent. Extend the publication receipt to include a DNS generation, a serial and the acknowledgement from each configured DNS server. Allocate RFC 1982 serials durably before publication so rollbacks can republish the previous content with a newer serial. Plan a full resync for secondaries that lose their state or fall behind the serial window.

For clustering, use a PowerDNS primary on the panel and PowerDNS secondaries on separate servers. Enable transfers only for provisioned peers with TSIG and source ACLs. Ship only signed zone transfers to public secondaries and keep signing keys on the primary. Provision membership and descriptive status over the existing node mTLS channel. Make withdrawals explicit on every peer, since AXFR and IXFR do not provide zone deletion. Verify matching SOA, DNSKEY, RRSIG and denial answers on each authoritative server before counting a peer as current or showing a DS for the registrar. [PowerDNS BIND backend](https://doc.powerdns.com/authoritative/backends/bind.html) · [DNS operation modes](https://doc.powerdns.com/authoritative/modes-of-operation.html)
