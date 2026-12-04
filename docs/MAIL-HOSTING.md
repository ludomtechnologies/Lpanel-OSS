# Hosted mail

R4.1 adds incoming SMTP routing, TLS-protected IMAP and POP3, per-mailbox quotas, forwarding, catch-all delivery, and automatic replies. A mail domain is the primary name of a provisioned Lpanel site. Clients manage authorized domains in **Mail**. In **Mailboxes**, administrators authorize domains, check mailbox usage, and clear mail settings.

## Enable on a panel server

Use these steps on a dedicated panel host with the installer-managed Postfix configuration.

1. Back up `/etc/postfix` and `/etc/dovecot` if present. Install the distribution packages `dovecot-imapd`, `dovecot-pop3d`, `dovecot-lmtpd`, and `dovecot-sieve`. Use Dovecot 2.3 or 2.4 with ARGON2ID support.
2. Provision a dedicated system account and mount an XFS filesystem at `/var/vmail` with the `prjquota` mount option. An ext4 volume with the `project` and `quota` features and `prjquota` also works. Give it independent capacity from the panel, hosting account homes, and Postfix queue filesystems. Configure it to mount at boot. Run these commands as root on the panel server with the volume mounted.

   ```bash
   useradd --system --user-group --home-dir /var/vmail --shell /usr/sbin/nologin lpanel-vmail
   chown root:lpanel-vmail /var/vmail
   chmod 0710 /var/vmail
   ```

3. Install the mail recovery hook from the active release.

   ```bash
   install -o root -g root -m 0644 /opt/lpanel/current/packaging/mail-recover-on-start.py /etc/lpanel/mail-recover-on-start.py
   ```

   Add this systemd drop-in to the active Postfix service. On systems with a `postfix@-.service` instance, add it to that instance. Otherwise use `postfix.service`.

   ```ini
   [Service]
   ExecStartPre=+/usr/bin/python3 -I /etc/lpanel/mail-recover-on-start.py
   ```

   Add the same pre-start command to `dovecot.service` and require the mail volume.

   ```ini
   [Unit]
   RequiresMountsFor=/var/vmail
   ConditionPathIsMountPoint=/var/vmail

   [Service]
   ExecStartPre=+/usr/bin/python3 -I /etc/lpanel/mail-recover-on-start.py
   ```

   Configure Postfix to listen on the intended interfaces and apply that listener configuration during setup. Postfix requires a service restart when changing `inet_interfaces`.

   ```bash
   postconf -e 'inet_interfaces = all'
   systemctl daemon-reload
   systemctl restart postfix
   systemctl enable --now dovecot.service
   ```

   If you previously used the preview pause conditions, finish mail recovery with the previous release before replacing its drop-ins.

4. Provide a client-trusted TLS certificate for `LPANEL_MAIL_HOST` under `/etc/letsencrypt/live/<mail-host>/` or `/etc/lpanel/ssl/system/<mail-host>/`, using `fullchain.pem` and `privkey.pem`. Run `lpanel-system render` to apply the system certificate to Postfix. Configure the certificate renewal hook to reload Dovecot and Postfix so they pick up the renewed files. Keep the certificate paths stable across renewal.
5. Add `LPANEL_MAIL_HOSTING=1` to `/etc/lpanel/lpanel.conf` and restart `lpanel-agent.service` and `lpanel-api.service`. The first saved mail configuration takes ownership of `/etc/dovecot/dovecot.conf` and publishes a managed section in `/etc/postfix/main.cf`. Postfix remains the panel's local SMTP transport.
6. Allow inbound TCP 25, 993, and 995 as needed. Publish a DNS-only address record for the mail host. Before selecting **Authorize mail** in the admin panel, verify that the domain owner has delegated mail delivery to this server. An applied mail configuration makes Postfix route locally even before public MX records change. Save and apply the domain's mail settings, then point its MX at the mail host.

Set mail clients to use the full mailbox address as the username and TLS on port 993 for IMAP or 995 for POP3. Automatic replies are sent by Sieve at most once per sender in a seven-day window. Bare forwarding addresses and the catch-all route incoming messages directly to their destinations. A destination on the same domain must be an existing mailbox.

Each hosting plan can set a mail quota in MiB. A blank mail quota uses 1 GiB, capped by the account's provisioned disk allowance when present. Mailbox quotas across the account's sites share that limit. Each account stores its mail under `/var/vmail/<account>`, with hard project limits on allocated blocks and 64 inodes per MiB. Directories, small messages, and Dovecot metadata count toward the hard limits. New allocations leave at least 10% of usable space or 1 GiB, whichever is larger, and at least 10% of available inode capacity or 1,024 inodes, whichever is larger. Run `lpanel doctor` to check project quota enforcement.

Mail updates validate staged files, check new user records through Dovecot, and check the published Postfix maps through its running lookup service. Removals withdraw routing before removing the user records. The agent uses reloads for tenant changes. Changed credentials become usable after the agent has revoked the affected sessions and recorded a durable commit. Systemd runs recovery before either daemon starts after a reboot. Recovery restores the previous revision if publication was interrupted before commit and finishes publishing a committed revision if necessary.

Removing a mailbox deletes its stored messages after the change commits. Administrators can clear mail for a site or the whole account after confirming permanent message deletion. Web hosting suspension leaves mail available. A downgrade to a release without hosted mail requires clearing mail domains first. Database-restoring rollbacks also require an empty mail configuration in the backup.

Back up the panel database and `/var/vmail` together. Keep the associated privileged mail state at `/var/lib/lpanel-agent/mail.json` when backing up or restoring a server. It holds the published configuration revision and any interrupted mailbox cleanup.

If upgrading a preview installation with flat or numeric account directories, schedule a maintenance window and back up the mail volume before switching layouts. Prepare an enforced project for each account on the new volume using the account's reserved numeric UID as the project ID. Set both hard limits as above, enable project inheritance on `/var/vmail/<account>`, and give `lpanel-vmail` ownership and mode `0700` on that directory. Restore active mailbox trees under their account directories as `lpanel-vmail` so the restored files inherit the project and count against its limits. Match mailbox IDs to accounts using the backed-up mail state. Keep the old trees in the backup and publish a mail settings change to regenerate Dovecot's mailbox paths before reopening mail traffic.
