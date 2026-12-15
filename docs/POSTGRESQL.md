# PostgreSQL

Enable PostgreSQL from **Admin → Databases**. LUDOM PANEL creates a dedicated Debian
or Ubuntu cluster named `lpanel`. Applications connect over the Unix socket in
`/run/postgresql` on port `55432`. The cluster listens only on the local socket.
Use the database name and SCRAM credentials shown in the client panel.

## Enablement and recovery

The agent journals the original APT autoremove policy and the absence of the
cluster's configuration, data, log family and instance unit paths before making
changes. If those paths are occupied, including by rotated logs, enablement
stops before changing them. The distribution package transaction suppresses
creation of the package's default cluster.

The new cluster starts in `manual` mode. The agent applies the configuration
and removes PUBLIC access to the maintenance and template databases in
single-user mode. A systemd drop-in allows an explicit probe on the current
boot. After verifying the running server and its database ACLs, the agent
withdraws the probe permit, syncs `start.conf` in `auto` mode, reloads systemd,
and publishes the durable enabled marker. An interrupted enablement without a
marker stops the probe if needed and restores the snapshot, including the APT
policy. If the marker was published, recovery syncs both commit files and
finishes removing the journal. [Debian cluster startup controls](https://manpages.debian.org/bookworm/postgresql-common/pg_createcluster.1.en.html)

## Isolation and shared resources

- The cluster administrator owns each database and grants `CONNECT` and
  `CREATE` only to its assigned tenant login. The backup login has `CONNECT`
  for that database. PUBLIC and other tenants have no `CONNECT` rights.
  PostgreSQL lets object owners name other roles in object grants and policies.
  Those grants do not let the other roles connect. Deletion disables the target
  logins, terminates their sessions, and runs `DROP OWNED` in managed databases
  with dependencies before dropping the roles. LUDOM PANEL preserves the target
  database contents through dependency cleanup and drops databases after the
  roles are gone. [PostgreSQL DROP OWNED](https://www.postgresql.org/docs/current/sql-drop-owned.html)
- The cluster provides 128 connections. The agent budgets 124 for tenant login
  limits, keeps three superuser slots for administration and the agent, and
  budgets one for the backup login. PostgreSQL 16 and later also reserve the
  backup slot through `pg_use_reserved_connections`. On PostgreSQL 15 the
  agent preserves it through admission accounting. Plan updates check the
  combined demand before changing live limits. Login creation checks capacity
  again under a cluster-wide admission lock.
- Tenant logins lack `TEMPORARY` on their databases. The cluster sets
  `temp_file_limit` to 8 MiB per PostgreSQL process for query spill.
  `max_locks_per_transaction` is 64. PostgreSQL uses this setting to size a
  shared lock table, so a single transaction can use more than 64 locks.
- Role defaults are 60 seconds for `statement_timeout`, 30 seconds for
  `idle_in_transaction_session_timeout`, and 5 seconds for `lock_timeout`.
  PostgreSQL lets tenants override these three user-settable defaults for their
  own sessions, including setting them to zero. Tenants cannot increase the
  superuser-controlled temporary file limit or change the cluster connection
  and lock settings. [PostgreSQL resource settings](https://www.postgresql.org/docs/current/runtime-config-resource.html)
  [PostgreSQL client settings](https://www.postgresql.org/docs/current/runtime-config-client.html)
- The H5 account monitor includes PostgreSQL database sizes in disk usage.
  Server monitoring measures space and inodes for the data, WAL and query
  spill volumes and uses the configured disk and inode alert thresholds.
  As with MariaDB, this shared cluster uses monitor-and-alert disk accounting.
  PostgreSQL does not enforce per-tenant disk quotas. Concurrent writes,
  WAL growth and expensive queries can still affect other tenants.

## Account backups and restores

The dedicated backup login reads its assigned database through
`pg_read_all_data`. It has a fresh temporary credential and `BYPASSRLS`
during the dump, so forced row-level security does not filter table rows.
`pg_dump` uses a read-only transaction. An individual dump failure is recorded
in the archive manifest and leaves the files and successful database dumps
available. PostgreSQL large objects with restrictive privileges can require
explicit SELECT grants to the backup role. [PostgreSQL predefined roles](https://www.postgresql.org/docs/current/predefined-roles.html)

Restore uses the account's current database credentials and runs as that
tenant in a single database transaction. Before starting, it requires free
space equal to four times the size of the selected custom-format dump plus
512 MiB of WAL headroom. The check covers the data, WAL and temporary volumes
and refuses a restore if any required measurement is unavailable. This is an
admission estimate. It does not reserve disk space against concurrent activity
or bound restore amplification for every database.
