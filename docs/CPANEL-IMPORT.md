# Import a cPanel full backup

In the admin panel, open **Backups → Import from cPanel**. Upload a `cpmove-*.tar.gz` or `backup-*.tar.gz` archive, or select its filename from the server inbox.

For a server-side file, a server administrator creates `/var/lib/lpanel/cpanel-inbox` owned by `root:lpanel` with mode `0750` and places the archive there as a regular file owned by `root:lpanel` with mode `0640`. The panel copies it to private intake storage. Each archive may be up to 2 GiB compressed. Intake records an audit entry before reclaiming an archive older than seven days during another upload.

Choose an active hosting account or select a client and plan for a new one. Review the dry-run report before starting. It shows each archived document root, the chosen account-wide PHP version, database and login mappings, conflicts, and skipped content. Domains with a shared document root become aliases. When document roots are nested, files go to the most specific site's root. Other home files go in the private `cpanel-home/` directory. The importer retains links with a resolvable destination in the same mapped file tree. It preserves ordinary access permissions and strips special permission bits from archive entries.

Each supported MySQL dump maps to a new database and one schema-scoped local login. When `mysql.sql` is present, the importer uses the first supported local login per schema and combines its supported privileges. The dry run lists skipped grants by source line and skips databases without a supported local grant. If the archive has no grant file, the new local login has `SELECT` access. Original credentials are discarded. Each database appears in the client's **Databases** list after publication, when the client can set its login password and update their application connection settings.

The bounded restore path accepts UTF-8 dumps containing ordinary `CREATE TABLE` statements with `ENGINE=InnoDB` and `INSERT … VALUES` statements with literal values. It discards recognized dump headers and footers and reports unsupported SQL, including foreign keys and session settings outside the recognized dump format. The dry run reports when bounded database restore is unavailable.

Open a run's terminal to view its progress. If a run fails, resolve the reported conflict and select **Resume import**. The agent records a durable receipt before acknowledging database publication. A retry uses the receipt if the acknowledgement was lost. An interruption during publication requires a server administrator to reconcile the destination database and its publication state before proceeding. Keep the source archive available until the run completes. Existing files with different content or wider access permissions cause a conflict.

Mail, DNS, cron, and TLS migration are tracked in R14.1b.
