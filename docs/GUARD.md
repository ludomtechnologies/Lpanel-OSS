# Lpanel Guard

Guard scans local hosting account homes. Admins can set the daily schedule,
auto-quarantine severities and retention period. Daily scans, high-severity
auto-quarantine and 30-day retention are enabled by default. Admins can scan
any hosting account, and clients can scan and manage findings for their own
accounts. A scan queues email alerts with the original path for each new
finding.

The agent uses bundled YARA rules, including rules adapted from NSA
Cybersecurity under CC0 1.0.
[Upstream rules](https://github.com/nsacyber/Mitigating-Web-Shells/blob/master/core.webshell_detection.yara)
· [Upstream license](https://github.com/nsacyber/Mitigating-Web-Shells/blob/master/LICENSE.md)

An existing ClamAV installation can add detection by listening on
`/run/clamav/clamd.ctl`. Guard reports whether ClamAV provided verdicts.
Each file has its own ClamAV time budget. A rejected stream or timeout leaves
later files eligible for ClamAV scanning. Guard retries daemon connection
failures in the next batch.

The high-severity PHP input-execution heuristic reports findings without
auto-quarantining them. A separate high-severity detection such as a ClamAV
signature can still trigger the configured policy.

Guard scans account-owned regular files up to 16 MiB. It skips hard links,
symlinks, mount crossings and trees deeper than 64 directories. Scan results
include counts for files scanned, entries skipped and errors. Guard checkpoints
the walk after each batch in the private account store. The same scan job
resumes in another time slice or after an API or agent restart. A failed scan
is eligible for scheduled retry after one hour.

The agent removes quarantined files from their original paths and keeps
0600 payloads under the root-owned, 0700 `/home/.lpanel-guard` directory.
Quarantine capacity is 256 MiB per account. At the 512-finding limit, Guard
reclaims older resolved findings and checks whether live findings still refer
to unchanged files. If all records are still active, the scan reports the first
path it could not record. Retention marks findings deleted before removing their
payloads and retries interrupted cleanup.

If a file changes during quarantine, Guard puts back the displaced entry when
the original directory and name are available. Guard preserves the whole
entry, including its metadata, while the path is blocked. An admin can use
**Recover displaced entry** to retry the original path. If that path is still
unavailable, Guard returns the entry in a private, account-owned directory in
the account home and shows the recovery path on the finding.

Restore verifies the payload, scans it again and requires a matching allow-list
entry if it still triggers a detection. A finding with a ClamAV signature
requires a ClamAV verdict on restore. Restore preserves the original owner and
ordinary permissions and refuses to replace an existing entry. Guard leaves
files with extended POSIX access ACLs in place and refuses to restore older
quarantines that lack verified access permissions. Hash exceptions match
those exact bytes anywhere in the account. Path exceptions apply to future
contents at the same path.

## Upload watching design for R7.3

The agent will register inotify watches on account directories opened through
the existing confined walker. Close-write and move-into-directory events
will queue a scan of the completed file. Directory additions will register
new watches and schedule a scan of the new subtree. The watcher will
coalesce events in a bounded queue scoped to the account incarnation. Queue
overflow or a watch registration failure will schedule an account scan.

Events will supply hints only. Before scanning or quarantining, the agent
will reopen the candidate beneath the current account home and run the same
ownership, snapshot, detection, allow-list and quarantine checks as the
scheduled scanner. Account deletion will invalidate that account's pending
events. Findings will remain in the same store and use the existing alert
deduplication.
