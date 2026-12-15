import type { ClientSchema } from './api'

export function restoreOptions(archive: ClientSchema['ArchiveView'], databasesAvailable: boolean) {
  return archive.databases.map((item) => ({ ...item, disabled: !databasesAvailable || Boolean(item.restore_unsupported_reason) }))
}

export function restoreSummary(account: string, date: string, database?: string) {
  return database
    ? `Restore ${database} for ${account} from ${date}. This replaces tables in the backup. Changes since then can be lost.`
    : `Restore files for ${account} from ${date}. Matching files are overwritten. Newer files that have no match stay in place.`
}
