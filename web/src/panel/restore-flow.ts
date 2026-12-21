import { t } from '../shared/i18n'

import type { ClientSchema } from './api'

export function restoreOptions(archive: ClientSchema['ArchiveView'], databasesAvailable: boolean) {
  return archive.databases.map((item) => ({ ...item, disabled: !databasesAvailable || Boolean(item.restore_unsupported_reason) }))
}

export function restoreSummary(account: string, date: string, database?: string) {
  return database
    ? t('restoreDatabaseForAccountFromDateThis', { database, account, date })
    : t('restoreFilesForAccountFromDateMatching', { account, date })
}
