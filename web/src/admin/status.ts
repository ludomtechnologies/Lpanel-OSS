import { t, type MessageKey } from '../shared/i18n'

const statusKeys: Readonly<Partial<Record<string, MessageKey>>> = {
  active: 'statusActive',
  inactive: 'statusInactive',
  activating: 'statusActivating',
  deactivating: 'statusDeactivating',
  reloading: 'statusReloading',
  maintenance: 'statusMaintenance',
  refreshing: 'statusRefreshing',
  'not found': 'statusNotFound',
  applied: 'statusApplied',
  approved: 'statusApproved',
  deleting: 'statusDeleting',
  disabled: 'statusDisabled',
  failed: 'statusFailed',
  ok: 'statusOk',
  pending: 'statusPending',
  provisioned: 'statusProvisioned',
  queued: 'statusQueued',
  rejected: 'statusRejected',
  running: 'statusRunning',
  suspended: 'statusSuspended',
}

export function adminStatus(status: string | null | undefined) {
  const key = status && Object.hasOwn(statusKeys, status) ? statusKeys[status] : undefined
  return key ? t(key) : status ?? t('unavailable')
}
