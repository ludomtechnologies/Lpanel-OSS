import { t } from '../shared/i18n'

import type { AdminSchema } from './api'

export function protectionStatus(policy: AdminSchema['GuardPolicy'] | null, failed: boolean, unresolved: boolean) {
  if (!policy) return { label: t('protectionStatusUnavailable'), tone: undefined }
  if (!policy.scheduled && !policy.on_upload) return { label: t('disabled'), tone: undefined }
  if (failed || unresolved) return { label: t('atRisk'), tone: 'danger' } as const
  if (!policy.quarantine.length) return { label: t('detectOnly'), tone: 'warning' } as const
  return { label: t('protected'), tone: 'success' } as const
}

export const guardEventLabels: Record<string, string> = {
  get 'guard.detect'() { return t('threatDetected') }, get 'guard.auto_quarantine'() { return t('automaticallyQuarantined') },
  get 'guard.quarantine'() { return t('fileQuarantined') }, get 'guard.restore'() { return t('fileRestored') }, get 'guard.recover'() { return t('entryRecovered') },
  get 'guard.delete'() { return t('quarantineEntryDeleted') }, get 'scan.started'() { return t('scanStarted') },
  get 'scan.finished'() { return t('scanFinished') }, get 'scan.failed'() { return t('scanFailed') },
}
