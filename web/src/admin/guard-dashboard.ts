import type { AdminSchema } from './api'

export function protectionStatus(policy: AdminSchema['GuardPolicy'] | null, failed: boolean, unresolved: boolean) {
  if (!policy) return { label: 'Protection status unavailable', tone: undefined }
  if (!policy.scheduled && !policy.on_upload) return { label: 'Disabled', tone: undefined }
  if (failed || unresolved) return { label: 'At risk', tone: 'danger' } as const
  if (!policy.quarantine.length) return { label: 'Detect-only', tone: 'warning' } as const
  return { label: 'Protected', tone: 'success' } as const
}

export const guardEventLabels: Record<string, string> = {
  'guard.detect': 'Threat detected', 'guard.auto_quarantine': 'Automatically quarantined',
  'guard.quarantine': 'File quarantined', 'guard.restore': 'File restored', 'guard.recover': 'Entry recovered',
  'guard.delete': 'Quarantine entry deleted', 'scan.started': 'Scan started',
  'scan.finished': 'Scan finished', 'scan.failed': 'Scan failed',
}
