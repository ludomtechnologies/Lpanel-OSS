import { t } from '../shared/i18n'

import type { createAdminApi } from './api'

import type { UpdateLoader } from '../shared/terminal-jobs'

export async function boundedRequest<T>(signal: AbortSignal, load: (signal: AbortSignal) => Promise<T>) {
  const controller = new globalThis.AbortController()
  const timer = globalThis.setTimeout(() => controller.abort(), 10_000)
  const abort = () => {
    globalThis.clearTimeout(timer)
    controller.abort()
  }
  if (signal.aborted) abort()
  else signal.addEventListener('abort', abort, { once: true })

  try {
    return await load(controller.signal)
  } finally {
    globalThis.clearTimeout(timer)
    signal.removeEventListener('abort', abort)
  }
}

export function updateProgress(loadUpdates: ReturnType<typeof createAdminApi>['updates']): UpdateLoader {
  return async (id, signal) => {
    const { status, manual_status: manual, updater_running: running } = await boundedRequest(signal, loadUpdates)
    if (manual?.attempt_id === id) {
      const startedAt = ''
      const finishedAt = manual.checked_at
      switch (manual.state) {
        case 'updated':
          return { status: 'ok', startedAt, finishedAt, reload: true, summary: t('updatedToLudomPanelCurrent', { current: manual.current }) }
        case 'up_to_date':
          return { status: 'ok', startedAt, finishedAt, summary: t('youAreRunningTheLatestRelease') }
        case 'rolled_back':
          return { status: 'failed', startedAt, finishedAt, failure: t('updateRolledBackToLudomPanelCurrent', { current: manual.current }) }
        case 'rollback_failed':
          return { status: 'failed', startedAt, finishedAt, failure: t('rollbackFailedTheRestoredReleaseCouldNotBeVerified') }
        case 'blocked':
          return { status: 'failed', startedAt, finishedAt, failure: t('theServerCouldNotAuthorizeTheUpdateCheckThe') }
        default:
          return { status: 'failed', startedAt, finishedAt, failure: t('theUpdateDidNotCompleteReviewTheReleaseStatus') }
      }
    }
    if (running === false) {
      return { status: 'failed', startedAt: '', failure: t('theUpdateResultCouldNotBeConfirmedYetCheck') }
    }
    const phase = status?.state === 'updating'
      ? status.message.toLowerCase().startsWith('activating ') ? 'activate' : status.message.toLowerCase().startsWith('downloading ') ? 'download' : undefined
      : undefined
    return { status: 'running', startedAt: '', phase }
  }
}
