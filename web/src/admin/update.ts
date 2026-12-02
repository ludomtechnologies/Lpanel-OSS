import type { AdminSchema, createAdminApi } from './api'

const pollInterval = 2_000
const pollTimeout = 10 * 60_000

type Updates = AdminSchema['Updates']
type UpdateResult = Updates & { manual_status: NonNullable<Updates['manual_status']> }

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

export function waitForUpdate(
  loadUpdates: ReturnType<typeof createAdminApi>['updates'],
  attemptId: string,
  signal: AbortSignal,
  onProgress?: (message: string) => void,
): Promise<UpdateResult | null> {
  if (signal.aborted) return Promise.resolve(null)

  return new Promise((resolve) => {
    const polling = new globalThis.AbortController()
    const timeout = globalThis.setTimeout(stop, pollTimeout)
    let retry: ReturnType<typeof globalThis.setTimeout> | undefined

    function finish(result: UpdateResult | null) {
      globalThis.clearTimeout(timeout)
      globalThis.clearTimeout(retry)
      signal.removeEventListener('abort', stop)
      polling.abort()
      resolve(result)
    }

    function stop() {
      finish(null)
    }

    async function poll() {
      try {
        const updates = await boundedRequest(polling.signal, loadUpdates)
        if (polling.signal.aborted) return
        const status = updates.manual_status
        if (status?.attempt_id === attemptId) {
          switch (status.state) {
            case 'updated':
            case 'up_to_date':
            case 'blocked':
            case 'failed':
            case 'rolled_back':
            case 'rollback_failed':
            case 'needs_attention':
              finish({ ...updates, manual_status: status })
              return
          }
        }
        if (updates.updater_running === false) {
          finish(null)
          return
        }
        if (updates.status?.state === 'updating' && updates.status.message) {
          onProgress?.(updates.status.message)
        }
      } catch {
        if (!polling.signal.aborted) onProgress?.('Waiting for the panel to reconnect…')
      }
      if (!polling.signal.aborted) retry = globalThis.setTimeout(poll, pollInterval)
    }

    signal.addEventListener('abort', stop, { once: true })
    void poll()
  })
}
