import type { PanelApi, Updates } from '../shared/api/panel'

const pollInterval = 2_000
const pollTimeout = 10 * 60_000

type UpdateResult = Updates & { manual_status: NonNullable<Updates['manual_status']> }

export function waitForUpdate(
  loadUpdates: PanelApi['updates'], attemptId: string, signal: AbortSignal,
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
        const updates = await loadUpdates(polling.signal)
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
              finish({ ...updates, manual_status: status })
              return
          }
        }
      } catch {
        // The API or reverse proxy can be temporarily unavailable during activation.
      }
      if (!polling.signal.aborted) retry = globalThis.setTimeout(poll, pollInterval)
    }

    signal.addEventListener('abort', stop, { once: true })
    void poll()
  })
}
