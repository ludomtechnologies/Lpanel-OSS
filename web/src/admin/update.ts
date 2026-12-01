import type { AdminSchema, createAdminApi } from './api'

type UpdateStatus = AdminSchema['UpdateStatus']
type UpdateReader = Pick<ReturnType<typeof createAdminApi>, 'health' | 'updates'>

export async function boundedRequest<T>(signal: AbortSignal, load: (signal: AbortSignal) => Promise<T>) {
  const controller = new globalThis.AbortController()
  const abort = () => controller.abort()
  if (signal.aborted) abort()
  else signal.addEventListener('abort', abort, { once: true })
  const timer = globalThis.setTimeout(abort, 10_000)

  try {
    return await load(controller.signal)
  } finally {
    globalThis.clearTimeout(timer)
    signal.removeEventListener('abort', abort)
  }
}

function pause(signal: AbortSignal) {
  return new Promise<void>((resolve) => {
    function done() {
      globalThis.clearTimeout(timer)
      signal.removeEventListener('abort', done)
      resolve()
    }
    const timer = globalThis.setTimeout(done, 2_000)
    signal.addEventListener('abort', done, { once: true })
  })
}

export async function waitForUpdate(
  api: UpdateReader,
  currentVersion: string,
  baseline: UpdateStatus,
  signal: AbortSignal,
  onProgress: (message: string) => void,
) {
  const deadline = Date.now() + 5 * 60_000
  while (!signal.aborted && Date.now() < deadline) {
    const [health, status] = await boundedRequest(signal, (request) =>
      Promise.allSettled([api.health(request), api.updates(request)]),
    )
    if (signal.aborted) return { state: 'cancelled' } as const

    if (status.status === 'fulfilled') {
      const { state, message, checked_at, current, latest } = status.value
      // Activation can serve health checks before it commits or rolls back.
      if (state === 'updated' && latest && latest === current &&
          current !== currentVersion && health.status === 'fulfilled' &&
          health.value.status === 'ok' && health.value.version === current) {
        return { state: 'updated', version: current } as const
      }
      const changed = checked_at !== baseline.checked_at || state !== baseline.state || message !== baseline.message
      if (changed && ['failed', 'blocked', 'rolled_back', 'up_to_date'].includes(state)) {
        return { state: 'finished', message: message || 'The update ended without changing the release.' } as const
      }
      if (state === 'updating' && message) onProgress(message)
    }
    if (health.status === 'rejected') onProgress('Waiting for the panel to reconnect…')

    if (!signal.aborted) await pause(signal)
  }
  if (signal.aborted) return { state: 'cancelled' } as const
  return { state: 'timeout' } as const
}
