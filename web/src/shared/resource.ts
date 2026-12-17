import { onMounted, onScopeDispose, ref, shallowRef } from 'vue'

import { ApiError, apiErrorMessage } from './api/panel'
import { useToasts } from './toasts'

export function useResource<T>(
  load: (signal: AbortSignal) => Promise<T>,
  fallback: string,
  { keepDataOnError = false, timeoutMs }: { keepDataOnError?: boolean; timeoutMs?: number } = {},
) {
  const data = shallowRef<T | null>(null)
  const pending = ref(true)
  const error = ref('')
  let request: AbortController | undefined

  async function refresh() {
    request?.abort()
    const current = new globalThis.AbortController()
    request = current
    const timer = timeoutMs === undefined ? undefined : globalThis.setTimeout(
      () => current.abort(new ApiError(408, 'The request timed out.')),
      timeoutMs,
    )
    const cancelled = new Promise<never>((_, reject) => {
      current.signal.addEventListener('abort', () => reject(current.signal.reason), { once: true })
    })
    pending.value = true
    error.value = ''
    try {
      const result = await Promise.race([cancelled, Promise.resolve().then(() => load(current.signal))])
      if (request === current) data.value = result
    } catch (failure) {
      if (request !== current) return
      if (!keepDataOnError) data.value = null
      error.value = failure instanceof ApiError && [404, 501].includes(failure.status)
        ? 'This feature is unavailable on this server.'
        : apiErrorMessage(failure, fallback)
    } finally {
      globalThis.clearTimeout(timer)
      if (request === current) {
        request = undefined
        pending.value = false
      }
    }
  }

  onMounted(refresh)
  onScopeDispose(() => {
    request?.abort()
    request = undefined
  })
  return { data, pending, error, refresh }
}

export function useAction() {
  const busy = ref(false)
  const toast = useToasts()
  const controller = new globalThis.AbortController()
  onScopeDispose(() => controller.abort())

  async function run(action: (signal: AbortSignal) => Promise<void>, fallback: string, showApiError = true) {
    if (busy.value) return
    busy.value = true
    try {
      await action(controller.signal)
    } catch (error) {
      if (!controller.signal.aborted) {
        toast.show(showApiError ? apiErrorMessage(error, fallback) : fallback, 'error')
      }
    } finally {
      busy.value = false
    }
  }

  return { busy, run }
}

export function panelDate(value: string) {
  // The panel database stores UTC. Its older rows carry no timezone suffix.
  return new Date(/(?:Z|[+-]\d\d:\d\d)$/i.test(value) ? value : `${value}Z`)
}

export function formatDate(value: string | null) {
  return value ? panelDate(value).toLocaleString() : '—'
}
