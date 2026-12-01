import { onMounted, onScopeDispose, ref, shallowRef } from 'vue'

import { ApiError, apiErrorMessage } from '../shared/api/panel'
import { useToasts } from '../shared/toasts'

export function useResource<T>(load: (signal: AbortSignal) => Promise<T>, fallback: string) {
  const data = shallowRef<T | null>(null)
  const pending = ref(true)
  const error = ref('')
  let request: AbortController | undefined

  async function refresh() {
    request?.abort()
    const current = new globalThis.AbortController()
    request = current
    pending.value = true
    error.value = ''
    try {
      const result = await load(current.signal)
      if (!current.signal.aborted) data.value = result
    } catch (failure) {
      if (current.signal.aborted) return
      data.value = null
      error.value = failure instanceof ApiError && [404, 501].includes(failure.status)
        ? 'This feature is unavailable on this server.'
        : apiErrorMessage(failure, fallback)
    } finally {
      if (!current.signal.aborted) pending.value = false
    }
  }

  onMounted(refresh)
  onScopeDispose(() => request?.abort())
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

export function formatDate(value: string | null) {
  if (!value) return '—'
  // The panel database stores UTC. Its older rows carry no timezone suffix.
  return new Date(/(?:Z|[+-]\d\d:\d\d)$/i.test(value) ? value : `${value}Z`).toLocaleString()
}

export function splitLines(value: string) {
  return value.split('\n').map((line) => line.trim()).filter(Boolean)
}
