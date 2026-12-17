import { onMounted, onScopeDispose } from 'vue'

export function useVisiblePolling(run: () => void, interval: number) {
  let timer: ReturnType<typeof globalThis.setInterval> | undefined

  function visible() {
    globalThis.clearInterval(timer)
    if (globalThis.document && !globalThis.document.hidden) {
      run()
      timer = globalThis.setInterval(run, interval)
    }
  }

  onMounted(() => {
    if (globalThis.document && !globalThis.document.hidden) timer = globalThis.setInterval(run, interval)
    globalThis.document?.addEventListener('visibilitychange', visible)
  })
  onScopeDispose(() => {
    globalThis.clearInterval(timer)
    globalThis.document?.removeEventListener('visibilitychange', visible)
  })
}
