import { ref, watch, type Ref } from 'vue'
import type { RouteLocationNormalizedLoaded } from 'vue-router'

export function useCommandTarget(main: Ref<globalThis.HTMLElement | undefined>, route: RouteLocationNormalizedLoaded, available: Ref<boolean>) {
  const selection = ref(0)
  watch([main, () => route.fullPath, available, selection], ([root, , enabled], _old, onCleanup) => {
    if (!root?.ownerDocument || !route.hash || !enabled) return
    const document = root.ownerDocument
    const id = route.hash.slice(1)
    const origin = document.activeElement
    let observer: globalThis.MutationObserver | undefined
    let target: globalThis.HTMLElement | undefined
    let addedTabIndex = false

    const highlight = (delayed = false) => {
      const element = document.getElementById(id)
      if (!element || !root.contains(element)) return false
      target = element
      observer?.disconnect()
      addedTabIndex = !target.matches('a[href],button,input,select,textarea,summary,[tabindex]')
      if (addedTabIndex) target.setAttribute('tabindex', '-1')
      target.classList.add('command-target')
      const active = document.activeElement
      target.scrollIntoView?.({ block: 'center' })
      if (!delayed || active === origin || active === document.body || active === root) target.focus({ preventScroll: true })
      return true
    }

    if (!highlight() && globalThis.MutationObserver) {
      observer = new globalThis.MutationObserver(() => highlight(true))
      observer.observe(root, { childList: true, subtree: true })
    }
    onCleanup(() => {
      observer?.disconnect()
      target?.classList.remove('command-target')
      if (addedTabIndex) target?.removeAttribute('tabindex')
    })
  }, { flush: 'post' })

  return () => {
    if (route.hash) selection.value += 1
    else main.value?.focus?.()
  }
}
