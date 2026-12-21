import { computed, onMounted, onScopeDispose, shallowRef, watch, type Ref } from 'vue'
import { onBeforeRouteLeave, useRouter } from 'vue-router'

import { isTwoFactorRoute } from './router'
import { useSessionStore } from './session'
import { useToasts } from './toasts'

export function useDatabaseCredential(routeName: string, generatingPassword: Ref<boolean>) {
  return usePasswordCredential<{ dbUser: string; password: string }>(routeName, generatingPassword, 'database')
}

export function usePasswordCredential<T extends { password: string }>(
  routeName: string | undefined, generatingPassword: Ref<boolean>, subject: string,
) {
  const router = useRouter()
  const session = useSessionStore()
  const toast = useToasts()
  const credential = shallowRef<T | null>(null)
  const passwordProtected = computed(() => generatingPassword.value || credential.value !== null)

  function allowNavigation() {
    if (!passwordProtected.value) return true
    toast.show(credential.value
      ? `Copy the ${subject} password and select Done before leaving.`
      : `Wait for the ${subject} password request to finish before leaving.`, 'error')
    return false
  }

  if (routeName) onBeforeRouteLeave((to) => isTwoFactorRoute(to.name) || allowNavigation())
  let removeResolveGuard: (() => void) | undefined
  onMounted(() => {
    // A request can start while a navigation is waiting for session validation.
    removeResolveGuard = router.beforeResolve((to, from) =>
      !isTwoFactorRoute(to.name) && (routeName ? from.name === routeName && to.name !== from.name : to.fullPath !== from.fullPath)
        ? allowNavigation() : true,
    )
  })

  function warnBeforeUnload(event: globalThis.BeforeUnloadEvent) {
    event.preventDefault()
    event.returnValue = true
  }

  watch(passwordProtected, (protect) => {
    session.signOutBlocked = protect
    if (protect) globalThis.window?.addEventListener('beforeunload', warnBeforeUnload)
    else globalThis.window?.removeEventListener('beforeunload', warnBeforeUnload)
  }, { flush: 'sync' })

  onScopeDispose(() => {
    removeResolveGuard?.()
    globalThis.window?.removeEventListener('beforeunload', warnBeforeUnload)
    if (passwordProtected.value) session.signOutBlocked = false
    credential.value = null
  })

  async function copyPassword() {
    const current = credential.value
    if (!current) return
    try {
      await globalThis.navigator.clipboard.writeText(current.password)
      if (credential.value === current) toast.show('Password copied.')
    } catch {
      if (credential.value === current) toast.show('Clipboard access failed. Select the password to copy it manually.', 'error')
    }
  }

  return { credential, passwordProtected, copyPassword }
}
