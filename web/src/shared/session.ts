import { defineStore } from 'pinia'
import { ref } from 'vue'

import { ApiError, type LoginData, type PanelApi, type PanelUser } from './api/panel'

export const useSessionStore = defineStore('session', () => {
  const user = ref<PanelUser | null>(null)
  const restoreError = ref('')
  const signingOut = ref(false)
  const signOutBlocked = ref(false)

  async function restore(api: PanelApi, signal?: AbortSignal) {
    restoreError.value = ''
    try {
      const account = await api.currentUser(signal)
      if (!signal?.aborted) user.value = account.role === api.role ? account : null
    } catch (error) {
      if (signal?.aborted) return user.value !== null
      user.value = null
      if (!(error instanceof ApiError && (error.status === 401 || error.status === 403))) {
        restoreError.value = 'Could not verify your session. Please try again.'
      }
    }
    return user.value !== null
  }

  async function signIn(api: PanelApi, data: LoginData) {
    restoreError.value = ''
    const account = await api.login(data)
    if (account.role !== api.role) throw new Error('Unexpected panel role.')
  }

  async function signOut(api: PanelApi) {
    try {
      await api.logout()
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 401)) throw error
    }
    user.value = null
  }

  return { user, restoreError, signingOut, signOutBlocked, restore, signIn, signOut }
})
