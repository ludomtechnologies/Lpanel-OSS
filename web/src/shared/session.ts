import { defineStore } from 'pinia'
import { ref } from 'vue'

import { ApiError, type LoginData, type PanelApi, type PanelUser, type TwoFactorStep } from './api/panel'

export const useSessionStore = defineStore('session', () => {
  const user = ref<PanelUser | null>(null)
  const restoreError = ref('')
  const signingOut = ref(false)
  const signOutBlocked = ref(false)
  const twoFactorStep = ref<TwoFactorStep | null>(null)

  function matchesPanel(account: PanelUser, api: PanelApi) {
    return account.role === api.role || (api.role === 'client' && account.role === 'reseller')
  }

  async function restore(api: PanelApi, signal?: AbortSignal) {
    restoreError.value = ''
    twoFactorStep.value = null
    try {
      const account = await api.currentUser(signal)
      if (!signal?.aborted) user.value = matchesPanel(account, api) ? account : null
    } catch (error) {
      if (signal?.aborted) return user.value !== null
      user.value = null
      if (!(error instanceof ApiError && (error.status === 401 || error.status === 403))) {
        restoreError.value = 'Could not verify your session. Please try again.'
      } else {
        twoFactorStep.value = error.twoFactorStep ?? null
      }
    }
    return user.value !== null
  }

  async function signIn(api: PanelApi, data: LoginData) {
    restoreError.value = ''
    const account = await api.login(data)
    if (typeof account === 'string') {
      user.value = null
      twoFactorStep.value = account
      return account
    }
    if (!matchesPanel(account, api)) throw new Error('Unexpected panel role.')
  }

  async function signOut(api: PanelApi) {
    try {
      await api.logout()
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 401)) throw error
    }
    user.value = null
    twoFactorStep.value = null
  }

  return { user, restoreError, signingOut, signOutBlocked, twoFactorStep, restore, signIn, signOut }
})
