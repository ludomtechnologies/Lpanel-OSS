import { t } from '../shared/i18n'

import { computed, inject, provide, ref, type InjectionKey } from 'vue'

import { usePasswordCredential } from '../shared/databaseCredential'
import { useAction } from '../shared/resource'
import { useSessionStore } from '../shared/session'
import { useClientApi } from './api'

type AppPassword = { id: string; password: string; username?: string; websiteWizard?: boolean }
const passwordKey: InjectionKey<ReturnType<typeof provideAppInstallPassword>> = Symbol('app install password')

export function provideAppInstallPassword() {
  const { recoverAppPassword } = useClientApi()
  const session = useSessionStore()
  const { busy, run } = useAction()
  const submitting = ref(0)
  const loading = computed(() => busy.value || submitting.value > 0)
  const { credential, passwordProtected } = usePasswordCredential<AppPassword>(undefined, loading, t('appAdministrator'))
  const recoveredId = ref('')
  const recoveryErrorId = ref('')

  function receive(id: string, password: string | null, details?: Pick<AppPassword, 'username' | 'websiteWizard'>) {
    if (password) credential.value = { id, password, ...details }
  }

  async function protectRequest(request: () => Promise<void>) {
    submitting.value++
    try {
      await request()
    } finally {
      submitting.value--
    }
  }

  function recover(id: string) {
    if (passwordProtected.value || recoveredId.value === id || session.signingOut) return
    recoveryErrorId.value = ''
    void run(async (signal) => {
      try {
        const { password } = await recoverAppPassword(id, signal)
        if (signal.aborted) return
        receive(id, password)
        recoveredId.value = id
      } catch {
        if (!signal.aborted) recoveryErrorId.value = id
      }
    }, t('couldNotRecoverTheAppAdministratorPassword'), false)
  }

  const result = { credential, passwordProtected, receive, recover, recoveredId, recoveryErrorId, protectRequest }
  provide(passwordKey, result)
  return result
}

export function useAppInstallPassword() {
  const result = inject(passwordKey)
  if (!result) throw new Error(t('appInstallationPasswordHandoffIsUnavailable'))
  return result
}
