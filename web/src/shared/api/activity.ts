import { t } from '../i18n'

import { responseData, usePanelApi } from './panel'
import type { components } from './schema'

const twoFactorLabels = {
  get verified() { return t('authenticatorVerified') },
  get recovery() { return t('recoveryCodeUsed') },
  get remembered() { return t('rememberedBrowser') },
  get enrolled() { return t('authenticatorEnrolled') },
  get invalid() { return t('verificationFailed') },
}

export function twoFactorLabel(event: components['schemas']['LoginEventView']) {
  if (event.two_factor_result) return twoFactorLabels[event.two_factor_result]
  return event.two_factor_used == null ? t('unknown') : event.two_factor_used ? t('used') : t('notUsed')
}

export function useActivityApi() {
  const { role, client } = usePanelApi()
  const admin = role === 'admin'
  return {
    async accounts(signal: AbortSignal) {
      const path = admin ? '/api/admin/disk-usage/accounts' : '/api/client/disk-usage/accounts'
      return responseData(await client.GET(path, { signal }))
    },
    async diskUsage(id: string, signal: AbortSignal) {
      const params = { path: { id } }
      if (admin) return responseData(await client.GET('/api/admin/disk-usage/accounts/{id}', { params, signal }))
      return responseData(await client.GET('/api/client/disk-usage/accounts/{id}', { params, signal }))
    },
    async loginLogs(before_id: string | undefined, signal: AbortSignal) {
      const path = admin ? '/api/admin/login-logs' : '/api/client/login-logs'
      return responseData(await client.GET(path, { params: { query: { before_id } }, signal }))
    },
  }
}
