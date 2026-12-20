import { responseData, usePanelApi } from './panel'
import type { components } from './schema'

const twoFactorLabels = {
  verified: 'Authenticator verified',
  recovery: 'Recovery code used',
  remembered: 'Remembered browser',
  enrolled: 'Authenticator enrolled',
  invalid: 'Verification failed',
}

export function twoFactorLabel(event: components['schemas']['LoginEventView']) {
  if (event.two_factor_result) return twoFactorLabels[event.two_factor_result]
  return event.two_factor_used == null ? 'Unknown' : event.two_factor_used ? 'Used' : 'Not used'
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
