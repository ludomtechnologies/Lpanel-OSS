import { CSRF_HEADER, checkResponse, responseData, usePanelApi, type PanelApi } from '../shared/api/panel'
import type { components } from '../shared/api/schema'

export type ClientSchema = components['schemas']
type DatabaseId = ClientSchema['ClientDatabaseView']['id']

export function createClientApi({ role, client: api }: PanelApi) {
  if (role !== 'client') throw new Error('Client API requires the client panel.')

  return {
    async accounts(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/accounts', { signal }))
    },
    async refreshDatabaseQuota(id: number, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/accounts/{id}/database-quota/refresh', {
        params: { path: { id } }, signal,
      }))
    },
    async sites(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites', { signal }))
    },
    async appCatalog(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/apps', { signal }))
    },
    async installedApps(id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/{id}/apps', { params: { path: { id } }, signal }))
    },
    async updateApp(id: number, path: string, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{id}/apps/update', {
        params: { path: { id } }, body: { path }, signal,
      }))
    },
    async appLogin(id: number, path: string, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{id}/apps/login', {
        params: { path: { id } }, body: { path }, cache: 'no-store', signal,
      }))
    },
    async createSite(body: ClientSchema['ClientSiteCreate'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites', { body, signal }))
    },
    async deleteSite(id: number, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/client/sites/{id}', { params: { path: { id } }, signal }))
    },
    async setSitePhp(id: number, body: ClientSchema['SitePhp'], signal: AbortSignal) {
      return responseData(await api.PATCH('/api/client/sites/{id}/php', { params: { path: { id } }, body, signal }))
    },
    async installApp(id: number, body: ClientSchema['AppInstallRequest'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{id}/appinstall', {
        params: { path: { id } }, body, cache: 'no-store', signal,
      }))
    },
    async recoverAppPassword(id: string, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/jobs/{id}/appinstall/password', {
        params: { path: { id } }, cache: 'no-store', signal,
      }))
    },
    async issueSsl(id: number, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{id}/ssl', { params: { path: { id } }, signal }))
    },
    async databases(signal: AbortSignal) {
      const databases = responseData(await api.GET('/api/client/databases', { signal }))
      if (databases.some(({ id }) => typeof id !== 'string' || !/^[1-9][0-9]{0,18}$/.test(id))) {
        throw new Error('Expected database IDs as decimal strings.')
      }
      return databases
    },
    async openPhpMyAdmin(id: DatabaseId, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/databases/{id}/phpmyadmin', {
        params: { path: { id } }, signal,
      }))
    },
    async createDatabase(body: ClientSchema['ClientDatabaseCreate'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/databases', { body, cache: 'no-store', signal }))
    },
    async resetDatabasePassword(id: DatabaseId, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/databases/{id}/reset-password', {
        params: { path: { id } }, cache: 'no-store', signal,
      }))
    },
    async deleteDatabase(id: DatabaseId, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/client/databases/{id}', { params: { path: { id } }, signal }))
    },
    async profile(signal: AbortSignal) {
      const profile = responseData(await api.GET('/api/client/profile', { cache: 'no-store', signal }))
      if (profile.user?.role !== 'client' || typeof profile.csrf_token !== 'string' || !profile.csrf_token.trim()) {
        throw new Error('Expected an authenticated client profile.')
      }
      return profile
    },
    async updateProfile(body: ClientSchema['ClientProfileEdit'], token: string, signal: AbortSignal) {
      return responseData(await api.PATCH('/api/client/profile', { body, headers: { [CSRF_HEADER]: token }, signal }))
    },
    async changePassword(body: ClientSchema['ClientPasswordChange'], token: string, signal: AbortSignal) {
      checkResponse(await api.POST('/api/client/profile/password', { body, headers: { [CSRF_HEADER]: token }, signal }))
    },
    async upgradeOptions(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/upgrade-options', { signal }))
    },
    async orderUpgrade(body: ClientSchema['ClientUpgradeOrderCreate'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/orders/upgrade', { body, signal }))
    },
    async replaceOrder(body: ClientSchema['ClientReplacementOrderCreate'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/orders/replacement', { body, signal }))
    },
  }
}

export function useClientApi() {
  return createClientApi(usePanelApi())
}
