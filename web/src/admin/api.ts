import { ApiError, checkResponse, responseData, usePanelApi, type PanelApi } from '../shared/api/panel'
import type { components } from '../shared/api/schema'

export type AdminSchema = components['schemas']

export function createAdminApi({ role, client: api }: PanelApi) {
  if (role !== 'admin') throw new Error('Administrator API requires the admin panel.')

  return {
    async license(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/license', { cache: 'no-store', signal }))
    },
    async checkLicense(signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/license/check', { signal }))
    },
    async copyLicenseKey(signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/license/key', { cache: 'no-store', signal }))
    },
    async settings(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/settings', { signal }))
    },
    async saveSettings(body: AdminSchema['SiteSettingsInput'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/settings', { body, signal }))
    },
    async appSettings(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/apps', { signal }))
    },
    async saveAppSettings(app: AdminSchema['AppSettings']['app'], body: AdminSchema['AppSettingsInput'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/apps/{app}', { params: { path: { app } }, body, signal }))
    },
    async clients(offset: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/clients', { params: { query: { offset } }, signal }))
    },
    async auditLog(offset: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/audit-log', { params: { query: { offset } }, signal }))
    },
    async jobs(offset: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/jobs', { params: { query: { offset } }, signal }))
    },
    async system(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/system/info', { signal }))
    },
    async serviceStatus(service: string, signal: AbortSignal) {
      try {
        return responseData(await api.GET('/api/admin/system/services/{service}', { params: { path: { service } }, signal }))
      } catch (error) {
        if (error instanceof ApiError && error.status === 404) return { service, status: 'not found' }
        throw error
      }
    },
    async updates(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/updates', { cache: 'no-store', signal }))
    },
    async health(signal: AbortSignal) {
      return responseData(await api.GET('/api/health', { cache: 'no-store', signal }))
    },
    async checkUpdate(signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/updates/check', { signal }))
    },
    async applyUpdate(signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/updates/apply', { signal }))
    },
    async phpMyAdmin(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/tools/phpmyadmin', { signal }))
    },
    async checkPhpMyAdmin(signal: AbortSignal) {
      checkResponse(await api.POST('/api/admin/tools/phpmyadmin/check', { signal }))
    },
    async updatePhpMyAdmin(version: string, signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/tools/phpmyadmin/update', { body: { version }, signal }))
    },
    async setPhpMyAdminAutoUpdate(autoUpdate: boolean, signal: AbortSignal) {
      checkResponse(await api.PATCH('/api/admin/tools/phpmyadmin/settings', { body: { auto_update: autoUpdate }, signal }))
    },
    async orders(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/orders', { signal }))
    },
    async approveOrder(id: number, body: AdminSchema['OrderApproval'], signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/orders/{id}/approve', { params: { path: { id } }, body, signal }))
    },
    async rejectOrder(id: number, body: AdminSchema['OrderDecision'], signal: AbortSignal) {
      checkResponse(await api.POST('/api/admin/orders/{id}/reject', { params: { path: { id } }, body, signal }))
    },
    async plans(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/plans', { signal }))
    },
    async createPlan(body: AdminSchema['PlanCreate']) {
      return responseData(await api.POST('/api/admin/plans', { body }))
    },
    async updatePlan(id: number, body: AdminSchema['PlanUpdate'], signal: AbortSignal) {
      return responseData(await api.PATCH('/api/admin/plans/{id}', { params: { path: { id } }, body, signal }))
    },
    async deletePlan(id: number) {
      checkResponse(await api.DELETE('/api/admin/plans/{id}', { params: { path: { id } } }))
    },
    async accounts(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/accounts', { signal }))
    },
    async sites(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/sites', { signal }))
    },
    async setSitePhp(id: number, body: AdminSchema['SitePhp'], signal: AbortSignal) {
      return responseData(await api.PATCH('/api/admin/sites/{id}/php', { params: { path: { id } }, body, signal }))
    },
    async setSiteAliases(id: number, body: AdminSchema['SiteAliases'], signal: AbortSignal) {
      return responseData(await api.PATCH('/api/admin/sites/{id}/aliases', { params: { path: { id } }, body, signal }))
    },
    async issueSsl(id: number) {
      return responseData(await api.POST('/api/admin/sites/{id}/ssl', { params: { path: { id } } }))
    },
    async databases(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/databases', { signal }))
    },
    async openPhpMyAdmin(id: number, signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/databases/{id}/phpmyadmin', {
        params: { path: { id } }, signal,
      }))
    },
    async createDatabase(body: AdminSchema['DatabaseCreate'], signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/databases', { body, cache: 'no-store', signal }))
    },
    async resetDatabasePassword(id: number, signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/databases/{id}/reset-password', {
        params: { path: { id } }, cache: 'no-store', signal,
      }))
    },
    async deleteDatabase(id: number) {
      checkResponse(await api.DELETE('/api/admin/databases/{id}', { params: { path: { id } } }))
    },
  }
}

export function useAdminApi() {
  return createAdminApi(usePanelApi())
}
