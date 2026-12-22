import { t } from '../shared/i18n'

import { ApiError, checkResponse, responseData, usePanelApi, type PanelApi } from '../shared/api/panel'
import type { components, paths } from '../shared/api/schema'

export type AdminSchema = components['schemas']
export type BackupTargetInput = paths['/api/admin/backups/target']['put']['requestBody']['content']['application/json']

function planCatalog(result: { response: Response; data?: AdminSchema['AdminPlanView'][]; error?: unknown }) {
  return { plans: responseData(result), revision: result.response.headers.get('X-Plan-Order-Revision') }
}

export function createAdminApi({ role, client: api }: PanelApi) {
  if (role !== 'admin') throw new Error(t('administratorApiRequiresTheAdminPanel'))

  return {
    async cliPhp(account_id: string | number, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/tools/ssh/{account_id}/php', {
        params: { path: { account_id } }, signal,
      }))
    },
    async setCliPhp(account_id: string | number, version: string | null, signal: AbortSignal) {
      return responseData(await api.PATCH('/api/admin/tools/ssh/{account_id}/php', {
        params: { path: { account_id } }, body: { version }, signal,
      }))
    },
    async dnsStatus(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/dns/status', { signal }))
    },
    async enableDns(nameservers: string[], signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/dns/enable', { body: { nameservers }, signal }))
    },
    async disableDns(signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/dns/disable', { signal }))
    },
    async dnsZones(after: string | undefined, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/dns/zones', { params: { query: { after } }, signal }))
    },
    async dnsZone(domain: string, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/dns/zones/{domain}', { params: { path: { domain } }, signal }))
    },
    async changeDnssec(domain: string, body: AdminSchema['DnssecEnable'] | AdminSchema['DnssecDisable'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/dns/zones/{domain}/dnssec', { params: { path: { domain } }, body, signal }))
    },
    async dnsTemplate(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/dns/template', { signal }))
    },
    async saveDnsTemplate(body: AdminSchema['DnsRecords'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/dns/template', { body, signal }))
    },
    async mail(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/mail', { signal }))
    },
    async mailRelay(signal: AbortSignal) {
      return responseData(await api.GET('/api/v1/admin/mail/relay', { signal }))
    },
    async saveMailRelay(body: AdminSchema['RelaySettings'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/v1/admin/mail/relay', { body, signal }))
    },
    async disableMailRelay(signal: AbortSignal) {
      return responseData(await api.DELETE('/api/v1/admin/mail/relay', { signal }))
    },
    async testMailRelay(body: AdminSchema['RelayTest'], signal: AbortSignal) {
      return responseData(await api.POST('/api/v1/admin/mail/relay/test', { body, signal }))
    },
    async mailQueue(after: string | undefined, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/mail/queue', { params: { query: { after } }, signal }))
    },
    async mailQueueHeaders(queue_id: string, token: string, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/mail/queue/{queue_id}/headers', { params: { path: { queue_id }, query: { token } }, signal }))
    },
    async changeMailQueue(queue_id: string, body: AdminSchema['QueueChange'], signal: AbortSignal) {
      checkResponse(await api.POST('/api/admin/mail/queue/{queue_id}', { params: { path: { queue_id } }, body, signal }))
    },
    async saveSpamPolicy(body: AdminSchema['PolicyEdit'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/mail/spam-policy', { body, signal }))
    },
    async authorizeMail(site_id: number, revision: number, signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/mail/{site_id}/authorize', {
        params: { path: { site_id } }, body: { revision, confirm_local_delivery: true }, signal,
      }))
    },
    async saveSplitDelivery(site_id: number, body: AdminSchema['SplitDeliveryEdit'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/mail/{site_id}/split-delivery', {
        params: { path: { site_id } }, body, signal,
      }))
    },
    async clearMail(site_id: number, revision: number, signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/mail/{site_id}/clear', {
        params: { path: { site_id } }, body: { revision, confirm_delete_messages: true }, signal,
      }))
    },
    async clearAccountMail(account_id: number, signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/mail/accounts/{account_id}/clear', {
        params: { path: { account_id } }, body: { confirm_delete_messages: true }, signal,
      }))
    },
    async mailUsage(site_id: number, local: string, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/mail/{site_id}/usage/{local}', { params: { path: { site_id, local } }, signal }))
    },
    async cpanelImports(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/cpanel-imports', { signal }))
    },
    async uploadCpanelArchive(file: File, signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/cpanel-imports/archives', {
        params: { header: { 'X-Archive-Name': file.name } },
        headers: { 'Content-Type': 'application/octet-stream' },
        body: file.name,
        bodySerializer: () => file,
        signal,
      }))
    },
    async localCpanelArchive(filename: string, signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/cpanel-imports/archives/local', { body: { filename }, signal }))
    },
    async previewCpanelImport(body: AdminSchema['PreviewRequest'], signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/cpanel-imports/previews', { body, signal }))
    },
    async runCpanelImport(id: string | number, acknowledgeApache: string[], signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/cpanel-imports/{id}/run', {
        params: { path: { id } }, body: { acknowledge_apache: acknowledgeApache }, signal,
      }))
    },
    async resolveCpanelDns(domain: string, body: AdminSchema['ImportReview'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/dns/zones/{domain}/import-review', {
        params: { path: { domain } }, body, signal,
      }))
    },
    async backupSchedules(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/backups/schedules', { signal }))
    },
    async databaseRestoreStatus(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/backups/database-restore-status', { cache: 'no-store', signal }))
    },
    async saveBackupSchedule(account_id: string, body: AdminSchema['ScheduleInput'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/backups/schedules/{account_id}', {
        params: { path: { account_id } }, body, signal,
      }))
    },
    async backupTarget(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/backups/target', { cache: 'no-store', signal }))
    },
    async saveBackupTarget(body: BackupTargetInput, signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/backups/target', { body, signal }))
    },
    async removeBackupTarget(signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/admin/backups/target', { signal }))
    },
    async license(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/license', { cache: 'no-store', signal }))
    },
    async checkLicense(signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/license/check', { signal }))
    },
    async replaceLicenseKey(body: AdminSchema['LicenseReplacement'], signal: AbortSignal) {
      return responseData(await api.POST('/api/v1/admin/license/replace', { body, signal }))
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
    async webmailSettings(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/tools/webmail', { signal }))
    },
    async setWebmailEnabled(enabled: boolean, signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/tools/webmail', { body: { enabled }, signal }))
    },
    async ftpSettings(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/tools/ftp', { signal }))
    },
    async setFtpEnabled(enabled: boolean, signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/tools/ftp', { body: { enabled }, signal }))
    },
    async runtimeStatus(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/runtime', { signal }))
    },
    async saveRuntimeSettings(body: AdminSchema['AppRuntimeSettings'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/runtime', { body, signal }))
    },
    async changeRuntimePackage(body: AdminSchema['InstallNode'] | AdminSchema['RemoveNode'] | AdminSchema['InstallRedis'] | AdminSchema['InstallPortNetwork'] | AdminSchema['InstallImageTools'], signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/runtime/packages', { body, signal }))
    },
    async redisSettings(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/runtime/redis', { signal }))
    },
    async saveRedisSettings(enabled: boolean, signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/runtime/redis', { body: { enabled }, signal }))
    },
    async appStore(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/app-store', { cache: 'no-store', signal }))
    },
    async changeAppStore(body: AdminSchema['AppStoreEnable'] | AdminSchema['AppStoreInstall'] | AdminSchema['AppStoreAction'], signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/app-store', { body, signal }))
    },
    async appStoreLogs(app: AdminSchema['AppStoreEntry']['app'], signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/app-store/{app}/logs', { params: { path: { app } }, cache: 'no-store', signal }))
    },
    async appStoreSetup(app: AdminSchema['AppStoreEntry']['app'], signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/app-store/{app}/setup', { params: { path: { app } }, cache: 'no-store', signal }))
    },
    async appSettings(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/apps', { signal }))
    },
    async saveAppSettings(app: AdminSchema['AppSettings']['app'], body: AdminSchema['AppSettingsInput'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/apps/{app}', { params: { path: { app } }, body, signal }))
    },
    async clients(beforeId: string | undefined, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/clients', { params: { query: { before_id: beforeId } }, signal }))
    },
    async deleteUser(user_id: string, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/admin/users/{user_id}', { params: { path: { user_id } }, signal }))
    },
    async resetClientTwoFactor(user_id: string, body: AdminSchema['CredentialInput'], signal: AbortSignal) {
      checkResponse(await api.POST('/api/admin/two-factor/clients/{user_id}/reset', {
        params: { path: { user_id } }, body, signal,
      }))
    },
    async auditLog(query: paths['/api/admin/audit-log']['get']['parameters']['query'], signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/audit-log', { params: { query }, signal }))
    },
    async exportAuditLog(query: paths['/api/admin/audit-log/export']['get']['parameters']['query'], signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/audit-log/export', { params: { query }, parseAs: 'blob', signal }))
    },
    async loginLogs(query: paths['/api/admin/login-logs']['get']['parameters']['query'], signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/login-logs', { params: { query }, signal }))
    },
    async loginSummary(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/login-logs/summary', { signal }))
    },
    async guardDashboard(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/guard/dashboard', { signal }))
    },
    async jobs(beforeId: string | undefined, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/jobs', { params: { query: { before_id: beforeId } }, signal }))
    },
    async firewall(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/firewall', { cache: 'no-store', signal }))
    },
    async waf(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/tools/waf', { cache: 'no-store', signal }))
    },
    async enableWaf(signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/tools/waf/enable', { signal }))
    },
    async stageFirewall(body: AdminSchema['FirewallStage'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/firewall', { body, signal }))
    },
    async decideFirewall(keep: boolean, body: AdminSchema['FirewallDecision'], signal: AbortSignal) {
      const path = keep ? '/api/admin/firewall/confirm' : '/api/admin/firewall/cancel'
      return responseData(await api.POST(path, { body, signal }))
    },
    async unbanFirewallIp(ip: string, signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/firewall/unban', { body: { ip }, signal }))
    },
    async system(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/system/info', { signal }))
    },
    async dashboardCounts(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/system/dashboard-counts', { signal }))
    },
    async monitoringServers(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/monitoring/servers', { signal }))
    },
    async metricHistory(server: string, window: '1h' | '24h' | '7d' | '30d', metric: string | undefined, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/monitoring/servers/{server}', {
        params: { path: { server }, query: { window, metric } }, signal,
      }))
    },
    async dashboardSamples(server: string, query: paths['/api/admin/monitoring/servers/{server}/samples']['get']['parameters']['query'], signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/monitoring/servers/{server}/samples', {
        params: { path: { server }, query }, signal,
      }))
    },
    async uptimeReport(month: string, before: string | undefined, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/monitoring/uptime', {
        params: { query: { month, before_id: before } }, signal,
      }))
    },
    async uptimeIncidents(target: string, before: number | undefined, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/monitoring/uptime/{target}/incidents', {
        params: { path: { target }, query: { before } }, signal,
      }))
    },
    async managedServices(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/system/services', { cache: 'no-store', signal }))
    },
    async acknowledgeNginxControl(action: 'stop' | 'restart', job_id: string, signal: AbortSignal) {
      checkResponse(await api.POST('/api/admin/system/services/nginx/{action}/{job_id}', { params: { path: { action, job_id } }, signal }))
    },
    async controlService(service: string, action: AdminSchema['ServiceOperationView']['action'], confirmed: boolean, signal: AbortSignal) {
      const result = await api.POST('/api/admin/system/services/{service}/{action}', {
        params: { path: { service, action } }, body: { confirmed }, signal,
      })
      if (result.response.status === 409 && result.error && 'job_id' in result.error) {
        return { ...result.error, conflict: true }
      }
      return { ...responseData(result), conflict: false }
    },
    async serviceOperation(job_id: string, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/system/service-operations/{job_id}', {
        params: { path: { job_id } }, cache: 'no-store', signal,
      }))
    },
    async serviceStatus(service: string, signal: AbortSignal) {
      try {
        return responseData(await api.GET('/api/admin/system/services/{service}', { params: { path: { service } }, signal }))
      } catch (error) {
        if (error instanceof ApiError && error.status === 404) return { service, status: 'not found' }
        throw error
      }
    },
    async servers(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/nodes', { signal }))
    },
    async createServerToken(signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/nodes/tokens', { cache: 'no-store', signal }))
    },
    async removeServer(nodeId: string, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/admin/nodes/{node_id}', { params: { path: { node_id: nodeId } }, signal }))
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
    async sshComponent(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/tools/ssh', { signal }))
    },
    async enableSshComponent(signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/tools/ssh/enable', { signal }))
    },
    async phpVersions(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/tools/php-versions', { signal }))
    },
    async managePhpVersion(body: AdminSchema['PhpChangeRequest'], signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/tools/php-versions', { body, signal }))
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
    async orders(beforeId: string | undefined, signal: AbortSignal) {
      const result = await api.GET('/api/admin/orders', { params: { query: { before_id: beforeId } }, signal })
      const data = responseData(result)
      return Array.isArray(data)
        ? { items: data, next_before_id: result.response.headers.get('X-Next-Before-Id') }
        : { items: data.items, next_before_id: data.next_cursor }
    },
    async approveOrder(id: number, body: AdminSchema['OrderApproval'], signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/orders/{id}/approve', { params: { path: { id } }, body, signal }))
    },
    async rejectOrder(id: number, body: AdminSchema['OrderDecision'], signal: AbortSignal) {
      checkResponse(await api.POST('/api/admin/orders/{id}/reject', { params: { path: { id } }, body, signal }))
    },
    async plans(signal: AbortSignal) {
      return planCatalog(await api.GET('/api/admin/plans', { signal }))
    },
    async reorderPlans(body: AdminSchema['PlanOrder'], signal: AbortSignal) {
      return planCatalog(await api.PUT('/api/admin/plans/order', { body, signal }))
    },
    async reorderPlansByIds(body: AdminSchema['PlanReorder'], signal: AbortSignal) {
      checkResponse(await api.PUT('/api/admin/plans/reorder', { body, signal }))
    },
    async createPlan(body: AdminSchema['PlanCreate']) {
      return responseData(await api.POST('/api/admin/plans', { body }))
    },
    async updatePlan(id: AdminSchema['AdminPlanView']['id'], body: AdminSchema['PlanUpdate'], signal: AbortSignal) {
      return responseData(await api.PATCH('/api/admin/plans/{id}', { params: { path: { id } }, body, signal }))
    },
    async deletePlan(id: AdminSchema['AdminPlanView']['id']) {
      checkResponse(await api.DELETE('/api/admin/plans/{id}', { params: { path: { id } } }))
    },
    async accounts(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/accounts', { signal }))
    },
    async resourceUsage(id: number | string, signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/accounts/{id}/resource-usage', { params: { path: { id } }, cache: 'no-store', signal }))
    },
    async createAccount(body: AdminSchema['AccountCreate'], signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/accounts', { body, signal }))
    },
    async setDedicatedIp(id: AdminSchema['AccountView']['id'], dedicated_ip: string | null, signal: AbortSignal) {
      return responseData(await api.PATCH('/api/admin/accounts/{id}', { params: { path: { id } }, body: { dedicated_ip }, signal }))
    },
    async diskQuotaSummary(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/accounts/disk-quota-summary', { signal }))
    },
    async sites(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/sites', { signal }))
    },
    async createSite(body: AdminSchema['SiteCreate'], signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/sites', { body, signal }))
    },
    async setSitePhp(id: number, body: AdminSchema['SitePhp'], signal: AbortSignal) {
      return responseData(await api.PATCH('/api/admin/sites/{id}/php', { params: { path: { id } }, body, signal }))
    },
    async setSiteAliases(id: number, body: AdminSchema['SiteAliases'], signal: AbortSignal) {
      return responseData(await api.PATCH('/api/admin/sites/{id}/aliases', { params: { path: { id } }, body, signal }))
    },
    async issueSsl(id: number, signal?: AbortSignal) {
      return responseData(await api.POST('/api/admin/sites/{id}/ssl', { params: { path: { id } }, signal }))
    },
    async postgresql(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/databases/postgresql', { signal }))
    },
    async enablePostgresql(signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/databases/postgresql', { signal }))
    },
    async remoteMysqlStatus(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/databases/remote-mysql', { signal }))
    },
    async setRemoteMysql(enabled: boolean, signal: AbortSignal) {
      return responseData(await api.PUT('/api/admin/databases/remote-mysql', { body: { enabled }, signal }))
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
