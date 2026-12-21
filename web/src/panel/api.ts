import { t } from '../shared/i18n'

import { CSRF_HEADER, checkResponse, responseData, usePanelApi, type PanelApi } from '../shared/api/panel'
import type { components } from '../shared/api/schema'

export type ClientSchema = components['schemas']
export type ClientDatabase = Omit<ClientSchema['ClientDatabaseView'], 'id' | 'id_exact'> & { id: string }

function databaseId({ id, id_exact: exact }: ClientSchema['ClientDatabaseView']): string | undefined {
  if (typeof id !== 'number' || id <= 0) return
  if (Number.isSafeInteger(id)) return String(id)
  if (typeof exact === 'string' && /^[1-9][0-9]{0,18}$/.test(exact)
    && Number(exact) === id && BigInt(exact) <= 0x7fff_ffff_ffff_ffffn) {
    return exact
  }
}

export function createClientApi({ role, client: api }: PanelApi) {
  if (role !== 'client') throw new Error(t('clientApiRequiresTheClientPanel'))

  return {
    async cliPhp(account_id: string | number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/ssh/{account_id}/php', {
        params: { path: { account_id } }, signal,
      }))
    },
    async setCliPhp(account_id: string | number, version: string | null, signal: AbortSignal) {
      return responseData(await api.PATCH('/api/client/ssh/{account_id}/php', {
        params: { path: { account_id } }, body: { version }, signal,
      }))
    },
    async gitRepositories(site_id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/{site_id}/git', { params: { path: { site_id } }, signal }))
    },
    async createGitRepository(site_id: number, body: ClientSchema['GitRepositoryInput'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{site_id}/git', { params: { path: { site_id } }, body, signal }))
    },
    async configureGitRepository(site_id: number, repo_id: string, body: ClientSchema['GitSettings'], signal: AbortSignal) {
      return responseData(await api.PATCH('/api/client/sites/{site_id}/git/{repo_id}', { params: { path: { site_id, repo_id } }, body, signal }))
    },
    async retireGitRepository(site_id: number, repo_id: string, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/client/sites/{site_id}/git/{repo_id}', { params: { path: { site_id, repo_id } }, signal }))
    },
    async deployGitRepository(site_id: number, repo_id: string, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{site_id}/git/{repo_id}/deploy', { params: { path: { site_id, repo_id } }, signal }))
    },
    async addGitDeployKey(site_id: number, repo_id: string, body: ClientSchema['GitKeyInput'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{site_id}/git/{repo_id}/keys', { params: { path: { site_id, repo_id } }, body, cache: 'no-store', signal }))
    },
    async revokeGitDeployKey(site_id: number, repo_id: string, key_id: string, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/client/sites/{site_id}/git/{repo_id}/keys/{key_id}', { params: { path: { site_id, repo_id, key_id } }, signal }))
    },
    async waf(id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/{id}/waf', { params: { path: { id } }, signal }))
    },
    async saveWaf(id: number, body: ClientSchema['WafSettings'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/client/sites/{id}/waf', { params: { path: { id } }, body, signal }))
    },
    async wafAudit(id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/{id}/waf/audit', { params: { path: { id } }, cache: 'no-store', signal }))
    },
    async dnsZones(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/dns/zones', { signal }))
    },
    async dnsZone(domain: string, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/dns/zones/{domain}', { params: { path: { domain } }, signal }))
    },
    async saveDnsZone(domain: string, body: ClientSchema['DnsChange'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/client/dns/zones/{domain}', { params: { path: { domain } }, body, signal }))
    },
    async backups(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/backups', { signal }))
    },
    async databaseRestoreStatus(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/backups/database-restore-status', { cache: 'no-store', signal }))
    },
    async createBackup(account_id: string, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/backups/{account_id}', { params: { path: { account_id } }, signal }))
    },
    async restoreBackup(account_id: string, archive_id: string, body: ClientSchema['RestoreInput'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/backups/{account_id}/{archive_id}/restore', {
        params: { path: { account_id, archive_id } }, body, signal,
      }))
    },
    async accounts(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/accounts', { signal }))
    },
    async resourceUsage(id: number | string, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/accounts/{id}/resource-usage', { params: { path: { id } }, cache: 'no-store', signal }))
    },
    async sshAccounts(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/ssh', { cache: 'no-store', signal }))
    },
    async addSshKey(account_id: string, body: ClientSchema['SshKeyInput'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/ssh/{account_id}/keys', {
        params: { path: { account_id } }, body, signal,
      }))
    },
    async revokeSshKey(account_id: string, key_id: string, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/client/ssh/{account_id}/keys/{key_id}', {
        params: { path: { account_id, key_id } }, signal,
      }))
    },
    async refreshDatabaseQuota(id: number, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/accounts/{id}/database-quota/refresh', {
        params: { path: { id } }, signal,
      }))
    },
    async retainedAppFiles(id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/accounts/{id}/retained-app-files', {
        params: { path: { id } }, cache: 'no-store', signal,
      }))
    },
    async deleteRetainedAppFiles(id: number, tree_id: string, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/client/accounts/{id}/retained-app-files/{tree_id}', {
        params: { path: { id, tree_id } }, signal,
      }))
    },
    async sites(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites', { signal }))
    },
    async domainConnection(id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/{id}/domain-connection', {
        params: { path: { id } }, cache: 'no-store', signal,
      }))
    },
    async sitePhpVersions(signal: AbortSignal, account_id?: number) {
      return responseData(await api.GET('/api/client/sites/php-versions', { signal, params: { query: { account_id } } }))
    },
    async ftpLogins(id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/accounts/{id}/ftp', { params: { path: { id } }, signal }))
    },
    async createFtpLogin(id: number, body: ClientSchema['FtpCreate'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/accounts/{id}/ftp', { params: { path: { id } }, body, signal }))
    },
    async updateFtpLogin(id: number, name: string, body: ClientSchema['FtpInput'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/client/accounts/{id}/ftp/{name}', { params: { path: { id, name } }, body, signal }))
    },
    async deleteFtpLogin(id: number, name: string, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/client/accounts/{id}/ftp/{name}', { params: { path: { id, name } }, signal }))
    },
    async webdavLogins(id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/accounts/{id}/webdav', { params: { path: { id } }, signal }))
    },
    async createWebdavLogin(id: number, body: ClientSchema['WebdavCreate'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/accounts/{id}/webdav', { params: { path: { id } }, body, signal }))
    },
    async updateWebdavLogin(id: number, name: string, body: ClientSchema['WebdavEdit'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/client/accounts/{id}/webdav/{name}', { params: { path: { id, name } }, body, signal }))
    },
    async deleteWebdavLogin(id: number, name: string, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/client/accounts/{id}/webdav/{name}', { params: { path: { id, name } }, signal }))
    },
    async cronJobs(id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/accounts/{id}/cron-jobs', { params: { path: { id } }, signal }))
    },
    async saveCronJobs(id: number, body: ClientSchema['CronSettings'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/client/accounts/{id}/cron-jobs', { params: { path: { id } }, body, signal }))
    },
    async siteTools(id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/{id}/tools', { params: { path: { id } }, signal }))
    },
    async saveSiteTools(id: number, body: ClientSchema['SiteToolsUpdate'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/client/sites/{id}/tools', { params: { path: { id } }, body, cache: 'no-store', signal }))
    },
    async detectRuntimeFramework(id: number, name: string, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/{id}/runtime/framework/{name}', { params: { path: { id, name } }, signal }))
    },
    async startRuntimeJob(id: number, app_id: string, operation: ClientSchema['BuildRequest']['operation'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{id}/runtime/apps/{app_id}/jobs', { params: { path: { id, app_id } }, body: { operation }, signal }))
    },
    async cancelRuntimeJob(job_id: string, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/client/runtime/jobs/{job_id}', { params: { path: { job_id } }, signal }))
    },
    async runtimeInventory(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/runtimes', { signal }))
    },
    async siteRuntime(id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/{id}/runtime', { params: { path: { id } }, cache: 'no-store', signal }))
    },
    async createRuntimeApp(id: number, body: ClientSchema['AppInput'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{id}/runtime/apps', { params: { path: { id } }, body, signal }))
    },
    async controlRuntimeApp(id: number, app_id: string, body: ClientSchema['AppControl'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{id}/runtime/apps/{app_id}', { params: { path: { id, app_id } }, body, signal }))
    },
    async runtimeLogs(id: number, app_id: string, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/{id}/runtime/apps/{app_id}/logs', { params: { path: { id, app_id } }, cache: 'no-store', signal }))
    },
    async enableSiteRedis(id: number, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{id}/runtime/redis', { params: { path: { id } }, cache: 'no-store', signal }))
    },
    async disableSiteRedis(id: number, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/client/sites/{id}/runtime/redis', { params: { path: { id } }, signal }))
    },
    async uptimeReport(month: string, before: string | undefined, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/uptime', {
        params: { query: { month, before_id: before } }, signal,
      }))
    },
    async siteUptimeReport(siteId: number, month: string, signal: AbortSignal) {
      // The report is ordered by descending ID and uses an exclusive cursor.
      const before_id = Number.isSafeInteger(siteId + 1) ? String(siteId + 1) : undefined
      const report = responseData(await api.GET('/api/client/sites/uptime', {
        params: { query: { month, before_id } }, signal,
      }))
      return { ...report, sites: report.sites.filter(({ key }) => key === `site:${siteId}`), next_before_id: null }
    },
    async uptimeIncidents(target: string, before: number | undefined, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/{id}/uptime/incidents', {
        params: { path: { id: target.slice('site:'.length) }, query: { before } }, signal,
      }))
    },
    async mail(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/mail', { signal }))
    },
    async mailDns(site_id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/mail/{site_id}/dns', { params: { path: { site_id } }, signal }))
    },
    async rotateMailDkim(site_id: number, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/mail/{site_id}/dns/rotate', { params: { path: { site_id } }, signal }))
    },
    async checkMailDns(site_id: number, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/mail/{site_id}/dns/check', { params: { path: { site_id } }, signal }))
    },
    async saveMail(site_id: number, body: ClientSchema['MailEdit'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/client/mail/{site_id}', { params: { path: { site_id } }, body, signal }))
    },
    async mailUsage(site_id: number, local: string, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/mail/{site_id}/usage/{local}', { params: { path: { site_id, local } }, signal }))
    },
    async mailTracking(site_id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/mail/{site_id}/tracking', { params: { path: { site_id } }, signal }))
    },
    async mailList(site_id: number, local: string, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/mail/{site_id}/lists/{local}', { params: { path: { site_id, local } }, signal }))
    },
    async inviteListMember(site_id: number, local: string, address: string, signal: AbortSignal) {
      checkResponse(await api.POST('/api/client/mail/{site_id}/lists/{local}/members', {
        params: { path: { site_id, local } }, body: { address }, signal,
      }))
    },
    async removeListMember(site_id: number, local: string, address: string, signal: AbortSignal) {
      checkResponse(await api.POST('/api/client/mail/{site_id}/lists/{local}/members/remove', {
        params: { path: { site_id, local } }, body: { address }, signal,
      }))
    },
    async listPost(site_id: number, local: string, queue_id: string, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/mail/{site_id}/lists/{local}/posts/{queue_id}', {
        params: { path: { site_id, local, queue_id } }, cache: 'no-store', signal,
      }))
    },
    async moderateListPost(site_id: number, local: string, queue_id: string, action: ClientSchema['ModeratePost']['action'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/mail/{site_id}/lists/{local}/posts/{queue_id}', {
        params: { path: { site_id, local, queue_id } }, body: { action }, signal,
      }))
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
    async appLogin(id: number, body: ClientSchema['AppTarget'] | ClientSchema['WordPressTarget'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{id}/apps/login', {
        params: { path: { id } }, body, cache: 'no-store', signal,
      }))
    },
    async imageSettings(id: number, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/{id}/images', { params: { path: { id } }, signal }))
    },
    async optimizeImages(id: number, body: ClientSchema['OptimizeImages'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{id}/images', { params: { path: { id } }, body, signal }))
    },
    async setWebpServing(id: number, enabled: boolean, signal: AbortSignal) {
      return responseData(await api.PUT('/api/client/sites/{id}/images/webp', { params: { path: { id } }, body: { enabled }, signal }))
    },
    async wordpress(site_id: number, installation_id: string, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/sites/{site_id}/wordpress/{installation_id}', {
        params: { path: { site_id, installation_id } }, signal,
      }))
    },
    async manageWordPress(site_id: number, body: ClientSchema['WordPressManagementRequest'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{site_id}/wordpress', {
        params: { path: { site_id } }, body, signal,
      }))
    },
    async copyWordPress(site_id: number, body: ClientSchema['WordPressCopyRequest'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{site_id}/wordpress/copy', {
        params: { path: { site_id } }, body, signal,
      }))
    },
    async copySite(id: number, body: ClientSchema['CopyRequest'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/sites/{id}/copy', {
        params: { path: { id } }, body, cache: 'no-store', signal,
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
    async setSiteDomains(id: number, body: ClientSchema['ClientSiteDomains'], signal: AbortSignal) {
      return responseData(await api.PATCH('/api/client/sites/{id}/domains', { params: { path: { id } }, body, signal }))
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
    async postgresql(signal: AbortSignal) {
      return responseData(await api.GET('/api/client/databases/postgresql', { signal }))
    },
    async databases(signal: AbortSignal): Promise<ClientDatabase[]> {
      const databases = responseData(await api.GET('/api/client/databases', { signal }))
      return databases.flatMap((database) => {
        if (database == null) return []
        const id = databaseId(database)
        return id === undefined ? [] : [{ ...database, id }]
      })
    },
    async openPhpMyAdmin(id: string, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/databases/{id}/phpmyadmin', {
        params: { path: { id } }, signal,
      }))
    },
    async remoteMysql(id: string, signal: AbortSignal) {
      return responseData(await api.GET('/api/client/databases/{id}/remote-mysql', {
        params: { path: { id } }, cache: 'no-store', signal,
      }))
    },
    async saveRemoteMysql(id: string, body: ClientSchema['SourceChange'], signal: AbortSignal) {
      return responseData(await api.PUT('/api/client/databases/{id}/remote-mysql', {
        params: { path: { id } }, body, cache: 'no-store', signal,
      }))
    },
    async createDatabase(body: ClientSchema['ClientDatabaseCreate'], signal: AbortSignal) {
      return responseData(await api.POST('/api/client/databases', { body, cache: 'no-store', signal }))
    },
    async resetDatabasePassword(id: string, signal: AbortSignal) {
      return responseData(await api.POST('/api/client/databases/{id}/reset-password', {
        params: { path: { id } }, cache: 'no-store', signal,
      }))
    },
    async deleteDatabase(id: string, signal: AbortSignal) {
      checkResponse(await api.DELETE('/api/client/databases/{id}', { params: { path: { id } }, signal }))
    },
    async profile(signal: AbortSignal) {
      const profile = responseData(await api.GET('/api/client/profile', { cache: 'no-store', signal }))
      if (profile.user?.role !== 'client' || typeof profile.csrf_token !== 'string' || !profile.csrf_token.trim()) {
        throw new Error(t('expectedAnAuthenticatedClientProfile'))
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
