import { t } from '../shared/i18n'

import type { RouteLocationNormalized, RouteRecordRaw } from 'vue-router'

import { dnsKeywords, notificationKeywords, notificationSettings, twoFactorKeywords, twoFactorSettings } from '../shared/settings-search'
import { siteToolsSettings, wafSettings } from './site-settings'
import { siteTabs } from './site-tabs'

function siteSettingsQuery(route: RouteLocationNormalized) {
  const site = route.name === 'site-detail' || route.name === 'site-tab'
    ? route.params.id
    : route.name === 'site-tools' || route.name === 'waf' ? route.query.site : undefined
  return { site }
}

function siteSettingsProps(route: RouteLocationNormalized) {
  const site = route.query.site
  if (site === undefined) return { chooseSite: Boolean(route.hash) }
  const id = typeof site === 'string' && /^\d+$/.test(site) ? Number(site) : NaN
  return { siteId: Number.isSafeInteger(id) && id > 0 ? id : null }
}

export const clientRoutes = [
  { path: '/', name: 'home', meta: { get label() { return t('overview') } }, component: () => import('./views/OverviewView.vue') },
  { path: '/sites', name: 'sites', meta: { get label() { return t('websites') }, keywords: 'site php fpm domain app cache error logs' }, component: () => import('./views/SitesView.vue') },
  { path: '/traffic', name: 'traffic', meta: { nav: 'sites', get label() { return t('trafficReports') } }, component: () => import('../shared/views/TrafficView.vue') },
  { path: '/resource-usage', name: 'resource-usage', meta: { get label() { return t('resourceUsage') } }, component: () => import('./views/ResourceUsageView.vue') },
  { path: '/files', name: 'files', meta: { get label() { return t('files') }, keywords: 'file manager' }, component: () => import('../shared/components/FileManager.vue') },
  { path: '/disk-usage', name: 'disk-usage', meta: { get label() { return t('diskUsage') } }, component: () => import('../shared/views/DiskUsageView.vue') },
  { path: '/ssh', name: 'ssh', meta: { get label() { return t('sshKeys') } }, component: () => import('./views/SshKeysView.vue') },
  { path: '/terminal', name: 'terminal', sensitive: true, strict: true, meta: { get label() { return t('webTerminal') }, documentPolicy: 'terminal' }, component: () => import('./views/TerminalView.vue') },
  { path: '/dns', name: 'dns', meta: { nav: 'sites', get label() { return t('domainSettings') }, keywords: dnsKeywords }, component: () => import('../shared/views/DnsView.vue') },
  { path: '/apps', name: 'apps', meta: { nav: 'sites', get label() { return t('installedApps') } }, component: () => import('./views/AppsView.vue') },
  { path: '/databases', name: 'databases', meta: { get label() { return t('databases') } }, component: () => import('./views/DatabasesView.vue') },
  { path: '/ssl', name: 'ssl', meta: { nav: 'sites', get label() { return t('securityCertificateHttps') }, keywords: 'ssl tls acme lets encrypt renew' }, component: () => import('./views/SslView.vue') },
  { path: '/ftp', name: 'ftp', meta: { get label() { return t('ftpAccounts') } }, component: () => import('./views/FtpView.vue') },
  { path: '/webdav', name: 'webdav', meta: { get label() { return t('webdavAccounts') } }, component: () => import('./views/WebdavView.vue') },
  { path: '/cron-jobs', name: 'cron-jobs', meta: { get label() { return t('scheduledTasks') } }, component: () => import('./views/CronJobsView.vue') },
  { path: '/site-tools', name: 'site-tools', props: siteSettingsProps, meta: { nav: 'sites', get label() { return t('siteTools') }, settingsQuery: siteSettingsQuery, get settings() { return siteToolsSettings() } },
    component: () => import('./views/SiteToolsView.vue') },
  { path: '/waf', name: 'waf', props: siteSettingsProps, meta: { nav: 'sites', get label() { return t('webFirewall') }, keywords: 'waf modsecurity owasp crs', searchRequires: 'waf',
    settingsQuery: siteSettingsQuery, get settings() { return wafSettings() } }, component: () => import('./views/WafView.vue') },
  { path: '/guard', name: 'guard', meta: { get label() { return t('guard') } }, component: () => import('../shared/components/GuardView.vue') },
  { path: '/mail', name: 'mail', props: (route: RouteLocationNormalized) => ({ openDns: route.hash === '#mail-dns' }),
    meta: { get label() { return t('email') }, keywords: 'mailbox forwarders aliases webmail', get settings() { return [
    [t('mailServerSettings'), 'mail-server-settings', 'smtp imap pop3 ports'], [t('mailDnsAndDeliverability'), 'mail-dns', 'spf dkim dmarc mx'],
  ] as const } }, component: () => import('./views/MailView.vue') },
  { path: '/git', name: 'git', meta: { nav: 'sites', get label() { return t('gitRepositories') } }, component: () => import('./views/GitRepositoriesView.vue') },
  { path: '/backups', name: 'backups', meta: { get label() { return t('backups') } }, component: () => import('./views/BackupsView.vue') },
  { path: '/profile', name: 'profile', meta: { get label() { return t('profile') }, keywords: 'account personal details', get settings() { return [
    [t('name'), 'profile-name', 'display name personal details'],
  ] as const } }, component: () => import('./views/ProfileView.vue') },
  { path: '/notifications', name: 'notifications', meta: { get label() { return t('notifications') }, keywords: notificationKeywords, get settings() { return notificationSettings() } }, component: () => import('../shared/views/NotificationSettings.vue') },
  { path: '/login-logs', name: 'login-logs', meta: { get label() { return t('loginLogs') } }, component: () => import('../shared/views/LoginLogsView.vue') },
  { path: '/api-keys', name: 'api-keys', meta: { get label() { return t('apiKeys') } }, component: () => import('../shared/views/ApiKeysView.vue') },
  { path: '/two-factor', name: 'two-factor', meta: { get label() { return t('twoFactorSignIn') }, keywords: twoFactorKeywords, get settings() { return twoFactorSettings() } }, component: () => import('../shared/views/TwoFactorView.vue') },
  { path: '/upgrade', name: 'upgrade', meta: { get label() { return t('upgradePlan') } }, component: () => import('./views/UpgradeView.vue') },
  { path: '/billing', name: 'billing', meta: { get label() { return t('billing') } }, component: () => import('./views/BillingView.vue') },
] as const satisfies readonly RouteRecordRaw[]

const verifyEmailRoute = {
  path: '/verify-email',
  name: 'verify-email',
  meta: { public: true },
  component: () => import('./views/VerifyEmailView.vue'),
} satisfies RouteRecordRaw

const clientAuthRoutes = [
  verifyEmailRoute,
  { path: '/confirm-mail-list', name: 'confirm-mail-list', meta: { public: true }, component: () => import('./views/ConfirmMailListView.vue') },
  { ...verifyEmailRoute, path: '/confirm-order', name: 'confirm-order' },
  {
    path: '/reset-password',
    name: 'reset-password',
    meta: { public: true },
    component: () => import('./views/ResetPasswordView.vue'),
  },
  {
    path: '/forgot-password',
    name: 'forgot-password',
    meta: { public: true },
    component: () => import('./views/RequestEmailView.vue'),
    props: { verification: false },
  },
  {
    path: '/request-verification',
    name: 'request-verification',
    meta: { public: true },
    component: () => import('./views/RequestEmailView.vue'),
    props: { verification: true },
  },
] satisfies RouteRecordRaw[]

const siteDetail = () => import('./views/SiteDetailView.vue')
const siteTabPattern = siteTabs.filter(({ id }) => id !== 'overview').map(({ id }) => id).join('|')

export const clientPanelRoutes: RouteRecordRaw[] = [
  { path: '/sites/:id(\\d+)', name: 'site-detail', component: siteDetail, meta: { get label() { return t('siteOverview') }, nav: 'sites' } },
  { path: `/sites/:id(\\d+)/:tab(${siteTabPattern})`, name: 'site-tab', component: siteDetail, meta: { get label() { return t('siteDetails') }, nav: 'sites' } },
  { path: '/sites/new', name: 'new-website', meta: { get label() { return t('createAWebsite') }, nav: 'sites' }, component: () => import('./views/NewWebsiteView.vue') },
  { path: '/sites/connect-domain', name: 'connect-domain', meta: { get label() { return t('connectMyDomain') }, nav: 'sites' }, component: () => import('./views/ConnectDomainView.vue') },
  { path: '/mail/new', name: 'new-email', meta: { get label() { return t('createAnEmailAddress') }, nav: 'mail' }, component: () => import('./views/NewEmailView.vue') },
  { path: '/help/domain', name: 'domain-help', meta: { get label() { return t('domainSetupHelp') }, nav: 'sites' }, props: { topic: 'domain' }, component: () => import('./views/OwnerHelpView.vue') },
  { path: '/help/email', name: 'email-help', meta: { get label() { return t('mailAppSetupHelp') }, nav: 'mail' }, props: { topic: 'email' }, component: () => import('./views/OwnerHelpView.vue') },
  ...clientRoutes, ...clientAuthRoutes,
  { path: '/reseller/clients', name: 'reseller-clients', meta: { reseller: true, get label() { return t('clients') } }, component: () => import('./views/ResellerClientsView.vue') },
  { path: '/reseller/plans', name: 'reseller-plans', meta: { reseller: true, get label() { return t('plans') } }, component: () => import('./views/ResellerPlansView.vue') },
  { path: '/sites/uptime', name: 'site-uptime', component: () => import('./views/UptimeView.vue'), meta: { nav: 'sites', get label() { return t('siteUptime') } } },
]
