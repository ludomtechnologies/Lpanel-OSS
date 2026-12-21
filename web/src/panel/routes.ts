import type { RouteRecordRaw } from 'vue-router'

import { siteTabs } from './site-tabs'

export const clientRoutes = [
  { path: '/', name: 'home', meta: { label: 'Overview' }, component: () => import('./views/OverviewView.vue') },
  { path: '/sites', name: 'sites', meta: { label: 'Websites' }, component: () => import('./views/SitesView.vue') },
  { path: '/traffic', name: 'traffic', meta: { nav: 'sites', label: 'Traffic reports' }, component: () => import('../shared/views/TrafficView.vue') },
  { path: '/resource-usage', name: 'resource-usage', meta: { label: 'Resource usage' }, component: () => import('./views/ResourceUsageView.vue') },
  { path: '/files', name: 'files', meta: { label: 'Files' }, component: () => import('../shared/components/FileManager.vue') },
  { path: '/disk-usage', name: 'disk-usage', meta: { label: 'Disk usage' }, component: () => import('../shared/views/DiskUsageView.vue') },
  { path: '/ssh', name: 'ssh', meta: { label: 'SSH keys' }, component: () => import('./views/SshKeysView.vue') },
  { path: '/terminal', name: 'terminal', sensitive: true, strict: true, meta: { label: 'Web terminal', documentPolicy: 'terminal' }, component: () => import('./views/TerminalView.vue') },
  { path: '/dns', name: 'dns', meta: { nav: 'sites', label: 'Domain settings' }, component: () => import('../shared/views/DnsView.vue') },
  { path: '/apps', name: 'apps', meta: { nav: 'sites', label: 'Installed apps' }, component: () => import('./views/AppsView.vue') },
  { path: '/databases', name: 'databases', meta: { label: 'Databases' }, component: () => import('./views/DatabasesView.vue') },
  { path: '/ssl', name: 'ssl', meta: { nav: 'sites', label: 'Security certificate (HTTPS)' }, component: () => import('./views/SslView.vue') },
  { path: '/ftp', name: 'ftp', meta: { label: 'FTP accounts' }, component: () => import('./views/FtpView.vue') },
  { path: '/webdav', name: 'webdav', meta: { label: 'WebDAV accounts' }, component: () => import('./views/WebdavView.vue') },
  { path: '/cron-jobs', name: 'cron-jobs', meta: { label: 'Scheduled tasks' }, component: () => import('./views/CronJobsView.vue') },
  { path: '/site-tools', name: 'site-tools', meta: { nav: 'sites', label: 'Site tools' }, component: () => import('./views/SiteToolsView.vue') },
  { path: '/waf', name: 'waf', meta: { nav: 'sites', label: 'Web firewall' }, component: () => import('./views/WafView.vue') },
  { path: '/guard', name: 'guard', meta: { label: 'Guard' }, component: () => import('../shared/components/GuardView.vue') },
  { path: '/mail', name: 'mail', meta: { label: 'Email' }, component: () => import('./views/MailView.vue') },
  { path: '/git', name: 'git', meta: { nav: 'sites', label: 'Git repositories' }, component: () => import('./views/GitRepositoriesView.vue') },
  { path: '/backups', name: 'backups', meta: { label: 'Backups' }, component: () => import('./views/BackupsView.vue') },
  { path: '/profile', name: 'profile', meta: { label: 'Profile' }, component: () => import('./views/ProfileView.vue') },
  { path: '/notifications', name: 'notifications', meta: { label: 'Notifications' }, component: () => import('../shared/views/NotificationSettings.vue') },
  { path: '/login-logs', name: 'login-logs', meta: { label: 'Login logs' }, component: () => import('../shared/views/LoginLogsView.vue') },
  { path: '/api-keys', name: 'api-keys', meta: { label: 'API keys' }, component: () => import('../shared/views/ApiKeysView.vue') },
  { path: '/two-factor', name: 'two-factor', meta: { label: 'Two-factor sign-in' }, component: () => import('../shared/views/TwoFactorView.vue') },
  { path: '/upgrade', name: 'upgrade', meta: { label: 'Upgrade plan' }, component: () => import('./views/UpgradeView.vue') },
  { path: '/billing', name: 'billing', meta: { label: 'Billing' }, component: () => import('./views/BillingView.vue') },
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
  { path: '/sites/:id(\\d+)', name: 'site-detail', component: siteDetail, meta: { label: 'Site overview', nav: 'sites' } },
  { path: `/sites/:id(\\d+)/:tab(${siteTabPattern})`, name: 'site-tab', component: siteDetail, meta: { label: 'Site details', nav: 'sites' } },
  { path: '/sites/new', name: 'new-website', meta: { label: 'Create a website', nav: 'sites' }, component: () => import('./views/NewWebsiteView.vue') },
  { path: '/sites/connect-domain', name: 'connect-domain', meta: { label: 'Connect my domain', nav: 'sites' }, component: () => import('./views/ConnectDomainView.vue') },
  { path: '/mail/new', name: 'new-email', meta: { label: 'Create an email address', nav: 'mail' }, component: () => import('./views/NewEmailView.vue') },
  { path: '/help/domain', name: 'domain-help', meta: { label: 'Domain setup help', nav: 'sites' }, props: { topic: 'domain' }, component: () => import('./views/OwnerHelpView.vue') },
  { path: '/help/email', name: 'email-help', meta: { label: 'Mail app setup help', nav: 'mail' }, props: { topic: 'email' }, component: () => import('./views/OwnerHelpView.vue') },
  ...clientRoutes, ...clientAuthRoutes,
  { path: '/reseller/clients', name: 'reseller-clients', meta: { reseller: true, label: 'Clients' }, component: () => import('./views/ResellerClientsView.vue') },
  { path: '/reseller/plans', name: 'reseller-plans', meta: { reseller: true, label: 'Plans' }, component: () => import('./views/ResellerPlansView.vue') },
  { path: '/sites/uptime', name: 'site-uptime', component: () => import('./views/UptimeView.vue'), meta: { nav: 'sites', label: 'Site uptime' } },
]
