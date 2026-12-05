import type { RouteRecordRaw } from 'vue-router'

export const clientRoutes = [
  { path: '/', name: 'home', meta: { label: 'Overview' }, component: () => import('./views/OverviewView.vue') },
  { path: '/sites', name: 'sites', meta: { label: 'Sites' }, component: () => import('./views/SitesView.vue') },
  { path: '/files', name: 'files', meta: { label: 'Files' }, component: () => import('../shared/components/FileManager.vue') },
  { path: '/dns', name: 'dns', meta: { label: 'DNS' }, component: () => import('../shared/views/DnsView.vue') },
  { path: '/apps', name: 'apps', meta: { label: 'Installed apps' }, component: () => import('./views/AppsView.vue') },
  { path: '/databases', name: 'databases', meta: { label: 'Databases' }, component: () => import('./views/DatabasesView.vue') },
  { path: '/ssl', name: 'ssl', meta: { label: 'SSL' }, component: () => import('./views/SslView.vue') },
  { path: '/cron-jobs', name: 'cron-jobs', meta: { label: 'Cron jobs' }, component: () => import('./views/CronJobsView.vue') },
  { path: '/site-tools', name: 'site-tools', meta: { label: 'Site tools' }, component: () => import('./views/SiteToolsView.vue') },
  { path: '/guard', name: 'guard', meta: { label: 'Guard' }, component: () => import('../shared/components/GuardView.vue') },
  { path: '/mail', name: 'mail', meta: { label: 'Mail' }, component: () => import('./views/MailView.vue') },
  { path: '/backups', name: 'backups', meta: { label: 'Backups' }, component: () => import('./views/BackupsView.vue') },
  { path: '/profile', name: 'profile', meta: { label: 'Profile' }, component: () => import('./views/ProfileView.vue') },
  { path: '/api-keys', name: 'api-keys', meta: { label: 'API keys' }, component: () => import('../shared/views/ApiKeysView.vue') },
  { path: '/upgrade', name: 'upgrade', meta: { label: 'Upgrade plan' }, component: () => import('./views/UpgradeView.vue') },
] as const satisfies readonly RouteRecordRaw[]

const verifyEmailRoute = {
  path: '/verify-email',
  name: 'verify-email',
  meta: { public: true },
  component: () => import('./views/VerifyEmailView.vue'),
} satisfies RouteRecordRaw

const clientAuthRoutes = [
  verifyEmailRoute,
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

export const clientPanelRoutes: RouteRecordRaw[] = [
  ...clientRoutes, ...clientAuthRoutes,
  { path: '/reseller/clients', name: 'reseller-clients', meta: { reseller: true, label: 'Clients' }, component: () => import('./views/ResellerClientsView.vue') },
  { path: '/reseller/plans', name: 'reseller-plans', meta: { reseller: true, label: 'Plans' }, component: () => import('./views/ResellerPlansView.vue') },
  { path: '/sites/uptime', name: 'site-uptime', component: () => import('./views/UptimeView.vue'), meta: { label: 'Site uptime' } },
]
