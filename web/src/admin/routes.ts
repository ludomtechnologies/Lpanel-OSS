import { t } from '../shared/i18n'

import type { RouteRecordRaw } from 'vue-router'

import { dnsKeywords, twoFactorKeywords, twoFactorSettings } from '../shared/settings-search'
import { legacySettingsAnchors, settingsName, settingsSections } from './settings-sections'

export const adminSections = [
  { path: '/', name: 'home', meta: { get label() { return t('dashboard') } }, component: () => import('./views/DashboardView.vue') },
  { path: '/monitoring', name: 'monitoring', meta: { get label() { return t('monitoring') } }, component: () => import('./views/MonitoringView.vue') },
  { path: '/services', name: 'services', meta: { get label() { return t('services') } }, component: () => import('./views/ServicesView.vue') },
  { path: '/traffic', name: 'traffic', meta: { get label() { return t('trafficReports') } }, component: () => import('../shared/views/TrafficView.vue') },
  { path: '/clients', name: 'clients', meta: { get label() { return t('clients') } }, props: { section: 'clients' }, component: () => import('./views/DirectoryView.vue') },
  { path: '/resellers', name: 'resellers', meta: { get label() { return t('resellers') } }, component: () => import('./views/ResellersView.vue') },
  { path: '/orders', name: 'orders', meta: { get label() { return t('orders') } }, component: () => import('./views/OrdersView.vue') },
  { path: '/billing', name: 'billing', meta: { get label() { return t('billing') }, keywords: 'invoices payments stripe paypal', get settings() { return [
    [t('issueInvoices'), 'issue-invoices', 'enable billing'], [t('taxRate2'), 'billing-tax-rate', 'vat sales tax'],
    [t('requireAdminApprovalForPaidOrders'), 'paid-order-approval', 'automatic provisioning'],
    [t('renewalReminders'), 'renewal-reminders', 'email dunning'], [t('suspendOverdueHosting'), 'suspend-overdue-hosting', 'dunning'],
    [t('paymentGracePeriod'), 'payment-grace-period', 'dunning overdue suspension days'],
  ] as const } }, component: () => import('./views/BillingView.vue') },
  { path: '/plans', name: 'plans', meta: { get label() { return t('plans') }, keywords: 'packages quota resource limits cpu memory storage bandwidth permissions' }, component: () => import('./views/PlansView.vue') },
  { path: '/accounts', name: 'accounts', meta: { get label() { return t('accounts') } }, props: { section: 'accounts' }, component: () => import('./views/DirectoryView.vue') },
  { path: '/disk-usage', name: 'disk-usage', meta: { get label() { return t('diskUsage') } }, component: () => import('../shared/views/DiskUsageView.vue') },
  { path: '/sites', name: 'sites', meta: { get label() { return t('websites') }, keywords: 'site domains ssl tls https certificates error logs' }, component: () => import('./views/SitesView.vue') },
  { path: '/files', name: 'files', meta: { get label() { return t('files') } }, component: () => import('../shared/components/FileManager.vue') },
  { path: '/dns', name: 'dns', meta: { get label() { return t('domainSettings') }, keywords: dnsKeywords, get settings() { return [
    [t('authoritativeDns'), 'authoritative-dns', 'nameserver powerdns'], [t('defaultZoneTemplate'), 'default-zone-template', 'dns records', 'dns'],
  ] as const } }, component: () => import('../shared/views/DnsView.vue') },
  { path: '/databases', name: 'databases', meta: { get label() { return t('databases') }, keywords: 'sql mysql mariadb', get settings() { return [
    ['PostgreSQL', 'postgresql-heading', 'postgres enable'], [t('remoteMysqlAccess'), 'remote-mysql-heading', 'mariadb listener port 3306'],
  ] as const } }, component: () => import('./views/DatabasesView.vue') },
  { path: '/servers', name: 'servers', meta: { get label() { return t('servers') } }, component: () => import('./views/ServersView.vue') },
  { path: '/mail', name: 'mail', meta: { get label() { return t('mailboxes') } }, component: () => import('./views/MailView.vue') },
  { path: '/guard', name: 'guard', meta: { get label() { return t('guard') } }, component: () => import('./views/GuardDashboardView.vue') },
  { path: '/app-store', name: 'app-store', meta: { get label() { return t('appStore') } }, component: () => import('./views/AppStore.vue') },
  { path: '/backups', name: 'backups', meta: { get label() { return t('backups') }, get settings() { return [
    [t('remoteBackupDestination'), 'remote-backup-destination', 'offsite s3 storage'], [t('accountSchedules'), 'backup-schedules', 'backup frequency retention'],
  ] as const } }, component: () => import('./views/BackupsView.vue') },
  { path: '/firewall', name: 'firewall', meta: { get label() { return t('firewall') }, get settings() { return [
    [t('enableFirewall'), 'firewall-enabled', 'toggle'], [t('defaultFirewallPolicy'), 'firewall-default-policy', 'accept drop'],
    [t('trafficRules'), 'firewall-rules', 'allow deny port cidr'], [t('temporaryBans'), 'firewall-bans', 'blocked ip addresses'],
  ] as const } }, component: () => import('./views/FirewallView.vue') },
  { path: '/updates', name: 'updates', meta: { get label() { return t('updates') }, keywords: 'release upgrade', get settings() { return [
    [t('automaticUpdates'), 'automatic-updates-state', 'auto update'], [t('updateChannel'), 'update-channel', 'release stable beta'],
  ] as const } }, component: () => import('./views/UpdatesView.vue') },
  { path: '/license', name: 'license', meta: { get label() { return t('license') }, get settings() { return [
    [t('licenseKey'), 'license-key-status', 'activation replace subscription renewal'],
  ] as const } }, component: () => import('./views/LicenseView.vue') },
  { path: '/api-keys', name: 'api-keys', meta: { get label() { return t('apiKeys') } }, component: () => import('../shared/views/ApiKeysView.vue') },
  { path: '/two-factor', name: 'two-factor', meta: { get label() { return t('twoFactorSignIn') }, keywords: twoFactorKeywords, get settings() { return [
    ...twoFactorSettings(), [t('requireTwoFactorSignInForAdmins'), 'require-admin-2fa', '2fa policy enforcement'],
    [t('requireTwoFactorSignInForClients'), 'require-client-2fa', '2fa policy enforcement'],
    [t('gracePeriod'), 'two-factor-grace-period', '2fa policy enrollment deadline'],
  ] as const } }, component: () => import('../shared/views/TwoFactorView.vue') },
  { path: '/audit-log', name: 'audit-log', meta: { get label() { return t('auditLog') } }, component: () => import('./views/AuditLogView.vue') },
  { path: '/login-logs', name: 'login-logs', meta: { get label() { return t('loginLogs') } }, component: () => import('./views/AdminLoginLogsView.vue') },
  { path: '/jobs', name: 'jobs', meta: { get label() { return t('jobs') } }, props: { section: 'jobs' }, component: () => import('./views/DirectoryView.vue') },
] as const satisfies readonly RouteRecordRaw[]

export const adminSiteErrorLogs = {
  path: '/sites/:id(\\d+)/error-logs', name: 'admin-site-error-logs',
  meta: { get label() { return t('errorLogs') }, nav: 'sites', keywords: 'nginx php-fpm fastcgi' },
  props: route => ({ siteId: String(route.params.id) }), component: () => import('../shared/views/SiteErrorLogs.vue'),
} as const satisfies RouteRecordRaw

export const adminRoutes = [
  ...adminSections,
  { path: '/backups/cpanel-import', name: 'cpanel-import', meta: { get label() { return t('importFromCpanel') }, nav: 'backups' }, component: () => import('./views/CpanelImportView.vue') },
  { path: '/customers/new', name: 'new-customer', meta: { get label() { return t('newCustomer') }, nav: 'clients' }, component: () => import('./views/NewCustomerView.vue') },
  { path: '/sites/new', name: 'admin-new-website', meta: { get label() { return t('createWebsite') }, nav: 'sites' }, props: { websiteOnly: true }, component: () => import('./views/NewCustomerView.vue') },
  adminSiteErrorLogs,
  {
    path: '/settings',
    component: () => import('./views/SettingsHub.vue'),
    meta: { nav: 'settings' },
    children: [
      { path: '', name: 'settings', redirect: ({ query, hash }) => ({ name: settingsName(legacySettingsAnchors[hash] ?? 'general'), query, hash: '' }) },
      { path: 'redis', redirect: { name: 'settings-app-runtimes' } },
      ...settingsSections.map((section) => ({
        path: section.id, name: settingsName(section.id), component: section.component,
        props: 'props' in section ? section.props : undefined,
        meta: { get label() { return section.label }, keywords: `settings ${'keywords' in section ? section.keywords : ''}`, get settings() { return section.settings } },
      })),
    ],
  },
  { path: '/tools', name: 'tools', redirect: ({ query, hash }) => ({ name: settingsName(legacySettingsAnchors[hash] ?? 'phpmyadmin'), query, hash: '' }) },

  { path: '/verify-email', name: 'verify-email', meta: { public: true }, component: () => import('./views/EmailLinkView.vue') },
  { path: '/reset-password', name: 'reset-password', meta: { public: true }, component: () => import('./views/EmailLinkView.vue') },
  { path: '/forgot-password', name: 'forgot-password', meta: { public: true }, component: () => import('./views/EmailLinkView.vue') },
] satisfies RouteRecordRaw[]
