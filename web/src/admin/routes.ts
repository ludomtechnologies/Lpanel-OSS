import type { RouteRecordRaw } from 'vue-router'

import { dnsKeywords, twoFactorKeywords, twoFactorSettings } from '../shared/settings-search'
import { legacySettingsAnchors, settingsName, settingsSections } from './settings-sections'

export const adminSections = [
  { path: '/', name: 'home', meta: { label: 'Dashboard' }, component: () => import('./views/DashboardView.vue') },
  { path: '/monitoring', name: 'monitoring', meta: { label: 'Monitoring' }, component: () => import('./views/MonitoringView.vue') },
  { path: '/services', name: 'services', meta: { label: 'Services' }, component: () => import('./views/ServicesView.vue') },
  { path: '/traffic', name: 'traffic', meta: { label: 'Traffic reports' }, component: () => import('../shared/views/TrafficView.vue') },
  { path: '/clients', name: 'clients', meta: { label: 'Clients' }, props: { section: 'clients' }, component: () => import('./views/DirectoryView.vue') },
  { path: '/resellers', name: 'resellers', meta: { label: 'Resellers' }, component: () => import('./views/ResellersView.vue') },
  { path: '/orders', name: 'orders', meta: { label: 'Orders' }, component: () => import('./views/OrdersView.vue') },
  { path: '/billing', name: 'billing', meta: { label: 'Billing', keywords: 'invoices payments stripe paypal', settings: [
    ['Issue invoices', 'issue-invoices', 'enable billing'], ['Tax rate', 'billing-tax-rate', 'vat sales tax'],
    ['Require admin approval for paid orders', 'paid-order-approval', 'automatic provisioning'],
    ['Renewal reminders', 'renewal-reminders', 'email dunning'], ['Suspend overdue hosting', 'suspend-overdue-hosting', 'dunning'],
    ['Payment grace period', 'payment-grace-period', 'dunning overdue suspension days'],
  ] }, component: () => import('./views/BillingView.vue') },
  { path: '/plans', name: 'plans', meta: { label: 'Plans', keywords: 'packages quota resource limits cpu memory storage bandwidth permissions' }, component: () => import('./views/PlansView.vue') },
  { path: '/accounts', name: 'accounts', meta: { label: 'Accounts' }, props: { section: 'accounts' }, component: () => import('./views/DirectoryView.vue') },
  { path: '/disk-usage', name: 'disk-usage', meta: { label: 'Disk usage' }, component: () => import('../shared/views/DiskUsageView.vue') },
  { path: '/sites', name: 'sites', meta: { label: 'Websites', keywords: 'site domains ssl tls https certificates error logs' }, component: () => import('./views/SitesView.vue') },
  { path: '/files', name: 'files', meta: { label: 'Files' }, component: () => import('../shared/components/FileManager.vue') },
  { path: '/dns', name: 'dns', meta: { label: 'Domain settings', keywords: dnsKeywords, settings: [
    ['Authoritative DNS', 'authoritative-dns', 'nameserver powerdns'], ['Default zone template', 'default-zone-template', 'dns records', 'dns'],
  ] }, component: () => import('../shared/views/DnsView.vue') },
  { path: '/databases', name: 'databases', meta: { label: 'Databases', keywords: 'sql mysql mariadb', settings: [
    ['PostgreSQL', 'postgresql-heading', 'postgres enable'], ['Remote MySQL access', 'remote-mysql-heading', 'mariadb listener port 3306'],
  ] }, component: () => import('./views/DatabasesView.vue') },
  { path: '/servers', name: 'servers', meta: { label: 'Servers' }, component: () => import('./views/ServersView.vue') },
  { path: '/mail', name: 'mail', meta: { label: 'Mailboxes' }, component: () => import('./views/MailView.vue') },
  { path: '/guard', name: 'guard', meta: { label: 'Guard' }, component: () => import('./views/GuardDashboardView.vue') },
  { path: '/app-store', name: 'app-store', meta: { label: 'App store' }, component: () => import('./views/AppStore.vue') },
  { path: '/backups', name: 'backups', meta: { label: 'Backups', settings: [
    ['Remote backup destination', 'remote-backup-destination', 'offsite s3 storage'], ['Account schedules', 'backup-schedules', 'backup frequency retention'],
  ] }, component: () => import('./views/BackupsView.vue') },
  { path: '/firewall', name: 'firewall', meta: { label: 'Firewall', settings: [
    ['Enable firewall', 'firewall-enabled', 'toggle'], ['Default firewall policy', 'firewall-default-policy', 'accept drop'],
    ['Traffic rules', 'firewall-rules', 'allow deny port cidr'], ['Temporary bans', 'firewall-bans', 'blocked ip addresses'],
  ] }, component: () => import('./views/FirewallView.vue') },
  { path: '/updates', name: 'updates', meta: { label: 'Updates', keywords: 'release upgrade', settings: [
    ['Automatic updates', 'automatic-updates-state', 'auto update'], ['Update channel', 'update-channel', 'release stable beta'],
  ] }, component: () => import('./views/UpdatesView.vue') },
  { path: '/license', name: 'license', meta: { label: 'License', settings: [
    ['License key', 'license-key-status', 'activation replace subscription renewal'],
  ] }, component: () => import('./views/LicenseView.vue') },
  { path: '/api-keys', name: 'api-keys', meta: { label: 'API keys' }, component: () => import('../shared/views/ApiKeysView.vue') },
  { path: '/two-factor', name: 'two-factor', meta: { label: 'Two-factor sign-in', keywords: twoFactorKeywords, settings: [
    ...twoFactorSettings(), ['Require two-factor sign-in for admins', 'require-admin-2fa', '2fa policy enforcement'],
    ['Require two-factor sign-in for clients', 'require-client-2fa', '2fa policy enforcement'],
    ['Grace period', 'two-factor-grace-period', '2fa policy enrollment deadline'],
  ] }, component: () => import('../shared/views/TwoFactorView.vue') },
  { path: '/audit-log', name: 'audit-log', meta: { label: 'Audit log' }, component: () => import('./views/AuditLogView.vue') },
  { path: '/login-logs', name: 'login-logs', meta: { label: 'Login logs' }, component: () => import('./views/AdminLoginLogsView.vue') },
  { path: '/jobs', name: 'jobs', meta: { label: 'Jobs' }, props: { section: 'jobs' }, component: () => import('./views/DirectoryView.vue') },
] as const satisfies readonly RouteRecordRaw[]

export const adminSiteErrorLogs = {
  path: '/sites/:id(\\d+)/error-logs', name: 'admin-site-error-logs',
  meta: { label: 'Error logs', nav: 'sites', keywords: 'nginx php-fpm fastcgi' },
  props: route => ({ siteId: String(route.params.id) }), component: () => import('../shared/views/SiteErrorLogs.vue'),
} as const satisfies RouteRecordRaw

export const adminRoutes = [
  ...adminSections,
  { path: '/backups/cpanel-import', name: 'cpanel-import', meta: { label: 'Import from cPanel', nav: 'backups' }, component: () => import('./views/CpanelImportView.vue') },
  { path: '/customers/new', name: 'new-customer', meta: { label: 'New customer', nav: 'clients' }, component: () => import('./views/NewCustomerView.vue') },
  { path: '/sites/new', name: 'admin-new-website', meta: { label: 'Create website', nav: 'sites' }, props: { websiteOnly: true }, component: () => import('./views/NewCustomerView.vue') },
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
        meta: { label: section.label, keywords: `settings ${'keywords' in section ? section.keywords : ''}`, settings: section.settings },
      })),
    ],
  },
  { path: '/tools', name: 'tools', redirect: ({ query, hash }) => ({ name: settingsName(legacySettingsAnchors[hash] ?? 'phpmyadmin'), query, hash: '' }) },

  { path: '/verify-email', name: 'verify-email', meta: { public: true }, component: () => import('./views/EmailLinkView.vue') },
  { path: '/reset-password', name: 'reset-password', meta: { public: true }, component: () => import('./views/EmailLinkView.vue') },
  { path: '/forgot-password', name: 'forgot-password', meta: { public: true }, component: () => import('./views/EmailLinkView.vue') },
] satisfies RouteRecordRaw[]
