import type { RouteRecordRaw } from 'vue-router'

import { legacySettingsAnchors, settingsName, settingsSections } from './settings-sections'

export const adminSections = [
  { path: '/', name: 'home', meta: { label: 'Dashboard' }, component: () => import('./views/DashboardView.vue') },
  { path: '/monitoring', name: 'monitoring', meta: { label: 'Monitoring' }, component: () => import('./views/MonitoringView.vue') },
  { path: '/services', name: 'services', meta: { label: 'Services' }, component: () => import('./views/ServicesView.vue') },
  { path: '/traffic', name: 'traffic', meta: { label: 'Traffic reports' }, component: () => import('../shared/views/TrafficView.vue') },
  { path: '/clients', name: 'clients', meta: { label: 'Clients' }, props: { section: 'clients' }, component: () => import('./views/DirectoryView.vue') },
  { path: '/resellers', name: 'resellers', meta: { label: 'Resellers' }, component: () => import('./views/ResellersView.vue') },
  { path: '/orders', name: 'orders', meta: { label: 'Orders' }, component: () => import('./views/OrdersView.vue') },
  { path: '/billing', name: 'billing', meta: { label: 'Billing' }, component: () => import('./views/BillingView.vue') },
  { path: '/plans', name: 'plans', meta: { label: 'Plans' }, component: () => import('./views/PlansView.vue') },
  { path: '/accounts', name: 'accounts', meta: { label: 'Accounts' }, props: { section: 'accounts' }, component: () => import('./views/DirectoryView.vue') },
  { path: '/disk-usage', name: 'disk-usage', meta: { label: 'Disk usage' }, component: () => import('../shared/views/DiskUsageView.vue') },
  { path: '/sites', name: 'sites', meta: { label: 'Websites' }, component: () => import('./views/SitesView.vue') },
  { path: '/files', name: 'files', meta: { label: 'Files' }, component: () => import('../shared/components/FileManager.vue') },
  { path: '/dns', name: 'dns', meta: { label: 'Domain settings' }, component: () => import('../shared/views/DnsView.vue') },
  { path: '/databases', name: 'databases', meta: { label: 'Databases' }, component: () => import('./views/DatabasesView.vue') },
  { path: '/servers', name: 'servers', meta: { label: 'Servers' }, component: () => import('./views/ServersView.vue') },
  { path: '/mail', name: 'mail', meta: { label: 'Mailboxes' }, component: () => import('./views/MailView.vue') },
  { path: '/guard', name: 'guard', meta: { label: 'Guard' }, component: () => import('./views/GuardDashboardView.vue') },
  { path: '/app-store', name: 'app-store', meta: { label: 'App store' }, component: () => import('./views/AppStore.vue') },
  { path: '/backups', name: 'backups', meta: { label: 'Backups' }, component: () => import('./views/BackupsView.vue') },
  { path: '/firewall', name: 'firewall', meta: { label: 'Firewall' }, component: () => import('./views/FirewallView.vue') },
  { path: '/updates', name: 'updates', meta: { label: 'Updates' }, component: () => import('./views/UpdatesView.vue') },
  { path: '/license', name: 'license', meta: { label: 'License' }, component: () => import('./views/LicenseView.vue') },
  { path: '/api-keys', name: 'api-keys', meta: { label: 'API keys' }, component: () => import('../shared/views/ApiKeysView.vue') },
  { path: '/two-factor', name: 'two-factor', meta: { label: 'Two-factor sign-in' }, component: () => import('../shared/views/TwoFactorView.vue') },
  { path: '/audit-log', name: 'audit-log', meta: { label: 'Audit log' }, component: () => import('./views/AuditLogView.vue') },
  { path: '/login-logs', name: 'login-logs', meta: { label: 'Login logs' }, component: () => import('./views/AdminLoginLogsView.vue') },
  { path: '/jobs', name: 'jobs', meta: { label: 'Jobs' }, props: { section: 'jobs' }, component: () => import('./views/DirectoryView.vue') },
] as const satisfies readonly RouteRecordRaw[]

export const adminRoutes = [
  ...adminSections,
  { path: '/backups/cpanel-import', name: 'cpanel-import', meta: { label: 'Import from cPanel', nav: 'backups' }, component: () => import('./views/CpanelImportView.vue') },
  { path: '/customers/new', name: 'new-customer', meta: { label: 'New customer', nav: 'clients' }, component: () => import('./views/NewCustomerView.vue') },
  { path: '/sites/new', name: 'admin-new-website', meta: { label: 'Create website', nav: 'sites' }, props: { websiteOnly: true }, component: () => import('./views/NewCustomerView.vue') },
  { path: '/sites/:id(\\d+)/error-logs', name: 'admin-site-error-logs', meta: { label: 'Error logs', nav: 'sites' }, props: route => ({ siteId: String(route.params.id) }), component: () => import('../shared/views/SiteErrorLogs.vue') },
  {
    path: '/settings',
    component: () => import('./views/SettingsHub.vue'),
    meta: { nav: 'settings' },
    children: [
      { path: '', name: 'settings', redirect: ({ query, hash }) => ({ name: settingsName(legacySettingsAnchors[hash] ?? 'general'), query, hash: '' }) },
      { path: 'redis', redirect: { name: 'settings-app-runtimes' } },
      ...settingsSections.map(({ id, label, component, ...options }) => ({
        path: id, name: settingsName(id), component, meta: { label }, ...options,
      })),
    ],
  },
  { path: '/tools', name: 'tools', redirect: ({ query, hash }) => ({ name: settingsName(legacySettingsAnchors[hash] ?? 'phpmyadmin'), query, hash: '' }) },

  { path: '/verify-email', name: 'verify-email', meta: { public: true }, component: () => import('./views/EmailLinkView.vue') },
  { path: '/reset-password', name: 'reset-password', meta: { public: true }, component: () => import('./views/EmailLinkView.vue') },
  { path: '/forgot-password', name: 'forgot-password', meta: { public: true }, component: () => import('./views/EmailLinkView.vue') },
] satisfies RouteRecordRaw[]
