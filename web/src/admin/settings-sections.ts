export const settingsSections = [
  { id: 'general', label: 'General & branding', description: 'Manage the panel identity and client signups.', component: () => import('./views/SettingsView.vue'), props: { section: 'general' } },
  { id: 'landing', label: 'Landing page', description: 'Edit the public storefront content.', component: () => import('./views/SettingsView.vue'), props: { section: 'landing' } },
  { id: 'webmail', label: 'Webmail', description: 'Install and manage Roundcube for hosted mailboxes.', component: () => import('./views/WebmailSettings.vue') },
  { id: 'email', label: 'Email & SMTP', description: 'Review the sender and configure outbound mail delivery.', component: () => import('./views/EmailSettingsView.vue') },
  { id: 'notifications', label: 'Notifications', description: 'Manage alerts, delivery channels and panel defaults.', component: () => import('../shared/views/NotificationSettings.vue') },
  { id: 'quick-apps', label: 'Quick apps', description: 'Configure the available installers and WordPress sets.', component: () => import('./views/QuickAppSettings.vue') },
  { id: 'php', label: 'PHP versions', description: 'Manage available versions and the default for new accounts.', component: () => import('./views/PhpVersions.vue') },
  { id: 'app-runtimes', label: 'App runtimes', description: 'Install runtimes and choose what hosting accounts can use.', component: () => import('./views/AppRuntimes.vue') },
  { id: 'ftp', label: 'FTP', description: 'Enable and maintain the FTP service.', component: () => import('./views/FtpSettings.vue') },
  { id: 'modsecurity', label: 'ModSecurity', description: 'Manage the web application firewall component.', component: () => import('./views/ModSecurity.vue') },
  { id: 'ssh', label: 'SSH', description: 'Manage the SSH service for hosting accounts.', component: () => import('./views/SshComponent.vue') },
  { id: 'phpmyadmin', label: 'phpMyAdmin', description: 'Install and update the database administration tool.', component: () => import('./views/ToolsView.vue') },
] as const

export const legacySettingsAnchors: Record<string, string> = {
  '#branding': 'general',
  '#landing-page': 'landing',
  '#landing-page-heading': 'landing',
  '#email-delivery-heading': 'email',
  '#php-versions-heading': 'php',
  '#redis-settings-title': 'app-runtimes',
  '#ftp-heading': 'ftp',
  '#modsecurity-title': 'modsecurity',
  '#jailed-ssh-heading': 'ssh',
  '#smtp': 'email',
  '#app-settings-title': 'quick-apps',
  '#phpmyadmin-heading': 'phpmyadmin',
  '#email-delivery': 'email',
  '#redis': 'app-runtimes',
  '#ftp': 'ftp',
  '#modsecurity': 'modsecurity',
  '#ssh': 'ssh',
}

export const settingsName = (id: string) => `settings-${id}`
