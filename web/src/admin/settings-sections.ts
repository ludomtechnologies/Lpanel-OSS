import type { SearchSetting } from '../shared/command-search'
import { notificationKeywords, notificationSettings } from '../shared/settings-search'

export const settingsSections = [
  {
    id: 'general', label: 'General & branding', description: 'Manage the panel identity and client signups.',
    component: () => import('./views/SettingsView.vue'), props: { section: 'general' },
    settings: [
      ['Brand name', 'brand-name', 'panel company name'],
      ['Logo URL', 'logo-url', 'branding image'],
      ['Webmail accent color', 'webmail-accent-color', 'roundcube theme colour'],
      ['Client signups', 'client-signups', 'registration register open enable'],
      ['Default language', 'default-language', 'locale translation localization'],
    ],
  },
  {
    id: 'landing', label: 'Landing page', description: 'Edit the public storefront content.',
    component: () => import('./views/SettingsView.vue'), props: { section: 'landing' },
    settings: [
      ['Promo bar', 'promo-bar', 'banner promotion'],
      ['Hero headline', 'hero-headline', 'title'],
      ['Featured plan', 'featured-plan', 'package pricing'],
      ['Hero description', 'hero-description', 'subtitle'],
      ['Public contact email', 'public-contact-email', 'support'],
      ['Terms URL', 'terms-url', 'legal terms of service'],
      ['Privacy URL', 'privacy-url', 'legal privacy policy'],
      ['Hosting features', 'hosting-features'],
      ['Frequently asked questions', 'landing-faq', 'faq'],
    ],
  },
  {
    id: 'webmail', label: 'Webmail', description: 'Install and manage Roundcube for hosted mailboxes.',
    component: () => import('./views/WebmailSettings.vue'), keywords: 'roundcube imap',
    settings: [['Roundcube webmail', 'webmail-heading', 'enable disable install']],
  },
  {
    id: 'email', label: 'Email & SMTP', description: 'Review the sender and configure outbound mail delivery.',
    component: () => import('./views/EmailSettingsView.vue'),
    settings: [
      ['Panel mail sender', 'smtp', 'from address'],
      ['Relay host', 'smtp-relay-host', 'outbound server hostname smarthost'],
      ['Relay port', 'smtp-relay-port', 'outbound port'],
      ['Relay username', 'smtp-relay-username', 'outbound authentication'],
      ['Relay password', 'smtp-relay-password', 'outbound authentication'],
      ['Test recipient', 'smtp-test-recipient', 'send test email'],
    ],
  },
  {
    id: 'notifications', label: 'Notifications', description: 'Manage alerts, delivery channels and panel defaults.',
    component: () => import('../shared/views/NotificationSettings.vue'), keywords: notificationKeywords,
    settings: [...notificationSettings(), ['Default email delivery', 'notification-default-email', 'panel defaults'],
      ['Default notification events', 'notification-default-events', 'panel defaults']],
  },
  {
    id: 'quick-apps', label: 'Quick apps', description: 'Configure the available installers and WordPress sets.',
    component: () => import('./views/QuickAppSettings.vue'), keywords: 'wordpress laravel joomla installer',
    settings: [['WordPress installer', 'wordpress-installer', 'offer enable'],
      ['WordPress default version', 'wordpress-default-version', 'quick app installer'],
      ['Laravel installer', 'laravel-installer', 'offer enable default version'], ['Joomla installer', 'joomla-installer', 'offer enable default version']],
  },
  {
    id: 'php', label: 'PHP versions', description: 'Manage available versions and the default for new accounts.',
    component: () => import('./views/PhpVersions.vue'), keywords: 'php-fpm install packages',
    settings: [['Default PHP version', 'php-version-list', 'change select'], ['PHP repository', 'php-repository', 'apt source packages']],
  },
  {
    id: 'app-runtimes', label: 'App runtimes', description: 'Install runtimes and choose what hosting accounts can use.',
    component: () => import('./views/AppRuntimes.vue'),
    settings: [
      ['Node.js', 'node-runtime-title', 'node npm javascript'], ['Python', 'python-runtime-title', 'pip'],
      ['Port-mode networking', 'port-network-title', 'egress slirp4netns'], ['Redis', 'redis-runtime-title', 'object cache'],
      ['Image optimization', 'image-tools-title', 'webp jpegoptim optipng cwebp'],
    ],
  },
  {
    id: 'ftp', label: 'FTP', description: 'Enable and maintain the FTP service.', component: () => import('./views/FtpSettings.vue'),
    settings: [['FTP service', 'ftp-heading', 'enable disable ftps']],
  },
  {
    id: 'modsecurity', label: 'ModSecurity', description: 'Manage the web application firewall component.', component: () => import('./views/ModSecurity.vue'),
    keywords: 'waf web firewall owasp crs', settings: [['ModSecurity component', 'modsecurity-title', 'enable disable install']],
  },
  {
    id: 'ssh', label: 'SSH', description: 'Manage the SSH service for hosting accounts.', component: () => import('./views/SshComponent.vue'),
    settings: [['Jailed SSH', 'jailed-ssh-heading', 'enable disable terminal shell']],
  },
  {
    id: 'phpmyadmin', label: 'phpMyAdmin', description: 'Install and update the database administration tool.', component: () => import('./views/ToolsView.vue'),
    keywords: 'sql mysql mariadb database', settings: [['phpMyAdmin installation', 'phpmyadmin-heading', 'install update']],
  },
] as const satisfies readonly {
  id: string; label: string; description: string; component: () => Promise<unknown>; props?: { section: string }
  keywords?: string; settings: readonly SearchSetting[]
}[]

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
