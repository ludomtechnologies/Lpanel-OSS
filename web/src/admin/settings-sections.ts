import { t } from '../shared/i18n'

import type { SearchSetting } from '../shared/command-search'
import { notificationKeywords, notificationSettings } from '../shared/settings-search'

export const settingsSections = [
  {
    id: 'general', get label() { return t('generalBranding') }, get description() { return t('manageThePanelIdentityAndClientSignups') },
    component: () => import('./views/SettingsView.vue'), props: { section: 'general' },
    get settings() { return [
      [t('brandName'), 'brand-name', 'panel company name'],
      [t('logoUrl'), 'logo-url', 'branding image'],
      [t('webmailAccentColor'), 'webmail-accent-color', 'roundcube theme colour'],
      [t('clientSignups'), 'client-signups', 'registration register open enable'],
      [t('defaultLanguage'), 'default-language', 'locale translation localization'],
    ] as const },
  },
  {
    id: 'landing', get label() { return t('landingPage') }, get description() { return t('editThePublicStorefrontContent') },
    component: () => import('./views/SettingsView.vue'), props: { section: 'landing' },
    get settings() { return [
      [t('promoBar'), 'promo-bar', 'banner promotion'],
      [t('heroHeadline'), 'hero-headline', 'title'],
      [t('featuredPlan'), 'featured-plan', 'package pricing'],
      [t('heroDescription'), 'hero-description', 'subtitle'],
      [t('publicContactEmail'), 'public-contact-email', 'support'],
      [t('termsUrl'), 'terms-url', 'legal terms of service'],
      [t('privacyUrl'), 'privacy-url', 'legal privacy policy'],
      [t('hostingFeatures'), 'hosting-features'],
      [t('frequentlyAskedQuestions'), 'landing-faq', 'faq'],
    ] as const },
  },
  {
    id: 'webmail', get label() { return t('webmail') }, get description() { return t('installAndManageRoundcubeForHostedMailboxes') },
    component: () => import('./views/WebmailSettings.vue'), keywords: 'roundcube imap',
    get settings() { return [[t('roundcubeWebmail'), 'webmail-heading', 'enable disable install']] as const },
  },
  {
    id: 'email', get label() { return t('emailSmtp') }, get description() { return t('reviewTheSenderAndConfigureOutboundMailDelivery') },
    component: () => import('./views/EmailSettingsView.vue'),
    get settings() { return [
      [t('panelMailSender'), 'smtp', 'from address'],
      [t('relayHost'), 'smtp-relay-host', 'outbound server hostname smarthost'],
      [t('relayPort'), 'smtp-relay-port', 'outbound port'],
      [t('relayUsername'), 'smtp-relay-username', 'outbound authentication'],
      [t('relayPassword'), 'smtp-relay-password', 'outbound authentication'],
      [t('testRecipient'), 'smtp-test-recipient', 'send test email'],
    ] as const },
  },
  {
    id: 'notifications', get label() { return t('notifications') }, get description() { return t('manageAlertsDeliveryChannelsAndPanelDefaults') },
    component: () => import('../shared/views/NotificationSettings.vue'), keywords: notificationKeywords,
    get settings() { return [...notificationSettings(), [t('defaultEmailDelivery'), 'notification-default-email', 'panel defaults'],
      [t('defaultNotificationEvents'), 'notification-default-events', 'panel defaults']] as const },
  },
  {
    id: 'quick-apps', get label() { return t('quickApps') }, get description() { return t('configureTheAvailableInstallersAndWordpressSets') },
    component: () => import('./views/QuickAppSettings.vue'), keywords: 'wordpress laravel joomla installer',
    get settings() { return [[t('wordpressInstaller'), 'wordpress-installer', 'offer enable'],
      [t('wordpressDefaultVersion'), 'wordpress-default-version', 'quick app installer'],
      [t('laravelInstaller'), 'laravel-installer', 'offer enable default version'], [t('joomlaInstaller'), 'joomla-installer', 'offer enable default version']] as const },
  },
  {
    id: 'php', get label() { return t('phpVersions') }, get description() { return t('manageAvailableVersionsAndTheDefaultForNewAccounts') },
    component: () => import('./views/PhpVersions.vue'), keywords: 'php-fpm install packages',
    get settings() { return [[t('defaultPhpVersion'), 'php-version-list', 'change select'], [t('phpRepository'), 'php-repository', 'apt source packages']] as const },
  },
  {
    id: 'app-runtimes', get label() { return t('appRuntimes') }, get description() { return t('installRuntimesAndChooseWhatHostingAccountsCanUse') },
    component: () => import('./views/AppRuntimes.vue'),
    get settings() { return [
      ['Node.js', 'node-runtime-title', 'node npm javascript'], ['Python', 'python-runtime-title', 'pip'],
      [t('portModeNetworking'), 'port-network-title', 'egress slirp4netns'], ['Redis', 'redis-runtime-title', 'object cache'],
      [t('imageOptimization'), 'image-tools-title', 'webp jpegoptim optipng cwebp'],
    ] as const },
  },
  {
    id: 'ftp', label: 'FTP', get description() { return t('enableAndMaintainTheFtpService') }, component: () => import('./views/FtpSettings.vue'),
    get settings() { return [[t('ftpService'), 'ftp-heading', 'enable disable ftps']] as const },
  },
  {
    id: 'modsecurity', label: 'ModSecurity', get description() { return t('manageTheWebApplicationFirewallComponent') }, component: () => import('./views/ModSecurity.vue'),
    keywords: 'waf web firewall owasp crs', get settings() { return [[t('modsecurityComponent'), 'modsecurity-title', 'enable disable install']] as const },
  },
  {
    id: 'ssh', label: 'SSH', get description() { return t('manageTheSshServiceForHostingAccounts') }, component: () => import('./views/SshComponent.vue'),
    get settings() { return [[t('jailedSsh'), 'jailed-ssh-heading', 'enable disable terminal shell']] as const },
  },
  {
    id: 'phpmyadmin', label: 'phpMyAdmin', get description() { return t('installAndUpdateTheDatabaseAdministrationTool') }, component: () => import('./views/ToolsView.vue'),
    keywords: 'sql mysql mariadb database', get settings() { return [[t('phpmyadminInstallation'), 'phpmyadmin-heading', 'install update']] as const },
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
