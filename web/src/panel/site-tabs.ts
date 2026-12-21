import { t } from '../shared/i18n'

import { Activity, Boxes, Clock, Folder, GitBranch, Globe, HardDrive, LayoutDashboard, LockKeyhole, Settings2, ShieldCheck } from '@lucide/vue'

export const siteTabs = [
  { id: 'overview', get label() { return t('overview') }, icon: LayoutDashboard },
  { id: 'domains', get label() { return t('websiteAddress') }, icon: Globe, legacy: 'dns', keywords: 'dns domain names records aliases parked' },
  { id: 'ssl', get label() { return t('secureBrowsing') }, icon: LockKeyhole, legacy: 'ssl', keywords: 'ssl tls https certificate renew' },
  { id: 'runtime', get label() { return t('phpAndApps') }, icon: Settings2, keywords: 'php settings php-fpm fastcgi cache images' },
  { id: 'apps', get label() { return t('appsWordpress') }, icon: Boxes, legacy: 'apps', keywords: 'installed apps quick apps install app nodejs python redis object cache' },
  { id: 'files', get label() { return t('files') }, icon: Folder, keywords: 'file manager document root public_html' },
  { id: 'git', label: 'Git', icon: GitBranch, legacy: 'git' },
  { id: 'cron', get label() { return t('scheduledTasks') }, icon: Clock, legacy: 'cron-jobs', keywords: 'cron jobs schedule' },
  { id: 'backups', get label() { return t('backups') }, icon: HardDrive, keywords: 'restore download archives snapshots' },
  { id: 'security', get label() { return t('websiteSecurity') }, icon: ShieldCheck, legacy: 'waf', keywords: 'web firewall waf modsecurity owasp crs audit events' },
  { id: 'uptime', get label() { return t('uptime') }, icon: Activity, legacy: 'site-uptime' },
  { id: 'traffic', get label() { return t('traffic') }, icon: Activity, legacy: 'traffic' },
  { id: 'error-logs', get label() { return t('errorLogs') }, icon: Activity, keywords: 'nginx php-fpm fastcgi' },
] as const

export type SiteTab = typeof siteTabs[number]['id']

export function siteRoute(id: number | string, tab: SiteTab = 'overview') {
  return { name: tab === 'overview' ? 'site-detail' : 'site-tab', params: { id, ...(tab === 'overview' ? {} : { tab }) } }
}

export const siteTabGroups = [
  { get label() { return t('overview') }, tabs: ['overview'] },
  { get label() { return t('domainsSsl') }, tabs: ['domains', 'ssl'] },
  { get label() { return t('website') }, tabs: ['runtime', 'apps', 'files', 'git', 'cron'] },
  { get label() { return t('backups') }, tabs: ['backups'] },
  { get label() { return t('security') }, tabs: ['security'] },
  { get label() { return t('stats') }, tabs: ['uptime', 'traffic', 'error-logs'] },
] as const satisfies readonly { label: string; tabs: readonly SiteTab[] }[]
