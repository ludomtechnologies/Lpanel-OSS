import { Activity, Boxes, Clock, Folder, GitBranch, Globe, HardDrive, LayoutDashboard, LockKeyhole, Settings2, ShieldCheck } from '@lucide/vue'

export const siteTabs = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'domains', label: 'Website address', icon: Globe, legacy: 'dns', keywords: 'dns domain names records aliases parked' },
  { id: 'ssl', label: 'Secure browsing', icon: LockKeyhole, legacy: 'ssl', keywords: 'ssl tls https certificate renew' },
  { id: 'runtime', label: 'PHP and apps', icon: Settings2, keywords: 'php settings php-fpm fastcgi cache images' },
  { id: 'apps', label: 'Apps & WordPress', icon: Boxes, legacy: 'apps', keywords: 'installed apps quick apps install app nodejs python redis object cache' },
  { id: 'files', label: 'Files', icon: Folder, keywords: 'file manager document root public_html' },
  { id: 'git', label: 'Git', icon: GitBranch, legacy: 'git' },
  { id: 'cron', label: 'Scheduled tasks', icon: Clock, legacy: 'cron-jobs', keywords: 'cron jobs schedule' },
  { id: 'backups', label: 'Backups', icon: HardDrive, keywords: 'restore download archives snapshots' },
  { id: 'security', label: 'Website security', icon: ShieldCheck, legacy: 'waf', keywords: 'web firewall waf modsecurity owasp crs audit events' },
  { id: 'uptime', label: 'Uptime', icon: Activity, legacy: 'site-uptime' },
  { id: 'traffic', label: 'Traffic', icon: Activity, legacy: 'traffic' },
  { id: 'error-logs', label: 'Error logs', icon: Activity, keywords: 'nginx php-fpm fastcgi' },
] as const

export type SiteTab = typeof siteTabs[number]['id']

export function siteRoute(id: number | string, tab: SiteTab = 'overview') {
  return { name: tab === 'overview' ? 'site-detail' : 'site-tab', params: { id, ...(tab === 'overview' ? {} : { tab }) } }
}

export const siteTabGroups = [
  { label: 'Overview', tabs: ['overview'] },
  { label: 'Domains & SSL', tabs: ['domains', 'ssl'] },
  { label: 'Website', tabs: ['runtime', 'apps', 'files', 'git', 'cron'] },
  { label: 'Backups', tabs: ['backups'] },
  { label: 'Security', tabs: ['security'] },
  { label: 'Stats', tabs: ['uptime', 'traffic', 'error-logs'] },
] as const satisfies readonly { label: string; tabs: readonly SiteTab[] }[]
