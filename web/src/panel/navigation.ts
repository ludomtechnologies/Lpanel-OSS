import { t, type MessageKey } from '../shared/i18n'

import { Activity, ArrowUpCircle, Bell, Boxes, Clock, Database, Folder, GitBranch, Globe, KeyRound, LayoutDashboard, Mail, Package, Receipt, Settings2, ShieldCheck, Terminal, UserRound, Users } from '@lucide/vue'

import type { Command, NavigationGroup, NavigationItem } from '../shared/navigation'
import { clientRoutes } from './routes'
import { clientTasks } from './tasks'

const icons = {
  home: LayoutDashboard,
  sites: Globe,
  traffic: Activity,
  'resource-usage': Boxes,
  files: Folder,
  ftp: Folder,
  webdav: Folder,
  'disk-usage': Database,
  ssh: KeyRound,
  terminal: Terminal,
  dns: Globe,
  apps: Boxes,
  databases: Database,
  ssl: ShieldCheck,
  'cron-jobs': Clock,
  'site-tools': Settings2,
  waf: ShieldCheck,
  guard: ShieldCheck,
  mail: Mail,
  git: GitBranch,
  backups: Database,
  profile: UserRound,
  notifications: Bell,
  'login-logs': ShieldCheck,
  'two-factor': ShieldCheck,
  'api-keys': KeyRound,
  upgrade: ArrowUpCircle,
  billing: Receipt,
}

const pages: NavigationItem[] = clientRoutes.map(({ name, meta }) => ({
  name, get label() { return meta.label }, to: { name }, icon: icons[name],
}))

function group(label: MessageKey, names: (keyof typeof icons)[]): NavigationGroup {
  return { get label() { return t(label) }, items: names.flatMap((name) => pages.filter((page) => page.name === name)) }
}

export const groups = [
  group('overview', ['home']),
  group('hosting', ['sites', 'mail', 'databases', 'files', 'ftp', 'webdav', 'backups', 'cron-jobs']),
  group('usage', ['resource-usage', 'disk-usage']),
  group('security', ['guard', 'two-factor', 'login-logs']),
  group('advanced', ['ssh', 'terminal', 'git']),
  group('account', ['profile', 'notifications', 'api-keys', 'upgrade', 'billing']),
]

export const actions: Command[] = [
  ...clientTasks.map((task) => ({ get label() { return task.label }, to: task.to, icon: task.icon, action: true })),
  { get label() { return t('manageSiteCertificates') }, to: { name: 'ssl', hash: '#ssl-title' }, icon: ShieldCheck, action: true, keywords: 'ssl tls https' },
  { get label() { return t('changePassword') }, to: { name: 'profile', hash: '#current-password' }, icon: UserRound, action: true },
]

export const resellerGroups: NavigationGroup[] = [{
  get label() { return t('reseller') },
  items: [
    { name: 'reseller-clients', get label() { return t('clients') }, to: { name: 'reseller-clients' }, icon: Users },
    { name: 'reseller-plans', get label() { return t('plans') }, to: { name: 'reseller-plans' }, icon: Package },
  ],
}]
