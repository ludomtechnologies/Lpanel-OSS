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
  name, label: meta.label, to: { name }, icon: icons[name],
}))

function group(label: string, names: (keyof typeof icons)[]): NavigationGroup {
  return { label, items: names.flatMap((name) => pages.filter((page) => page.name === name)) }
}

export const groups = [
  group('Overview', ['home']),
  group('Hosting', ['sites', 'mail', 'databases', 'files', 'ftp', 'webdav', 'backups', 'cron-jobs']),
  group('Usage', ['resource-usage', 'disk-usage']),
  group('Security', ['guard', 'two-factor', 'login-logs']),
  group('Advanced', ['ssh', 'terminal', 'git']),
  group('Account', ['profile', 'notifications', 'api-keys', 'upgrade', 'billing']),
]

export const extraCommands: Command[] = [
  ...pages,
  { label: 'Site uptime', to: { name: 'site-uptime' }, icon: Activity },
]

export const actions: Command[] = [
  ...clientTasks.map(({ label, to, icon }) => ({ label, to, icon, action: true })),
  { label: 'Manage site certificates', to: { name: 'ssl' }, icon: ShieldCheck, action: true },
  { label: 'Change password', to: { name: 'profile', hash: '#change-password' }, icon: UserRound, action: true },
]

export const resellerGroups: NavigationGroup[] = [{
  label: 'Reseller',
  items: [
    { name: 'reseller-clients', label: 'Clients', to: { name: 'reseller-clients' }, icon: Users },
    { name: 'reseller-plans', label: 'Plans', to: { name: 'reseller-plans' }, icon: Package },
  ],
}]
