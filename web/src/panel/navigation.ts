import { Activity, ArrowUpCircle, Boxes, Clock, Database, Folder, GitBranch, Globe, KeyRound, LayoutDashboard, Mail, Package, Settings2, ShieldCheck, Terminal, UserRound, Users } from '@lucide/vue'

import type { Command, NavigationGroup, NavigationItem } from '../shared/navigation'
import { clientRoutes } from './routes'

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
  'login-logs': ShieldCheck,
  'api-keys': KeyRound,
  upgrade: ArrowUpCircle,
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
  group('Security', ['guard', 'ssh', 'terminal', 'login-logs']),
  group('Account', ['profile', 'api-keys', 'upgrade']),
]

export const extraCommands: Command[] = [
  ...pages,
  { label: 'Site uptime', to: { name: 'site-uptime' }, icon: Activity },
]

export const actions: Command[] = [
  { label: 'Add a site', to: { name: 'sites', hash: '#add-site' }, icon: Globe, action: true },
  { label: 'Add a database', to: { name: 'databases', hash: '#add-database' }, icon: Database, action: true },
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
