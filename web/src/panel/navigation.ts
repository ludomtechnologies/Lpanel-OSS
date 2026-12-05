import { ArrowUpCircle, Boxes, Clock, Database, Folder, GitBranch, Globe, KeyRound, LayoutDashboard, Mail, Package, Settings2, ShieldCheck, Terminal, UserRound, Users } from '@lucide/vue'

import type { Command, NavigationGroup } from '../shared/navigation'
import { clientRoutes } from './routes'

const icons = {
  home: LayoutDashboard,
  sites: Globe,
  traffic: Globe,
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

const accountSections = ['profile', 'api-keys', 'login-logs', 'upgrade']

export const groups: NavigationGroup[] = [
  {
    label: 'Workspace',
    items: clientRoutes.filter(({ name }) => !accountSections.includes(name)).map(({ name, meta }) => ({ label: meta.label, to: { name }, icon: icons[name] })),
  },
  {
    label: 'Account',
    items: clientRoutes.filter(({ name }) => accountSections.includes(name)).map(({ name, meta }) => ({ label: meta.label, to: { name }, icon: icons[name] })),
  },
]

export const actions: Command[] = [
  { label: 'Add a site', to: { name: 'sites', hash: '#add-site' }, icon: Globe, action: true },
  { label: 'Add a database', to: { name: 'databases', hash: '#add-database' }, icon: Database, action: true },
  { label: 'Manage site certificates', to: { name: 'ssl' }, icon: ShieldCheck, action: true },
  { label: 'Change password', to: { name: 'profile', hash: '#change-password' }, icon: UserRound, action: true },
]

export const resellerGroups: NavigationGroup[] = [{
  label: 'Workspace',
  items: [
    { label: 'Clients', to: { name: 'reseller-clients' }, icon: Users },
    { label: 'Plans', to: { name: 'reseller-plans' }, icon: Package },
  ],
}]
