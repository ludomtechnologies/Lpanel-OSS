import { ArrowUpCircle, Boxes, Database, Folder, Globe, LayoutDashboard, ShieldCheck, UserRound } from '@lucide/vue'

import type { Command, NavigationGroup } from '../shared/navigation'
import { clientRoutes } from './routes'

const icons = {
  home: LayoutDashboard,
  sites: Globe,
  files: Folder,
  apps: Boxes,
  databases: Database,
  ssl: ShieldCheck,
  profile: UserRound,
  upgrade: ArrowUpCircle,
}

export const groups: NavigationGroup[] = [
  {
    label: 'Workspace',
    items: clientRoutes.slice(0, 6).map(({ name, meta }) => ({ label: meta.label, to: { name }, icon: icons[name] })),
  },
  {
    label: 'Account',
    items: clientRoutes.slice(6).map(({ name, meta }) => ({ label: meta.label, to: { name }, icon: icons[name] })),
  },
]

export const actions: Command[] = [
  { label: 'Add a site', to: { name: 'sites', hash: '#add-site' }, icon: Globe, action: true },
  { label: 'Add a database', to: { name: 'databases', hash: '#add-database' }, icon: Database, action: true },
  { label: 'Manage site certificates', to: { name: 'ssl' }, icon: ShieldCheck, action: true },
  { label: 'Change password', to: { name: 'profile', hash: '#change-password' }, icon: UserRound, action: true },
]
