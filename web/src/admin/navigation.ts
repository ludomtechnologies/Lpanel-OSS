import {
  Activity, ArrowUpCircle, ClipboardList, Database, Folder, Globe, KeyRound, LayoutDashboard,
  ListChecks, Mail, Package, Server, Settings, Shield, ShieldCheck, Users, Wrench,
} from '@lucide/vue'

import type { Command, NavigationGroup } from '../shared/navigation'
import { adminSections } from './routes'

const icons = {
  home: LayoutDashboard,
  monitoring: Activity,
  services: Server,
  traffic: Activity,
  clients: Users,
  resellers: Users,
  orders: ClipboardList,
  plans: Package,
  accounts: Server,
  'disk-usage': Database,
  sites: Globe,
  files: Folder,
  dns: Globe,
  databases: Database,
  servers: Server,
  mail: Mail,
  backups: Database,
  tools: Wrench,
  firewall: Shield,
  updates: ArrowUpCircle,
  license: KeyRound,
  settings: Settings,
  'api-keys': KeyRound,
  'audit-log': Activity,
  'login-logs': ShieldCheck,
  jobs: ListChecks,
  guard: ShieldCheck,
}

function group(label: string, names: (keyof typeof icons)[]): NavigationGroup {
  return {
    label,
    items: names.map((name) => ({
      label: adminSections.find((section) => section.name === name)?.meta.label ?? name,
      to: { name },
      icon: icons[name],
    })),
  }
}

export const groups = [
  group('Workspace', ['home', 'clients', 'resellers', 'accounts', 'disk-usage', 'sites', 'files', 'dns', 'databases', 'mail', 'backups']),
  group('Commerce', ['orders', 'plans', 'license']),
  group('Operations', ['servers', 'guard', 'monitoring', 'services', 'traffic', 'tools', 'firewall', 'updates', 'settings', 'api-keys', 'audit-log', 'login-logs', 'jobs']),
]

export const actions: Command[] = [
  { label: 'Review hosting orders', to: { name: 'orders' }, icon: ClipboardList, action: true },
  { label: 'Create a hosting plan', to: { name: 'plans', hash: '#new-plan' }, icon: Package, action: true },
  { label: 'Create a database', to: { name: 'databases', hash: '#new-database' }, icon: Database, action: true },
  { label: 'Check for panel updates', to: { name: 'updates', hash: '#check-updates' }, icon: ArrowUpCircle, action: true },
  { label: 'Manage quick app settings', to: { name: 'settings', hash: '#app-settings-title' }, icon: Wrench, action: true },
  { label: 'Configure SMTP', to: { name: 'settings', hash: '#smtp' }, icon: Settings, action: true },
]
