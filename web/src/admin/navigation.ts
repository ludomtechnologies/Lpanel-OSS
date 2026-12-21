import {
  Activity, ArrowUpCircle, ClipboardList, Database, Folder, Globe, KeyRound, LayoutDashboard,
  ListChecks, Mail, Package, Receipt, Server, Settings, Shield, ShieldCheck, Users, Wrench,
} from '@lucide/vue'

import type { Command, NavigationGroup } from '../shared/navigation'
import { adminSections } from './routes'
import { settingsName, settingsSections } from './settings-sections'

const icons = {
  home: LayoutDashboard,
  monitoring: Activity,
  services: Server,
  traffic: Activity,
  clients: Users,
  resellers: Users,
  orders: ClipboardList,
  billing: Receipt,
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
  'app-store': Package,
  'settings-php': Wrench,
  'settings-app-runtimes': Database,
  'settings-modsecurity': Shield,
  'settings-ssh': KeyRound,
  firewall: Shield,
  updates: ArrowUpCircle,
  license: KeyRound,
  settings: Settings,
  'api-keys': KeyRound,
  'two-factor': ShieldCheck,
  'audit-log': Activity,
  'login-logs': ShieldCheck,
  jobs: ListChecks,
  guard: ShieldCheck,
}

function group(label: string, names: (keyof typeof icons)[]): NavigationGroup {
  return {
    label,
    items: names.map((name) => ({
      name,
      label: name === 'settings' ? 'Settings' : adminSections.find((section) => section.name === name)?.meta.label
        ?? settingsSections.find(({ id }) => settingsName(id) === name)?.label ?? name,
      to: { name: name === 'settings' ? 'settings-general' : name },
      icon: icons[name],
    })),
  }
}

export const groups = [
  group('Overview', ['home']),
  group('Customers', ['clients', 'resellers', 'accounts', 'orders', 'billing', 'plans']),
  group('Hosting', ['sites', 'files', 'dns', 'databases', 'mail', 'app-store', 'backups']),
  group('Security', ['guard', 'firewall', 'settings-modsecurity', 'settings-ssh', 'two-factor', 'login-logs', 'api-keys']),
  group('Server', ['servers', 'monitoring', 'services', 'traffic', 'settings-php', 'settings-app-runtimes', 'disk-usage', 'jobs']),
  group('System', ['settings', 'updates', 'license', 'audit-log']),
]

export const settingsCommands: Command[] = settingsSections.map(({ label, id }) => ({
  label, to: { name: settingsName(id) }, icon: Settings, keywords: 'settings tools',
}))

export const actions: Command[] = [
  { label: 'New customer', to: { name: 'new-customer' }, icon: Users, action: true },
  { label: 'Create website', to: { name: 'admin-new-website' }, icon: Globe, action: true },
  { label: 'Review hosting orders', to: { name: 'orders' }, icon: ClipboardList, action: true },
  { label: 'Create a hosting plan', to: { name: 'plans', query: { create: '1' } }, icon: Package, action: true },
  { label: 'Create a database', to: { name: 'databases', hash: '#new-database' }, icon: Database, action: true },
  { label: 'Check for panel updates', to: { name: 'updates', hash: '#check-updates' }, icon: ArrowUpCircle, action: true },
  { label: 'Manage quick app settings', to: { name: 'settings-quick-apps' }, icon: Wrench, action: true },
  { label: 'Configure SMTP', to: { name: 'settings-email' }, icon: Settings, action: true },
]
