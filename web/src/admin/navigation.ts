import { t, type MessageKey } from '../shared/i18n'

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

function group(label: MessageKey, names: (keyof typeof icons)[]): NavigationGroup {
  return {
    get label() { return t(label) },
    items: names.map((name) => ({
      name,
      get label() {
        return name === 'settings' ? t('settings') : adminSections.find((section) => section.name === name)?.meta.label
          ?? settingsSections.find(({ id }) => settingsName(id) === name)?.label ?? name
      },
      to: { name: name === 'settings' ? 'settings-general' : name },
      icon: icons[name],
    })),
  }
}

export const groups = [
  group('overview', ['home']),
  group('customers', ['clients', 'resellers', 'accounts', 'orders', 'billing', 'plans']),
  group('hosting', ['sites', 'files', 'dns', 'databases', 'mail', 'app-store', 'backups']),
  group('security', ['guard', 'firewall', 'settings-modsecurity', 'settings-ssh', 'two-factor', 'login-logs', 'api-keys']),
  group('server', ['servers', 'monitoring', 'services', 'traffic', 'settings-php', 'settings-app-runtimes', 'disk-usage', 'jobs']),
  group('system', ['settings', 'updates', 'license', 'audit-log']),
]

export const actions: Command[] = [
  { get label() { return t('newCustomer') }, to: { name: 'new-customer' }, icon: Users, action: true },
  { get label() { return t('createWebsite') }, to: { name: 'admin-new-website' }, icon: Globe, action: true },
  { get label() { return t('reviewHostingOrders') }, to: { name: 'orders' }, icon: ClipboardList, action: true },
  { get label() { return t('createAHostingPlan') }, to: { name: 'plans', query: { create: '1' } }, icon: Package, action: true },
  { get label() { return t('createADatabase') }, to: { name: 'databases', hash: '#new-database' }, icon: Database, action: true },
  { get label() { return t('checkForPanelUpdates') }, to: { name: 'updates', hash: '#check-updates' }, icon: ArrowUpCircle, action: true },
  { get label() { return t('manageQuickAppSettings') }, to: { name: 'settings-quick-apps' }, icon: Wrench, action: true },
  { get label() { return t('configureSmtp') }, to: { name: 'settings-email', hash: '#smtp-relay-host' }, icon: Settings, action: true },
]
