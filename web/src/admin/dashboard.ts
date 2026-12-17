import type { RouteLocationRaw } from 'vue-router'

import type { GuardFinding } from '../shared/api/guard'
import type { AdminSchema } from './api'

export type Condition = 'very-good' | 'good' | 'medium' | 'critical'
export const conditionLabel: Record<Condition, string> = {
  'very-good': 'Very good', good: 'Good', medium: 'Medium', critical: 'Critical',
}
export const capacityRule = 'Below 40% is Very good, 40–69% is Good, 70–89% is Medium, and 90% or more is Critical.'

export function loadStatus(load?: number, cores = 0) {
  if (load === undefined || cores < 1 || !Number.isFinite(load) || load < 0) return
  const percent = load * 100 / cores
  return { percent, label: percent < 40 ? 'Smooth' : percent < 70 ? 'Normal' : percent < 90 ? 'Busy' : 'Heavy' }
}

export function capacityCondition(used?: number, total?: number): Condition | undefined {
  if (used === undefined || total === undefined || total < 0 || used < 0 || !Number.isFinite(used + total)) return
  const ratio = total > 0 ? used / total : used > 0 ? 1 : 0
  return ratio < 0.4 ? 'very-good' : ratio < 0.7 ? 'good' : ratio < 0.9 ? 'medium' : 'critical'
}

export function securityCondition(findings: Pick<GuardFinding, 'severity' | 'status'>[] | undefined, firewall?: boolean): Condition | undefined {
  if (findings?.some(({ severity, status }) => severity === 'high' || status === 'conflict')) return 'critical'
  if (firewall === false || findings?.some(({ severity }) => severity === 'medium')) return 'medium'
  if (findings && firewall === true) return findings.length ? 'good' : 'very-good'
}

export const securityRule = 'Firewall on with no open findings is Very good. Low findings are Good. Firewall off or medium findings are Medium. High findings or failed quarantine are Critical.'

export type AttentionState = {
  remoteBackup?: boolean
  firewall?: boolean
  firewallPending?: boolean
  orders?: number
  failedJobs?: number
  update?: boolean
  failedUpdate?: boolean
  guard?: number
  guardAccount?: string
  disk?: number
  email?: boolean
  certificates?: number
  certificateDomain?: string
  license?: 'active' | 'grace' | 'restricted'
  services?: number
  recovery?: boolean
  missingRuntimes?: string[]
}

export function dashboardAttention(state: AttentionState) {
  const items: { title: string; help: string; action: string; to: RouteLocationRaw }[] = []
  const add = (title: string, help: string, action: string, destination: string | RouteLocationRaw) =>
    items.push({ title, help, action, to: typeof destination === 'string' ? { name: destination } : destination })
  if (state.remoteBackup === false) add('Backups have no remote destination', 'A server failure could take your websites and local backups with it.', 'Set up backups', { name: 'backups', hash: '#remote-backup-destination' })
  if (state.firewallPending) add('Firewall changes need confirmation', 'The previous rules return automatically if the changes expire.', 'Review firewall', 'firewall')
  else if (state.firewall === false) add('Firewall is off', 'Unwanted connections can reach more services on this server.', 'Turn on firewall', 'firewall')
  if (state.orders) add(`${state.orders} ${state.orders === 1 ? 'order' : 'orders'} waiting for review`, 'Customers are waiting for their hosting to be approved.', 'Review orders', 'orders')
  if (state.update) add('Panel update available', 'Install the latest fixes and improvements.', 'Install update', { name: 'updates', hash: '#install-update' })
  if (state.failedUpdate) add('An update needs attention', 'Check the last attempt before updating again.', 'Review update', 'updates')
  if (state.guard) add(`Guard found ${state.guard} ${state.guard === 1 ? 'threat to review' : 'threats to review'}`, 'Review suspicious files to protect the websites on this server.', 'View findings', { name: 'guard', query: state.guardAccount ? { account: state.guardAccount } : undefined })
  if (state.disk !== undefined && state.disk >= 90) add(`Disk ${Math.floor(state.disk)}% full`, 'Websites, email, and backups may stop saving new data when storage fills up.', 'See disk usage', 'disk-usage')
  if (state.email === false) add('Email sending needs setup', 'Customers may miss sign-in and order emails.', 'Set up email', 'settings-email')
  if (state.failedJobs) add(`${state.failedJobs} ${state.failedJobs === 1 ? 'task failed' : 'tasks failed'}`, 'Review what happened and check whether the task needs to run again.', 'Review tasks', 'jobs')
  if (state.certificates) add(`${state.certificates} website ${state.certificates === 1 ? 'certificate needs renewal' : 'certificates need renewal'}`,
    'Visitors may see a security warning if a certificate expires.', 'Review certificates', { name: 'sites', query: { certificate: state.certificateDomain ?? 'all' } })
  if (state.license === 'grace' || state.license === 'restricted') {
    add(state.license === 'grace' ? 'License renewal needs attention' : 'License is restricted',
      'A current license keeps new hosting and updates available.', 'Review license', 'license')
  }
  if (state.services) add(`${state.services} ${state.services === 1 ? 'service is' : 'services are'} down`, 'Some websites or hosting tools may be unavailable.', 'Review services', 'services')
  if (state.missingRuntimes?.length) add('App runtimes need attention', `Install ${state.missingRuntimes.join(', ')} to make enabled features available to hosting accounts.`, 'Manage app runtimes', 'settings-app-runtimes')
  if (state.recovery) add('Server changes need review', 'A configuration change could not be fully recovered. Check the server details below and review its services.', 'Review services', 'services')
  return items
}

export function adminChecklist(state: { email?: boolean; plan?: boolean; backup?: boolean; firewall?: boolean; scan?: boolean; updates?: boolean; twoFactor?: boolean; runtimes?: boolean }) {
  return [
    { label: 'Set up email sending', done: state.email, to: { name: 'settings-email' } },
    { label: 'Create the first hosting plan', done: state.plan, to: { name: 'plans', query: { create: '1' } } },
    { label: 'Choose a remote backup destination and schedule', done: state.backup, to: { name: 'backups' } },
    { label: 'Turn on the firewall', done: state.firewall, to: { name: 'firewall' } },
    { label: 'Schedule a daily security scan', done: state.scan, to: { name: 'guard' } },
    { label: 'Set up app runtimes', done: state.runtimes, to: { name: 'settings-app-runtimes' } },
    { label: 'Enable automatic updates', done: state.updates, to: { name: 'updates' } },
    { label: 'Admin two-step sign-in', done: state.twoFactor, unavailable: 'Unavailable in this release' },
  ]
}

export type Samples = AdminSchema['DashboardSamples']
export const rootDiskMetric = 'disk.space.root /.percent'
export type ChartUnit = '%' | 'Mbit/s' | 'MB/s' | 'load' | 'findings'

export function chartValue(value: number, unit: ChartUnit) {
  if (unit === 'Mbit/s') return value * 8 / 1_000_000
  if (unit === 'MB/s') return value / 1_000_000
  return value
}

export function metricPoints(samples: Samples, metric: string) {
  return samples.buckets.flatMap(({ at, values }) => Object.hasOwn(values, metric) ? [{ at, value: values[metric] }] : [])
}

export function graphData(samples: Samples, metrics: [string, string][]) {
  const series = metrics.map(([label, key]) => ({ label, latest: samples.latest[key], points: metricPoints(samples, key) }))
  if (!series.some(({ points }) => points.length)) return
  const end = Math.max(Math.floor(samples.end / samples.step) * samples.step, samples.buckets.at(-1)?.at ?? 0)
  return { start: samples.start, end: Math.max(samples.start + samples.step, end), step: samples.step, series }
}

export const adminTasks = [
  { label: 'New customer', to: { name: 'new-customer' }, help: 'Give a registered customer a plan and website.' },
  { label: 'New hosting plan', to: { name: 'plans', query: { create: '1' } }, help: 'Choose limits and a price.' },
  { label: 'Create website', to: { name: 'admin-new-website' }, help: 'Add a site to an existing hosting account.' },
  { label: 'Check for updates', to: { name: 'updates', hash: '#check-updates' }, help: 'Find the latest panel release.' },
  { label: 'Scan for threats', to: { name: 'guard', hash: '#scan-account' }, help: 'Check a hosting account for suspicious files.' },
] as const
