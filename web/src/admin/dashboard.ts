import { formatNumber } from '../shared/format'
import { t } from '../shared/i18n'

import type { RouteLocationRaw } from 'vue-router'

import type { GuardFinding } from '../shared/api/guard'
import type { AdminSchema } from './api'

export type Condition = 'very-good' | 'good' | 'medium' | 'critical'
export const conditionLabel: Record<Condition, string> = {
  get 'very-good'() { return t('veryGood') }, get good() { return t('good') }, get medium() { return t('medium2') }, get critical() { return t('critical') },
}
export const capacityRule = () => t('below40IsVeryGood4069IsGood')

export function loadStatus(load?: number, cores = 0) {
  if (load === undefined || cores < 1 || !Number.isFinite(load) || load < 0) return
  const percent = load * 100 / cores
  return { percent, label: percent < 40 ? t('smooth') : percent < 70 ? t('normal') : percent < 90 ? t('busy') : t('heavy') }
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

export const securityRule = () => t('firewallOnWithNoOpenFindingsIsVeryGood')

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
  if (state.remoteBackup === false) add(t('backupsHaveNoRemoteDestination'), t('aServerFailureCouldTakeYourWebsitesAndLocal'), t('setUpBackups'), { name: 'backups', hash: '#remote-backup-destination' })
  if (state.firewallPending) add(t('firewallChangesNeedConfirmation'), t('thePreviousRulesReturnAutomaticallyIfTheChangesExpire'), t('reviewFirewall'), 'firewall')
  else if (state.firewall === false) add(t('firewallIsOff'), t('unwantedConnectionsCanReachMoreServicesOnThisServer'), t('turnOnFirewall'), 'firewall')
  if (state.orders) add(t('ordersWaitingForReview', { count: formatNumber(state.orders) }, state.orders), t('customersAreWaitingForTheirHostingToBeApproved'), t('reviewOrders'), 'orders')
  if (state.update) add(t('panelUpdateAvailable'), t('installTheLatestFixesAndImprovements'), t('installUpdate'), { name: 'updates', hash: '#install-update' })
  if (state.failedUpdate) add(t('anUpdateNeedsAttention'), t('checkTheLastAttemptBeforeUpdatingAgain'), t('reviewUpdate'), 'updates')
  if (state.guard) add(t('guardThreatsToReview', { count: formatNumber(state.guard) }, state.guard), t('reviewSuspiciousFilesToProtectTheWebsitesOnThis'), t('viewFindings'), { name: 'guard', query: state.guardAccount ? { account: state.guardAccount } : undefined })
  if (state.disk !== undefined && state.disk >= 90) add(t('diskPercentFull', { percent: formatNumber(Math.floor(state.disk)) }), t('websitesEmailAndBackupsMayStopSavingNewData'), t('seeDiskUsage'), 'disk-usage')
  if (state.email === false) add(t('emailSendingNeedsSetup'), t('customersMayMissSignInAndOrderEmails'), t('setUpEmail'), 'settings-email')
  if (state.failedJobs) add(t('failedTaskCount', { count: formatNumber(state.failedJobs) }, state.failedJobs), t('reviewWhatHappenedAndCheckWhetherTheTaskNeeds'), t('reviewTasks'), 'jobs')
  if (state.certificates) add(t('certificateRenewalCount', { count: formatNumber(state.certificates) }, state.certificates),
    t('visitorsMaySeeASecurityWarningIfACertificate'), t('reviewCertificates'), { name: 'sites', query: { certificate: state.certificateDomain ?? 'all' } })
  if (state.license === 'grace' || state.license === 'restricted') {
    add(state.license === 'grace' ? t('licenseRenewalNeedsAttention') : t('licenseIsRestricted'),
      t('aCurrentLicenseKeepsNewHostingAndUpdatesAvailable'), t('reviewLicense'), 'license')
  }
  if (state.services) add(t('unavailableServiceCount', { count: formatNumber(state.services) }, state.services), t('someWebsitesOrHostingToolsMayBeUnavailable'), t('reviewServices'), 'services')
  if (state.missingRuntimes?.length) add(t('appRuntimesNeedAttention'), t('installValueToMakeEnabledFeaturesAvailableToHosting', { value: state.missingRuntimes.join(', ') }), t('manageAppRuntimes'), 'settings-app-runtimes')
  if (state.recovery) add(t('serverChangesNeedReview'), t('aConfigurationChangeCouldNotBeFullyRecoveredCheck'), t('reviewServices'), 'services')
  return items
}

export function adminChecklist(state: { email?: boolean; plan?: boolean; backup?: boolean; firewall?: boolean; scan?: boolean; updates?: boolean; twoFactor?: boolean; runtimes?: boolean }) {
  return [
    { get label() { return t('setUpEmailSending') }, done: state.email, to: { name: 'settings-email' } },
    { get label() { return t('createTheFirstHostingPlan') }, done: state.plan, to: { name: 'plans', query: { create: '1' } } },
    { get label() { return t('chooseARemoteBackupDestinationAndSchedule') }, done: state.backup, to: { name: 'backups' } },
    { get label() { return t('turnOnTheFirewall') }, done: state.firewall, to: { name: 'firewall' } },
    { get label() { return t('scheduleADailySecurityScan') }, done: state.scan, to: { name: 'guard' } },
    { get label() { return t('setUpAppRuntimes') }, done: state.runtimes, to: { name: 'settings-app-runtimes' } },
    { get label() { return t('enableAutomaticUpdates') }, done: state.updates, to: { name: 'updates' } },
    { get label() { return t('adminTwoStepSignIn') }, done: state.twoFactor, to: { name: 'two-factor' } },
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
  { get label() { return t('newCustomer') }, to: { name: 'new-customer' }, get help() { return t('giveARegisteredCustomerAPlanAndWebsite') } },
  { get label() { return t('newHostingPlan') }, to: { name: 'plans', query: { create: '1' } }, get help() { return t('chooseLimitsAndAPrice') } },
  { get label() { return t('createWebsite') }, to: { name: 'admin-new-website' }, get help() { return t('addASiteToAnExistingHostingAccount') } },
  { get label() { return t('checkForUpdates') }, to: { name: 'updates', hash: '#check-updates' }, get help() { return t('findTheLatestPanelRelease') } },
  { get label() { return t('scanForThreats') }, to: { name: 'guard', hash: '#scan-account' }, get help() { return t('checkAHostingAccountForSuspiciousFiles') } },
] as const
