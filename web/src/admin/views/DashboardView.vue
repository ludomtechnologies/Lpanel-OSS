<script setup lang="ts">
import { formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'

import { Activity, ArrowUpRight, Archive, BadgeCheck, CircleAlert, CircleCheck, CircleHelp, ClipboardList, Database, Globe, HardDrive, KeyRound, Mail, RefreshCw, Server, Shield, ShieldCheck, Smile, TriangleAlert, Users } from '@lucide/vue'
import { computed, watch } from 'vue'

import { useGuardApi, type GuardFinding } from '../../shared/api/guard'
import GettingStarted from '../../shared/components/GettingStarted.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import { formatMetric } from '../../shared/monitoring'
import { formatDate, panelDate } from '../../shared/resource'
import { useSessionStore } from '../../shared/session'
import { useAdminApi, type AdminSchema } from '../api'
import { useAttention } from '../attention'
import DashboardSparkline from '../components/DashboardSparkline.vue'
import DashboardTrend from '../components/DashboardTrend.vue'
import { adminChecklist, adminTasks, capacityCondition, capacityRule, conditionLabel, dashboardAttention, rootDiskMetric, securityCondition, securityRule } from '../dashboard'
import { useDashboardMonitoring } from '../dashboard-monitoring'
import { licenseStateLabel, useLicense } from '../license'
import { useResource } from '../resource'

const api = useAdminApi()
const guardApi = useGuardApi()
const session = useSessionStore()
const license = useLicense()
const attention = useAttention()
const { server, period, trafficDevice, diskDevice, graphs, serverOptions, load, values, trends,
  live, age, stale, pending, liveError, chartError, refresh } = useDashboardMonitoring()
const accounts = useResource(api.accounts, () => t('couldNotLoadAccountTotals'))
const plans = useResource(api.plans, () => t('couldNotLoadHostingPlans'))
const sites = useResource(api.sites, () => t('couldNotLoadWebsiteTotals'))
const databases = useResource(api.databases, () => t('couldNotLoadDatabaseTotals'))
const mail = useResource(api.mail, () => t('couldNotLoadMailboxes'))
const ftp = useResource(api.ftpSettings, () => t('couldNotLoadFileTransferSettings'))
const firewall = useResource(api.firewall, () => t('couldNotLoadTheFirewallStatus'))
const target = useResource(api.backupTarget, () => t('couldNotLoadTheRemoteBackupDestination'))
const backups = useResource(api.backupSchedules, () => t('couldNotLoadBackupSchedules'))
const relay = useResource(api.mailRelay, () => t('couldNotLoadOutboundMailSettings'))
const settings = useResource(api.settings, () => t('couldNotLoadServerSetupSettings'))
const guard = useResource(guardApi.policy, () => t('couldNotLoadTheScanPolicy'))
const system = useResource(api.system, () => t('couldNotLoadSystemInformation'))
const runtimes = useResource(api.runtimeStatus, () => t('couldNotLoadAppRuntimeStatus'))
const missingRuntimes = computed(() => {
  const state = runtimes.data.value
  if (!state) return []
  return [
    ...(state.node_enabled && !state.inventory.runtimes.some(({ kind }) => kind === 'node') ? ['Node.js'] : []),
    ...(state.python_enabled && !state.inventory.runtimes.some(({ kind }) => kind === 'python') ? ['Python'] : []),
    ...(state.redis_enabled && !state.inventory.redis_available ? ['Redis'] : []),
  ]
})
const services = useResource(async (signal) => (await api.managedServices(signal)).services, () => t('couldNotLoadServiceStatus'))
const activity = useResource(async (signal) => (await api.auditLog(undefined, signal)).items.slice(0, 5), () => t('couldNotLoadRecentActivity'))

const clients = useResource(async (signal) => {
  const rows: AdminSchema['ClientView'][] = []
  let cursor: string | undefined
  do {
    const page = await api.clients(cursor, signal)
    rows.push(...page.items.filter(({ role }) => role === 'client'))
    cursor = page.next_before_id ?? undefined
  } while (cursor)
  return rows
}, () => t('couldNotLoadCustomerTotals'))

const findings = useResource(async (signal) => {
  const open: { finding: GuardFinding; account: string }[] = []
  async function readAccount(account: string) {
    let before: string | undefined
    do {
      const page = await guardApi.findings(account, before, signal)
      open.push(...page.items.filter(({ status }) => status === 'detected' || status === 'conflict').map((finding) => ({ finding, account })))
      before = page.next_before ?? undefined
    } while (before)
  }
  let after: string | undefined
  do {
    const page = await guardApi.accounts(after, signal)
    for (let i = 0; i < page.items.length; i += 4) {
      await Promise.all(page.items.slice(i, i + 4).map(({ id }) => readAccount(id)))
    }
    after = page.next_after ?? undefined
  } while (after)
  return open
}, () => t('couldNotCheckGuardFindings'))
watch(findings.data, (items) => { if (items) attention.guardFindings.value = items.length > 0 })

const accountPlans = computed(() => accounts.data.value && plans.data.value
  ? accounts.data.value.map(({ plan_id }) => plans.data.value?.plans.find(({ id }) => String(id) === String(plan_id))) : null)
function totalCapacity(limit: 'max_sites' | 'max_databases' | 'mail_quota_mb') {
  if (!accountPlans.value?.every((item) => item)) return
  return accountPlans.value.reduce((total, plan) => total + (limit === 'mail_quota_mb'
    ? plan?.mail_quota_mb ?? Math.min(1024, plan?.disk_mb ?? 1024) : plan?.[limit] ?? 0), 0)
}
const mailboxRows = computed(() => mail.data.value?.domains.flatMap(({ mailboxes }) => mailboxes))
const counterTiles = computed(() => {
  const customers = clients.data.value
  const disabled = customers?.filter(({ status }) => status !== 'active').length
  const accountRows = accounts.data.value
  const inactive = accountRows?.filter(({ status }) => status !== 'active').length
  const ftpStatus = ftp.data.value
  const orders = attention.counts.data.value
  const state = license.data.value?.state
  const siteCount = sites.data.value?.length
  const dbCount = databases.data.value?.length
  const boxCount = mailboxRows.value?.length
  const mailboxCapacity = mailboxRows.value?.reduce((total, row) => total + row.quota_mb, 0)
  return [
    { label: t('users'), value: customers?.length, detail: disabled !== undefined ? t('disabledDisabled', { disabled }) : t('clientSignIns'),
      condition: capacityCondition(disabled, customers?.length), rule: t('shareOfCustomerSignInsDisabledCapacityrule', { capacityRule: capacityRule() }), icon: Users, to: 'clients' },
    { label: t('accounts'), value: accountRows?.length, detail: inactive !== undefined ? t('inactiveInactive', { inactive }) : t('hostingAccounts'),
      condition: capacityCondition(inactive, accountRows?.length), rule: t('shareOfHostingAccountsSuspendedOrBeingRemovedCapacityrule', { capacityRule: capacityRule() }), icon: Server, to: 'accounts' },
    { label: t('sites'), value: siteCount, detail: totalCapacity('max_sites') === undefined ? t('planLimitsUnavailable') : t('valuePlanSlots', { value: totalCapacity('max_sites') }),
      condition: capacityCondition(siteCount, totalCapacity('max_sites')), rule: t('websiteCountDividedByHostingPlanSlotsCapacityrule', { capacityRule: capacityRule() }), icon: Globe, to: 'sites' },
    { label: t('databases'), value: dbCount, detail: totalCapacity('max_databases') === undefined ? t('planLimitsUnavailable') : t('valuePlanSlots', { value: totalCapacity('max_databases') }),
      condition: capacityCondition(dbCount, totalCapacity('max_databases')), rule: t('databaseCountDividedByHostingPlanSlotsCapacityrule', { capacityRule: capacityRule() }), icon: Database, to: 'databases' },
    { label: t('ftpAccounts'), value: ftpStatus?.login_count, detail: ftpStatus ? (ftpStatus.enabled ? t('fileTransferOn') : t('fileTransferOff')) : t('countUnavailable'),
      condition: capacityCondition(ftpStatus?.login_count ?? undefined, ftpStatus?.login_limit ?? undefined),
      rule: t('registeredFtpLoginsDividedByTheServerLimitCapacityrule', { capacityRule: capacityRule() }), icon: Archive, to: 'settings-ftp' },
    { label: t('mailboxes'), value: boxCount, detail: mailboxCapacity === undefined ? t('countUnavailable') : t('mailboxcapacityMibAllocated', { mailboxCapacity }),
      condition: capacityCondition(mailboxCapacity, totalCapacity('mail_quota_mb')),
      rule: t('storageSetAsideForMailboxesDividedByTheTotal', { capacityRule: capacityRule() }), icon: Mail, to: 'mail' },
    { label: t('orders'), value: orders?.orders, detail: orders ? t('pendingOrdersWaitingForReview', { pending_orders: orders.pending_orders }) : t('countUnavailable'),
      condition: orders ? capacityCondition(orders.pending_orders, orders.orders) : undefined,
      rule: t('shareOfAllOrdersWaitingForReviewCapacityrule', { capacityRule: capacityRule() }), icon: ClipboardList, to: 'orders' },
    { label: t('license'), value: state ? Number(state !== 'restricted') : undefined, detail: state ? licenseStateLabel[state] : t('statusUnavailable'),
      condition: state ? ({ active: 'very-good', grace: 'medium', restricted: 'critical' } as const)[state] : undefined,
      rule: t('oneUsableLicenseWhileActiveVeryGoodOrIn'), icon: KeyRound, to: 'license' },
  ]
})

const emailConfigured = computed(() => relay.data.value?.enabled ? true : settings.data.value ? Boolean(settings.data.value.smtp_sender) : undefined)
const remoteBackup = computed(() => target.pending.value || target.error.value ? undefined : target.data.value !== null)
const diskPercent = computed(() => {
  if (server.value === 'panel' && values.value[rootDiskMetric] !== undefined) return values.value[rootDiskMetric]
  const disk = system.data.value?.disk
  return disk && disk.total_bytes > 0 ? 100 * (disk.total_bytes - disk.available_bytes) / disk.total_bytes : undefined
})
const scheduledBackups = computed(() => backups.data.value?.filter(({ frequency }) => frequency === 'daily' || frequency === 'weekly').length)
const serviceRows = computed(() => services.data.value)
const servicesDown = computed(() => serviceRows.value?.filter(({ critical, status }) =>
  status === 'failed' || (critical && status === 'inactive'),
).length)
const failedUpdate = computed(() => {
  const update = attention.updates.data.value
  const failures = ['failed', 'rolled_back', 'rollback_failed', 'needs_attention']
  return failures.includes(update?.manual_status?.state ?? '') || failures.includes(update?.status?.state ?? '')
})
const statusTiles = computed(() => {
  const open = findings.data.value?.map(({ finding }) => finding)
  const policy = firewall.data.value
  const update = attention.updates.data.value
  const active = serviceRows.value?.filter(({ status }) => status === 'active').length
  const total = serviceRows.value?.length
  const scheduled = scheduledBackups.value
  const remote = remoteBackup.value
  const currentRelease = update?.status?.state === 'up_to_date' || update?.status?.state === 'updated'
  return [
    { label: t('services'), detail: total ? t('activeOfTotalRunning', { active, total }) : t('statusUnavailable'),
      condition: servicesDown.value ? 'critical' : !total ? undefined : active === total ? 'very-good'
        : serviceRows.value?.some(({ status }) => !status) ? 'medium' : 'good',
      rule: t('allServicesRunningIsVeryGoodOptionalServicesStopped'), icon: Activity, to: 'services' },
    { label: t('ludomPanelGuard'), value: open?.length, detail: open ? (open.length === 1 ? t('openFinding') : t('openFindings')) : t('findingsUnavailable'),
      condition: securityCondition(open, policy?.policy.enabled), rule: securityRule(), icon: ShieldCheck, to: 'guard' },
    { label: t('firewall'), detail: policy ? policy.pending ? t('confirmationNeeded') : policy.policy.enabled ? t('on') : t('off') : t('statusUnavailable'),
      condition: policy?.pending ? 'medium' : policy?.policy.enabled === true ? 'very-good' : policy ? 'critical' : undefined,
      rule: t('onIsVeryGoodChangesAwaitingConfirmationAreMedium'), icon: Shield, to: 'firewall' },
    { label: t('backups'), detail: scheduled ? t('backupScheduleCount', {
      count: formatNumber(scheduled),
      destination: t(remote ? 'backupDestinationRemote' : remote === false ? 'backupDestinationLocal' : 'backupDestinationUnknown'),
    }, scheduled)
        : scheduled === 0 ? t('noSchedules') : t('schedulesUnavailable'),
      condition: scheduled === undefined || remote === undefined ? undefined : scheduled ? remote ? 'very-good' : 'good' : remote ? 'medium' : 'critical',
      rule: t('scheduledBackupsWithARemoteDestinationAreVeryGood'), icon: HardDrive, to: 'backups' },
    { label: t('updates'), detail: failedUpdate.value ? t('lastAttemptNeedsReview') : attention.updateAvailable.value ? t('updateAvailable')
        : currentRelease ? t('upToDate') : update?.updater_running ? t('updateRunning') : t('checkUpdateStatus'),
      condition: failedUpdate.value ? 'critical' : attention.updateAvailable.value ? 'medium'
        : currentRelease ? update?.status?.auto_update ? 'very-good' : 'good'
          : update?.updater_running ? 'good' : undefined,
      rule: t('upToDateWithAutomaticUpdatesIsVeryGood'), icon: RefreshCw, to: 'updates' },
  ] as const
})
const stateIcon = { 'very-good': BadgeCheck, good: CircleCheck, medium: TriangleAlert, critical: CircleAlert } as const

const expiring = computed(() => sites.data.value?.filter(({ certificate }) =>
  certificate?.expires_at && panelDate(certificate.expires_at).getTime() <= Date.now() + 14 * 86_400_000,
))
const checklist = computed(() => adminChecklist({
  twoFactor: session.user?.two_factor_enabled,
  runtimes: runtimes.data.value ? !missingRuntimes.value.length && (runtimes.data.value.node_enabled || runtimes.data.value.python_enabled || runtimes.data.value.redis_enabled) : undefined,
  email: emailConfigured.value,
  plan: plans.data.value ? plans.data.value.plans.length > 0 : undefined,
  backup: remoteBackup.value === undefined || !backups.data.value ? undefined
    : remoteBackup.value && Boolean(scheduledBackups.value),
  firewall: firewall.data.value?.policy.enabled,
  scan: guard.data.value?.scheduled,
  updates: attention.updates.data.value?.status?.auto_update,
}))
const alerts = computed(() => dashboardAttention({
  remoteBackup: remoteBackup.value, email: emailConfigured.value,
  firewall: firewall.data.value?.policy.enabled, firewallPending: Boolean(firewall.data.value?.pending),
  disk: diskPercent.value, orders: attention.pending.value, failedJobs: attention.failed.value,
  update: attention.updateAvailable.value,
  failedUpdate: failedUpdate.value,
  guard: findings.data.value?.length, guardAccount: findings.data.value?.[0]?.account,
  certificates: expiring.value?.length, certificateDomain: expiring.value?.length === 1 ? expiring.value[0].domain : undefined,
  missingRuntimes: missingRuntimes.value,
  license: license.data.value?.state, services: servicesDown.value,
  recovery: Boolean(system.data.value?.health?.recovery_errors.length),
}))
const checks = [target, firewall, attention.counts, attention.updates, findings, system, relay, settings, sites, license, services]
const checksFailed = computed(() => checks.some(({ error }) => error.value))
const checking = computed(() => checks.some(({ pending }) => pending.value))
const memory = computed(() => {
  const used = values.value['memory.used']
  const total = values.value['memory.total']
  return used !== undefined && total !== undefined ? t('memoryUsedOfTotal', { used: formatMetric('memory.used', used), total: formatMetric('memory.total', total) }) : t('waitingForAReading')
})
const percent = (value?: number) => value === undefined ? '—' : formatNumber(value / 100, { style: 'percent', minimumFractionDigits: 1, maximumFractionDigits: 1 })
const systemTiles = computed(() => [
  { id: 'load', label: t('load'), reading: load.value ? `${load.value.label} · ${percent(load.value.percent)}` : '—',
    detail: t('oneMinuteLoadPerCpuCore'), description: t('cpuLoadOverTheLast15Minutes'),
    rule: t('below40IsSmooth40ToBelow70Is') },
  { id: 'cpu', label: 'CPU', reading: percent(values.value['cpu.total']),
    detail: t('processorTimeInUse'), description: t('cpuUtilizationOverTheLast15Minutes') },
  { id: 'memory', label: t('memoryRam'), reading: percent(values.value['memory.percent']),
    detail: memory.value, description: t('memoryUtilizationOverTheLast15Minutes') },
  { id: 'disk', label: t('disk'), reading: percent(values.value[rootDiskMetric]),
    detail: trends.value?.showDiskIo ? t('rootFilesystemUsedChartShowsDiskIO') : t('rootFilesystemUsed'),
    description: trends.value?.showDiskIo ? t('diskReadAndWriteThroughputOverTheLast15') : t('rootFilesystemUsedPercentageOverTheLast15Minutes') },
] as const)
const loadAverages = computed(() => ['load.1m', 'load.5m', 'load.15m'].map((key) => values.value[key] === undefined ? '—' : formatNumber(values.value[key], { minimumFractionDigits: 2, maximumFractionDigits: 2 })).join(' / '))
const sampleAge = computed(() => age.value === undefined ? '' : age.value < 120 ? `${age.value} s` : `${Math.floor(age.value / 60)} min`)
function uptime(seconds?: number | null) {
  if (seconds == null) return t('unavailable')
  const days = Math.floor(seconds / 86_400)
  const hours = Math.floor(seconds / 3600) % 24
  const minutes = Math.floor(seconds / 60) % 60
  return `${days ? `${days}d ` : ''}${hours}h ${minutes}m`
}
const serviceLabel = (status: string | null) => {
  if (status === 'active') return t('running')
  if (status === 'inactive') return t('stopped')
  if (status === 'failed') return t('failed')
  return status ?? t('unavailable')
}
const activityName = (action: string) => ({
  'site.create': t('websiteCreated'), 'ssl.issue': t('securityCertificateRequested'), 'order.approve': t('hostingOrderApproved'),
  'account.create': t('hostingAccountCreated'), 'update.apply': t('panelUpdateStarted'),
}[action] ?? t('panelActivity'))
</script>

<template>
  <section class="owner-dashboard easy-touch">
    <PageHeader :title="t('dashboard')" />
    <section v-for="row in [
      { label: t('hostingOverview'), tiles: counterTiles, counts: true },
      { label: t('operationalStatus'), tiles: statusTiles, counts: false },
    ]" :key="row.label" :class="['dashboard-tiles', { 'dashboard-counts': row.counts }]" :aria-label="row.label">
      <article v-for="tile in row.tiles" :key="tile.label" class="card dashboard-tile">
        <RouterLink :to="{ name: tile.to }" class="tile-title">
          <component :is="tile.icon" :size="17" aria-hidden="true" />{{ tile.label }}
        </RouterLink>
        <div class="tile-reading">
          <strong v-if="row.counts || 'value' in tile">{{ 'value' in tile ? tile.value ?? '—' : '—' }}</strong>
          <small>{{ tile.detail }}</small>
        </div>
        <details class="tile-rule">
          <summary :title="tile.rule" :class="['tile-condition', tile.condition]">
            <component :is="tile.condition ? stateIcon[tile.condition] : CircleHelp" :size="15" aria-hidden="true" />
            {{ tile.condition ? conditionLabel[tile.condition] : t('unknown') }}
            <span class="sr-only"> {{ t('labelRatingRule', { label: tile.label }) }}</span>
          </summary>
          <small>{{ tile.rule }}</small>
        </details>
      </article>
    </section>

    <div class="dashboard-columns" :aria-label="t('systemInformationAndResourceHistory')">
      <div class="dashboard-left">
        <section :class="['card', 'dashboard-section', { 'dashboard-attention': alerts.length }]" aria-labelledby="dashboard-attention">
          <h2 id="dashboard-attention">{{ t('needsAttention') }}</h2>
          <ul v-if="alerts.length" class="owner-alerts">
            <li v-for="item in alerts" :key="item.title">
              <CircleAlert :size="18" aria-hidden="true" />
              <div><strong>{{ item.title }}</strong><p>{{ item.help }}</p></div>
              <RouterLink class="button-link" :to="item.to">{{ item.action }}</RouterLink>
            </li>
          </ul>
          <p v-if="checksFailed" class="dashboard-meta">{{ t('someChecksCouldNotBeCompleted') }}</p>
          <p v-else-if="checking && !alerts.length" class="dashboard-meta">{{ t('checkingForAlerts') }}</p>
          <div v-else-if="!alerts.length" class="attention-empty">
            <Smile :size="24" aria-hidden="true" />
            <div><strong>{{ t('noAlerts') }}</strong><p>{{ t('everythingIsRunningSmoothly') }}</p></div>
          </div>
        </section>

        <section class="card dashboard-section" aria-labelledby="dashboard-system">
          <div class="section-heading">
            <h2 id="dashboard-system">{{ t('systemInformation') }}</h2>
            <label v-if="serverOptions.length > 1" class="field dashboard-select">{{ t('server') }}
              <select v-model="server"><option v-for="item in serverOptions" :key="item.key" :value="item.key">{{ item.label }}</option></select>
            </label>
          </div>
          <div class="dashboard-readings">
            <DashboardSparkline v-for="tile in systemTiles" :key="tile.id" :label="tile.label" :reading="tile.reading"
              :detail="tile.detail" :description="tile.description" :title="'rule' in tile ? tile.rule : undefined" :points="trends?.[tile.id]"
            :start="trends?.start" :step="trends?.step" :rate="tile.id === 'disk' && trends?.showDiskIo" />
          </div>
          <div class="sample-status">
            <span v-if="stale" class="sample-badge stale" role="status"><TriangleAlert :size="14" aria-hidden="true" /> {{ t('staleReadings') }}</span>
            <span v-else-if="sampleAge" class="sample-badge live"><span aria-hidden="true" />{{ t('live') }}</span>
            <span v-if="sampleAge">{{ t('updatedSampleageAgo', { sampleAge }) }}</span>
            <span v-else>{{ stale ? t('noSampleReceivedInTheLast60S') : t('waitingForTheFirstSample') }}</span>
          </div>
          <p v-if="liveError && period !== 'live'" class="dashboard-meta">{{ liveError }}</p>
          <p v-if="values['load.1m'] !== undefined" class="dashboard-meta">{{ t('loadAveragesLoadaverages1515Min', { loadAverages }) }}</p>
          <div class="dashboard-links">
            <RouterLink :to="{ name: 'monitoring' }">{{ t('openMonitoring') }}</RouterLink>
            <RouterLink :to="{ name: 'disk-usage' }">{{ t('panelDiskUsage') }}</RouterLink>
          </div>
          <h3 class="dashboard-details-title">{{ t('panelServerDetails') }}</h3>
          <ResourceState :pending="system.pending.value" :error="system.error.value" @retry="system.refresh">
            <template v-if="system.data.value">
              <dl class="system-details admin-details">
                <dt>{{ t('distribution') }}</dt><dd>{{ system.data.value.distro ?? t('unavailable') }}</dd>
                <dt>{{ t('kernel') }}</dt><dd>{{ system.data.value.kernel ?? t('unavailable') }}</dd>
                <dt>{{ t('panelVersion') }}</dt><dd>{{ system.data.value.version ?? t('unavailable') }}</dd>
                <dt>{{ t('uptime') }}</dt><dd>{{ uptime(system.data.value.uptime_seconds) }}</dd>
                <dt>{{ t('phpVersions') }}</dt><dd>{{ system.data.value.php_versions?.join(', ') || t('unavailable') }}</dd>
              </dl>
              <p v-for="issue in system.data.value.health?.recovery_errors" :key="issue.service + issue.message" class="error">{{ issue.service }} · {{ issue.message }}</p>
            </template>
          </ResourceState>
        </section>
      </div>

      <section class="card dashboard-section dashboard-history" aria-labelledby="dashboard-history">
        <div class="section-heading">
          <h2 id="dashboard-history">{{ t('resourceHistory') }}</h2>
          <label class="field dashboard-select">{{ t('timeRange') }}
            <select v-model="period"><option value="live">{{ t('live15Minutes') }}</option><option value="1h">{{ t('lastHour') }}</option><option value="24h">{{ t('last24Hours') }}</option><option value="7d">{{ t('last7Days') }}</option></select>
          </label>
        </div>
        <ResourceState v-if="!graphs && (pending || chartError)" :pending="pending" :error="chartError" @retry="refresh" />
        <template v-else>
          <p v-if="chartError" class="dashboard-meta" role="status">{{ chartError }} <button type="button" @click="refresh">{{ t('retry') }}</button></p>
          <div class="resource-charts">
            <section v-for="chart in [
              { id: 'cpu', name: 'CPU', unit: '%' },
              { id: 'memory', name: t('memory'), unit: '%' },
              { id: 'traffic', name: t('traffic'), unit: 'Mbit/s' },
              { id: 'disk', name: t('diskIO'), unit: 'MB/s' },
            ] as const" :key="chart.id" :aria-label="chart.name">
              <div class="chart-heading">
                <h3>{{ chart.name }}</h3>
                <label v-if="chart.id === 'traffic' && (live?.interfaces.length ?? 0) > 1" class="field dashboard-select">{{ t('networkConnection') }}
                  <select :value="live?.network" @change="trafficDevice = ($event.target as HTMLSelectElement).value">
                    <option v-for="item in live?.interfaces" :key="item">{{ item }}</option>
                  </select>
                </label>
                <label v-if="chart.id === 'disk' && (live?.disks.length ?? 0) > 1" class="field dashboard-select">{{ t('disk') }}
                  <select :value="live?.disk" @change="diskDevice = ($event.target as HTMLSelectElement).value">
                    <option v-for="item in live?.disks" :key="item">{{ item }}</option>
                  </select>
                </label>
              </div>
              <DashboardTrend :key="[server, period, chart.id === 'traffic' ? live?.network : chart.id === 'disk' ? live?.disk : ''].join('|')"
                :title="chart.name" :unit="chart.unit" :data="graphs?.[chart.id]" />
            </section>
          </div>
        </template>
      </section>
    </div>

    <GettingStarted :title="t('serverSetupChecklist')" :storage-key="`lpanel:admin-setup:${session.user?.id}`" :items="checklist" />
    <section class="easy-tasks" aria-labelledby="admin-actions">
      <h2 id="admin-actions">{{ t('quickActions') }}</h2>
      <nav class="easy-task-grid" aria-labelledby="admin-actions">
        <RouterLink v-for="task in adminTasks" :key="task.label" class="card easy-task admin-task" :to="task.to">
          <span><strong>{{ task.label }}</strong><small>{{ task.help }}</small></span><ArrowUpRight :size="16" aria-hidden="true" />
        </RouterLink>
      </nav>
    </section>

    <div class="dashboard-columns dashboard-bottom" :aria-label="t('serviceStatusAndRecentActivity')">
      <section class="card dashboard-section" aria-labelledby="dashboard-services">
        <div class="section-heading">
          <h2 id="dashboard-services">{{ t('serviceStatus') }}</h2>
          <RouterLink :to="{ name: 'services' }">{{ t('manageServices') }}</RouterLink>
        </div>
        <ResourceState :pending="services.pending.value" :error="services.error.value" @retry="services.refresh">
          <ul v-if="serviceRows?.length" class="service-grid">
            <li v-for="service in serviceRows" :key="service.service" class="service-chip">
              <strong>{{ service.service }}</strong>
              <StatusPill :tone="service.status === 'active' ? 'success' : service.status === 'failed' ? 'danger' : undefined">
                {{ serviceLabel(service.status) }}
              </StatusPill>
            </li>
          </ul>
          <p v-else>{{ t('noServiceReadingsAvailable') }}</p>
        </ResourceState>
      </section>
      <section class="card dashboard-section" aria-labelledby="dashboard-recent">
        <div class="section-heading">
          <h2 id="dashboard-recent">{{ t('recentActivity') }}</h2>
          <RouterLink :to="{ name: 'audit-log' }">{{ t('viewAllActivity') }}</RouterLink>
        </div>
        <ResourceState :pending="activity.pending.value" :error="activity.error.value" @retry="activity.refresh">
          <ul v-if="activity.data.value?.length" class="activity-list">
            <li v-for="entry in activity.data.value" :key="entry.id" :title="entry.action">
              <span class="activity-icon"><Activity :size="16" aria-hidden="true" /></span>
              <div class="activity-entry">
                <div><strong>{{ activityName(entry.action) }}</strong><small v-if="entry.target" class="activity-target">{{ entry.target }}</small></div>
                <time :datetime="entry.created_at">{{ formatDate(entry.created_at) }}</time>
              </div>
            </li>
          </ul>
          <p v-else>{{ t('noActivityToShow') }}</p>
        </ResourceState>
      </section>
    </div>
  </section>
</template>

<style scoped>
.owner-dashboard {
  --space-1: 4px;
  --space-2: 8px;
  --space-3: 12px;
  --space-4: 16px;
  display: grid;
  gap: var(--space-4);
}
.owner-dashboard :deep(.page-header) { margin-bottom: 0; }
.dashboard-section { padding: var(--space-4); min-width: 0; }
.dashboard-section h2, .easy-tasks h2 { font-size: 1.18rem; }
.dashboard-section .section-heading { margin-bottom: var(--space-4); }
.dashboard-columns { display: grid; grid-template-columns: minmax(0, .9fr) minmax(0, 1.1fr); gap: var(--space-4); }
.dashboard-left { display: grid; grid-template-rows: auto 1fr; gap: var(--space-4); min-width: 0; }
.dashboard-bottom { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.dashboard-readings { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--space-2); margin-block: var(--space-2); }
.dashboard-meta { color: var(--muted); font-size: var(--text-sm); margin-bottom: 0; }
.dashboard-links { display: flex; gap: var(--space-2) var(--space-4); flex-wrap: wrap; margin-block-start: var(--space-2); }
.dashboard-details-title { margin-block-start: var(--space-4); }
.system-details { margin-block: var(--space-2) 0; }
.sample-status { display: flex; flex-wrap: wrap; gap: var(--space-2); align-items: center; margin-block-start: var(--space-2); color: var(--muted); font-size: var(--text-xs); font-variant-numeric: tabular-nums; }
.sample-badge { display: inline-flex; gap: var(--space-1); align-items: center; padding: var(--space-1) var(--space-2); border-radius: var(--radius-control); font-weight: 650; }
.sample-badge.live { background: var(--success-bg); color: var(--success-text); }
.sample-badge.live span { width: .45rem; height: .45rem; background: currentColor; border-radius: var(--radius-circle); }
.sample-badge.stale { background: var(--warning-bg); color: var(--warning-text); }
.dashboard-select { margin: 0; font-size: var(--text-sm); max-width: 100%; }
.dashboard-select select { min-height: 2rem; max-inline-size: 100%; }
.dashboard-history { display: flex; flex-direction: column; }
.resource-charts { display: grid; flex: 1; grid-template-columns: minmax(0, 1fr); grid-auto-rows: 1fr; gap: var(--space-4); }
.resource-charts > section { display: flex; flex-direction: column; min-width: 0; border-top: 1px solid var(--border); padding-block-start: var(--space-2); }
.resource-charts > section:first-child { border-color: transparent; }
.chart-heading { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: var(--space-2); min-height: 32px; }
.chart-heading .dashboard-select { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); }
.dashboard-tiles { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: var(--space-2); }
.dashboard-counts { grid-template-columns: repeat(8, minmax(0, 1fr)); }
.dashboard-tile { display: flex; flex-direction: column; align-items: start; gap: var(--space-2); padding: var(--space-3); min-width: 0; }
.tile-title { display: inline-flex; align-items: center; gap: .35rem; color: var(--text); font-size: var(--text-sm); font-weight: 680; text-decoration: none; }
.tile-title:hover { color: var(--link); text-decoration: underline; }
.tile-title svg { color: var(--link); flex: none; }
.tile-reading { display: flex; flex-wrap: wrap; align-items: baseline; gap: .2rem .35rem; }
.tile-reading strong { font-size: 1.55rem; line-height: 1.12; font-variant-numeric: tabular-nums; }
.tile-reading small { color: var(--muted); font-size: var(--text-xs); }
.dashboard-counts .tile-reading { display: grid; }
.tile-rule { margin-top: auto; max-width: 100%; }
.tile-rule small { display: block; margin-top: .4rem; color: var(--muted); font-size: var(--text-xs); }
.tile-condition { display: inline-flex; align-items: center; gap: .25rem; width: fit-content; font-size: var(--text-xs); font-weight: 680; border-radius: var(--radius-control); padding: .2rem .35rem; cursor: pointer; color: var(--muted); background: var(--subtle); }
.tile-condition.very-good { color: var(--success-text); background: var(--success-bg); }
.tile-condition.good { color: var(--info-text); background: var(--info-bg); }
.tile-condition.medium { color: var(--warning-text); background: var(--warning-bg); }
.tile-condition.critical { color: var(--danger-text); background: var(--danger-bg); }
.dashboard-attention { border-inline-start: 3px solid var(--meter-warning); }
.attention-empty { display: flex; align-items: center; gap: var(--space-3); padding: var(--space-3); margin-block-start: var(--space-2); border-radius: var(--radius-surface); color: var(--success-text); background: var(--success-bg); }
.attention-empty svg { flex: none; }
.attention-empty p { margin: 0; font-size: var(--text-sm); }
.owner-alerts { list-style: none; margin: var(--space-2) 0 0; padding: 0; }
.owner-alerts li { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: var(--space-2); align-items: center; padding-block: var(--space-2); border-bottom: 1px solid var(--border); }
.owner-alerts li:last-child { border: 0; padding-bottom: 0; }
.owner-alerts li svg { color: var(--warning-text); }
.owner-alerts p { margin: 0; color: var(--muted); font-size: var(--text-sm); }
.owner-dashboard :deep(.easy-checklist), .owner-dashboard .easy-tasks { margin: 0; }
.owner-dashboard .easy-task-grid { margin-top: .65rem; }
.admin-task { grid-template-columns: minmax(0, 1fr) auto; }
.service-chip { flex-wrap: wrap; align-items: center; justify-content: space-between; }
.activity-entry { flex-wrap: wrap; }
@media (max-width: 1320px) {
  .dashboard-counts { grid-template-columns: repeat(4, minmax(0, 1fr)); }
}
@media (max-width: 1100px) {
  .dashboard-columns { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 899.98px) {
  .chart-heading { min-height: 44px; }
  .dashboard-select select, .tile-condition { min-block-size: 44px; }
}
@media (max-width: 620px) {
  .dashboard-tiles, .dashboard-counts { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .owner-alerts li { grid-template-columns: auto minmax(0, 1fr); }
  .owner-alerts li a { grid-column: 2; justify-self: start; }
}
</style>
