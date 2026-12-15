<script setup lang="ts">
import { Activity, ArrowUpRight, Archive, BadgeCheck, CircleAlert, CircleCheck, CircleHelp, ClipboardList, Database, Globe, HardDrive, KeyRound, Mail, RefreshCw, Server, Shield, ShieldCheck, TriangleAlert, Users } from '@lucide/vue'
import { computed, watch } from 'vue'

import { useGuardApi, type GuardFinding } from '../../shared/api/guard'
import GettingStarted from '../../shared/components/GettingStarted.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import UsageMeter from '../../shared/components/UsageMeter.vue'
import { formatMetric } from '../../shared/monitoring'
import { formatDate, panelDate } from '../../shared/resource'
import { useSessionStore } from '../../shared/session'
import { useAdminApi, type AdminSchema } from '../api'
import { useAttention } from '../attention'
import DashboardTrend from '../components/DashboardTrend.vue'
import { adminChecklist, adminTasks, capacityCondition, capacityRule, conditionLabel, dashboardAttention, securityCondition, securityRule } from '../dashboard'
import { useDashboardMonitoring } from '../dashboard-monitoring'
import { licenseStateLabel, useLicense } from '../license'
import { useResource } from '../resource'

const api = useAdminApi()
const guardApi = useGuardApi()
const session = useSessionStore()
const license = useLicense()
const attention = useAttention()
const monitor = useDashboardMonitoring()
const { server, period, trafficDevice, diskDevice, selectedTraffic, selectedDisk } = monitor
const { latest, history, graphs, traffic, disks, serverOptions, selected, load, values } = monitor
const accounts = useResource(api.accounts, 'Could not load account totals.')
const plans = useResource(api.plans, 'Could not load hosting plans.')
const sites = useResource(api.sites, 'Could not load website totals.')
const databases = useResource(api.databases, 'Could not load database totals.')
const mail = useResource(api.mail, 'Could not load mailboxes.')
const ftp = useResource(api.ftpSettings, 'Could not load file transfer settings.')
const firewall = useResource(api.firewall, 'Could not load the firewall status.')
const target = useResource(api.backupTarget, 'Could not load the remote backup destination.')
const backups = useResource(api.backupSchedules, 'Could not load backup schedules.')
const relay = useResource(api.mailRelay, 'Could not load outbound mail settings.')
const settings = useResource(api.settings, 'Could not load server setup settings.')
const guard = useResource(guardApi.policy, 'Could not load the scan policy.')
const system = useResource(api.system, 'Could not load system information.')
const services = useResource(async (signal) => (await api.managedServices(signal)).services, 'Could not load service status.')
const activity = useResource(async (signal) => (await api.auditLog(undefined, signal)).items.slice(0, 5), 'Could not load recent activity.')

const clients = useResource(async (signal) => {
  const rows: AdminSchema['ClientView'][] = []
  let cursor: string | undefined
  do {
    const page = await api.clients(cursor, signal)
    rows.push(...page.items.filter(({ role }) => role === 'client'))
    cursor = page.next_before_id ?? undefined
  } while (cursor)
  return rows
}, 'Could not load customer totals.')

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
}, 'Could not check Guard findings.')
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
    { label: 'Users', value: customers?.length, detail: disabled !== undefined ? `${disabled} disabled` : 'Client sign-ins',
      condition: capacityCondition(disabled, customers?.length), rule: `Share of customer sign-ins disabled. ${capacityRule}`, icon: Users, to: 'clients' },
    { label: 'Accounts', value: accountRows?.length, detail: inactive !== undefined ? `${inactive} inactive` : 'Hosting accounts',
      condition: capacityCondition(inactive, accountRows?.length), rule: `Share of hosting accounts suspended or being removed. ${capacityRule}`, icon: Server, to: 'accounts' },
    { label: 'Sites', value: siteCount, detail: totalCapacity('max_sites') === undefined ? 'Plan limits unavailable' : `${totalCapacity('max_sites')} plan slots`,
      condition: capacityCondition(siteCount, totalCapacity('max_sites')), rule: `Website count divided by hosting plan slots. ${capacityRule}`, icon: Globe, to: 'sites' },
    { label: 'Databases', value: dbCount, detail: totalCapacity('max_databases') === undefined ? 'Plan limits unavailable' : `${totalCapacity('max_databases')} plan slots`,
      condition: capacityCondition(dbCount, totalCapacity('max_databases')), rule: `Database count divided by hosting plan slots. ${capacityRule}`, icon: Database, to: 'databases' },
    { label: 'FTP accounts', value: ftpStatus?.login_count, detail: ftpStatus ? (ftpStatus.enabled ? 'File transfer on' : 'File transfer off') : 'Count unavailable',
      condition: capacityCondition(ftpStatus?.login_count ?? undefined, ftpStatus?.login_limit ?? undefined),
      rule: `Registered FTP logins divided by the server limit. ${capacityRule}`, icon: Archive, to: 'settings-ftp' },
    { label: 'Mailboxes', value: boxCount, detail: mailboxCapacity === undefined ? 'Count unavailable' : `${mailboxCapacity} MiB allocated`,
      condition: capacityCondition(mailboxCapacity, totalCapacity('mail_quota_mb')),
      rule: `Storage set aside for mailboxes divided by the total plan mail allowance. ${capacityRule}`, icon: Mail, to: 'mail' },
    { label: 'Orders', value: orders?.orders, detail: orders ? `${orders.pending_orders} waiting for review` : 'Count unavailable',
      condition: orders ? capacityCondition(orders.pending_orders, orders.orders) : undefined,
      rule: `Share of all orders waiting for review. ${capacityRule}`, icon: ClipboardList, to: 'orders' },
    { label: 'License', value: state ? Number(state !== 'restricted') : undefined, detail: state ? licenseStateLabel[state] : 'Status unavailable',
      condition: state ? ({ active: 'very-good', grace: 'medium', restricted: 'critical' } as const)[state] : undefined,
      rule: 'One usable license while active (Very good) or in grace (Medium). Zero usable licenses when restricted (Critical).', icon: KeyRound, to: 'license' },
  ]
})

const emailConfigured = computed(() => relay.data.value?.enabled ? true : settings.data.value ? Boolean(settings.data.value.smtp_sender) : undefined)
const remoteBackup = computed(() => target.pending.value || target.error.value ? undefined : target.data.value !== null)
const diskPercent = computed(() => {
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
    { label: 'Services', detail: total ? `${active} of ${total} running` : 'Status unavailable',
      condition: servicesDown.value ? 'critical' : !total ? undefined : active === total ? 'very-good'
        : serviceRows.value?.some(({ status }) => !status) ? 'medium' : 'good',
      rule: 'All services running is Very good. Optional services stopped is Good. Unavailable states are Medium. A failed service or a stopped essential service is Critical.', icon: Activity, to: 'services' },
    { label: 'Lpanel Guard', value: open?.length, detail: open ? (open.length === 1 ? 'Open finding' : 'Open findings') : 'Findings unavailable',
      condition: securityCondition(open, policy?.policy.enabled), rule: securityRule, icon: ShieldCheck, to: 'guard' },
    { label: 'Firewall', detail: policy ? policy.pending ? 'Confirmation needed' : policy.policy.enabled ? 'On' : 'Off' : 'Status unavailable',
      condition: policy?.pending ? 'medium' : policy?.policy.enabled === true ? 'very-good' : policy ? 'critical' : undefined,
      rule: 'On is Very good. Changes awaiting confirmation are Medium. Off is Critical.', icon: Shield, to: 'firewall' },
    { label: 'Backups', detail: scheduled ? `${scheduled} ${scheduled === 1 ? 'schedule' : 'schedules'} · ${remote ? 'remote' : remote === false ? 'local only' : 'destination unknown'}`
        : scheduled === 0 ? 'No schedules' : 'Schedules unavailable',
      condition: scheduled === undefined || remote === undefined ? undefined : scheduled ? remote ? 'very-good' : 'good' : remote ? 'medium' : 'critical',
      rule: 'Scheduled backups with a remote destination are Very good. Local schedules are Good. A remote destination with no schedule is Medium. Neither is Critical.', icon: HardDrive, to: 'backups' },
    { label: 'Updates', detail: failedUpdate.value ? 'Last attempt needs review' : attention.updateAvailable.value ? 'Update available'
        : currentRelease ? 'Up to date' : update?.updater_running ? 'Update running' : 'Check update status',
      condition: failedUpdate.value ? 'critical' : attention.updateAvailable.value ? 'medium'
        : currentRelease ? update?.status?.auto_update ? 'very-good' : 'good'
          : update?.updater_running ? 'good' : undefined,
      rule: 'Up to date with automatic updates is Very good. Up to date with manual updates or an update running is Good. An available update is Medium. A failed update is Critical.', icon: RefreshCw, to: 'updates' },
  ] as const
})
const stateIcon = { 'very-good': BadgeCheck, good: CircleCheck, medium: TriangleAlert, critical: CircleAlert } as const

const expiring = computed(() => sites.data.value?.filter(({ certificate }) =>
  certificate?.expires_at && panelDate(certificate.expires_at).getTime() <= Date.now() + 14 * 86_400_000,
))
const checklist = computed(() => adminChecklist({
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
  license: license.data.value?.state, services: servicesDown.value,
  recovery: Boolean(system.data.value?.health?.recovery_errors.length),
}))
const checks = [target, firewall, attention.counts, attention.updates, findings, system, relay, settings, sites, license, services]
const memory = computed(() => {
  const used = values.value['memory.used']
  const total = values.value['memory.total']
  return used !== undefined && total !== undefined ? `${formatMetric('memory.used', used)} of ${formatMetric('memory.total', total)} used` : 'Waiting for a reading'
})
const percent = (value?: number) => value === undefined ? 'Waiting for a reading' : `${value.toFixed(1)}%`
const serverDiskPercent = computed(() => Object.entries(values.value).find(([key]) => /^disk\.space\..+ \/\.percent$/.test(key))?.[1]
  ?? (server.value === 'panel' ? diskPercent.value : undefined))
const serverRamPercent = computed(() => {
  const memory = system.data.value?.memory
  return values.value['memory.percent'] ?? (server.value === 'panel' && memory && memory.total_bytes > 0
    ? 100 * (memory.total_bytes - memory.available_bytes) / memory.total_bytes : undefined)
})
function uptime(seconds?: number | null) {
  if (seconds == null) return 'Unavailable'
  const days = Math.floor(seconds / 86_400)
  const hours = Math.floor(seconds / 3600) % 24
  const minutes = Math.floor(seconds / 60) % 60
  return `${days ? `${days}d ` : ''}${hours}h ${minutes}m`
}
const serviceLabel = (status: string | null) => {
  if (status === 'active') return 'Running'
  if (status === 'inactive') return 'Stopped'
  if (status === 'failed') return 'Failed'
  return status ?? 'Unavailable'
}
const activityName = (action: string) => ({
  'site.create': 'Website created', 'ssl.issue': 'Security certificate requested', 'order.approve': 'Hosting order approved',
  'account.create': 'Hosting account created', 'update.apply': 'Panel update started',
}[action] ?? 'Panel activity')
</script>

<template>
  <section class="owner-dashboard easy-touch">
    <PageHeader title="Dashboard" />
    <section v-for="row in [
      { label: 'Hosting overview', tiles: counterTiles, counts: true },
      { label: 'Operational status', tiles: statusTiles, counts: false },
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
            {{ tile.condition ? conditionLabel[tile.condition] : 'Unknown' }}
            <span class="sr-only"> · {{ tile.label }} rating rule</span>
          </summary>
          <small>{{ tile.rule }}</small>
        </details>
      </article>
    </section>

    <section v-if="alerts.length" class="card dashboard-section dashboard-attention" aria-labelledby="dashboard-attention">
      <h2 id="dashboard-attention">Needs attention</h2>
      <ul class="owner-alerts">
        <li v-for="item in alerts" :key="item.title">
          <CircleAlert :size="18" aria-hidden="true" />
          <div><strong>{{ item.title }}</strong><p>{{ item.help }}</p></div>
          <RouterLink class="button-link" :to="item.to">{{ item.action }}</RouterLink>
        </li>
      </ul>
      <p v-if="checks.some(({ error }) => error.value)" class="dashboard-meta">Some other checks could not be completed.</p>
    </section>

    <div class="dashboard-columns" aria-label="System information and resource history">
      <section class="card dashboard-section" aria-labelledby="dashboard-system">
        <div class="section-heading">
          <h2 id="dashboard-system">System information</h2>
          <label v-if="serverOptions.length > 1" class="field dashboard-select">Server
            <select v-model="server"><option v-for="item in serverOptions" :key="item.key" :value="item.key">{{ item.label }}</option></select>
          </label>
        </div>
        <h3>System status</h3>
        <div class="dashboard-meters">
          <div title="One-minute load divided by CPU cores. Below 40% is Smooth, 40% to below 70% is Normal, 70% to below 90% is Busy, and 90% or above is Heavy.">
            <UsageMeter label="Load" :percent="load?.percent ?? null" :detail="load ? `${load.label} · ${percent(load.percent)} of capacity` : 'Waiting for a reading'" />
          </div>
          <UsageMeter label="CPU" :percent="values['cpu.total'] ?? null" :detail="values['cpu.total'] === undefined ? 'Waiting for a reading' : 'Processor time in use'" />
          <UsageMeter label="Memory (RAM)" :percent="serverRamPercent ?? null" :detail="memory" />
          <UsageMeter label="Disk" :percent="serverDiskPercent ?? null" detail="Root filesystem" />
        </div>
        <p class="dashboard-meta" aria-live="polite">
          {{ latest.error.value || (selected?.live ? 'Live readings refresh about every 10 seconds.' : 'Waiting for live readings from this server.') }}
        </p>
        <div class="dashboard-links">
          <RouterLink :to="{ name: 'monitoring' }">Open monitoring</RouterLink>
          <RouterLink :to="{ name: 'disk-usage' }">Panel disk usage</RouterLink>
        </div>
        <h3 class="dashboard-details-title">Panel server details</h3>
        <ResourceState :pending="system.pending.value" :error="system.error.value" @retry="system.refresh">
          <template v-if="system.data.value">
            <dl class="system-details admin-details">
              <dt>Distribution</dt><dd>{{ system.data.value.distro ?? 'Unavailable' }}</dd>
              <dt>Kernel</dt><dd>{{ system.data.value.kernel ?? 'Unavailable' }}</dd>
              <dt>Panel version</dt><dd>{{ system.data.value.version ?? 'Unavailable' }}</dd>
              <dt>Uptime</dt><dd>{{ uptime(system.data.value.uptime_seconds) }}</dd>
              <dt>Load averages</dt><dd>{{ system.data.value.load?.map((item) => item.toFixed(2)).join(' / ') || 'Unavailable' }} <small v-if="system.data.value.load?.length">(1, 5, 15 min)</small></dd>
              <dt>PHP versions</dt><dd>{{ system.data.value.php_versions?.join(', ') || 'Unavailable' }}</dd>
            </dl>
            <p v-for="issue in system.data.value.health?.recovery_errors" :key="issue.service + issue.message" class="error">{{ issue.service }} · {{ issue.message }}</p>
          </template>
        </ResourceState>
      </section>

      <section class="card dashboard-section" aria-labelledby="dashboard-history">
        <div class="section-heading">
          <h2 id="dashboard-history">Resource history</h2>
          <label class="field dashboard-select">Time range
            <select v-model="period"><option value="1h">Last hour</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option></select>
          </label>
        </div>
        <ResourceState :pending="history.pending.value && !graphs" :error="history.error.value" @retry="history.refresh">
          <div class="resource-charts">
            <section v-for="chart in [
              { id: 'cpu', name: 'CPU', unit: '%' },
              { id: 'memory', name: 'Memory', unit: '%' },
              { id: 'traffic', name: 'Traffic', unit: 'Mbit/s' },
              { id: 'disk', name: 'Disk I/O', unit: 'MB/s' },
            ] as const" :key="chart.id" :aria-label="chart.name">
              <div class="chart-heading">
                <h3>{{ chart.name }}</h3>
                <label v-if="chart.id === 'traffic' && traffic.length > 1" class="field dashboard-select">Network connection
                  <select :value="selectedTraffic?.device" @change="trafficDevice = ($event.target as HTMLSelectElement).value">
                    <option v-for="item in traffic" :key="item.device">{{ item.device }}</option>
                  </select>
                </label>
                <label v-if="chart.id === 'disk' && disks.length > 1" class="field dashboard-select">Disk
                  <select :value="selectedDisk?.device" @change="diskDevice = ($event.target as HTMLSelectElement).value">
                    <option v-for="item in disks" :key="item.device">{{ item.device }}</option>
                  </select>
                </label>
              </div>
              <DashboardTrend :title="chart.name" :unit="chart.unit" :data="graphs?.[chart.id]" />
            </section>
          </div>
        </ResourceState>
      </section>
    </div>

    <GettingStarted title="Server setup checklist" :storage-key="`lpanel:admin-setup:${session.user?.id}`" :items="checklist" />
    <section class="easy-tasks" aria-labelledby="admin-actions">
      <h2 id="admin-actions">Quick actions</h2>
      <nav class="easy-task-grid" aria-labelledby="admin-actions">
        <RouterLink v-for="task in adminTasks" :key="task.label" class="card easy-task admin-task" :to="task.to">
          <span><strong>{{ task.label }}</strong><small>{{ task.help }}</small></span><ArrowUpRight :size="16" aria-hidden="true" />
        </RouterLink>
      </nav>
    </section>

    <div class="dashboard-columns dashboard-bottom" aria-label="Service status and recent activity">
      <section class="card dashboard-section" aria-labelledby="dashboard-services">
        <div class="section-heading">
          <h2 id="dashboard-services">Service status</h2>
          <RouterLink :to="{ name: 'services' }">Manage services</RouterLink>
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
          <p v-else>No service readings available.</p>
        </ResourceState>
      </section>
      <section class="card dashboard-section" aria-labelledby="dashboard-recent">
        <div class="section-heading">
          <h2 id="dashboard-recent">Recent activity</h2>
          <RouterLink :to="{ name: 'audit-log' }">View all activity</RouterLink>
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
          <p v-else>No activity to show.</p>
        </ResourceState>
      </section>
    </div>
  </section>
</template>

<style scoped>
.owner-dashboard { display: grid; gap: 1rem; }
.owner-dashboard :deep(.page-header) { margin-bottom: 0; }
.dashboard-section { padding: clamp(1rem, 1.7vw, 1.35rem); min-width: 0; }
.dashboard-section h2, .easy-tasks h2 { font-size: 1.18rem; }
.dashboard-section .section-heading { margin-bottom: .85rem; }
.dashboard-columns { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1rem; align-items: start; }
.dashboard-bottom { align-items: stretch; }
.dashboard-meters { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .75rem; margin-block: .65rem; }
.dashboard-meters > * { min-width: 0; }
.dashboard-meters :deep(.usage-meter) { padding: .75rem; border: 1px solid var(--border); border-radius: var(--radius-md); background: var(--subtle); }
.dashboard-meta { color: var(--muted); font-size: var(--text-sm); margin-bottom: 0; }
.dashboard-links { display: flex; gap: .35rem 1.1rem; flex-wrap: wrap; margin-top: .3rem; }
.dashboard-details-title { margin-top: 1.2rem; }
.system-details { margin-block: .3rem 0; }
.system-details dd small { color: var(--muted); }
.dashboard-select { margin: 0; font-size: var(--text-sm); max-width: 100%; }
.dashboard-select select { min-height: 2.35rem; }
.resource-charts { display: grid; grid-template-columns: minmax(0, 1fr); gap: .85rem; }
.resource-charts > section + section { border-top: 1px solid var(--border); padding-top: .8rem; }
.chart-heading { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: .4rem; }
.dashboard-tiles { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: .6rem; }
.dashboard-counts { grid-template-columns: repeat(8, minmax(0, 1fr)); }
.dashboard-tile { display: flex; flex-direction: column; align-items: start; gap: .4rem; padding: .75rem; min-width: 0; }
.tile-title { display: inline-flex; align-items: center; gap: .35rem; color: var(--text); font-size: var(--text-sm); font-weight: 680; text-decoration: none; }
.tile-title:hover { color: var(--link); text-decoration: underline; }
.tile-title svg { color: var(--link); flex: none; }
.tile-reading { display: flex; flex-wrap: wrap; align-items: baseline; gap: .2rem .35rem; }
.tile-reading strong { font-size: 1.55rem; line-height: 1.12; font-variant-numeric: tabular-nums; }
.tile-reading small { color: var(--muted); font-size: var(--text-xs); }
.dashboard-counts .tile-reading { display: grid; }
.tile-rule { margin-top: auto; max-width: 100%; }
.tile-rule small { display: block; margin-top: .4rem; color: var(--muted); font-size: var(--text-xs); }
.tile-condition { display: inline-flex; align-items: center; gap: .25rem; width: fit-content; font-size: var(--text-xs); font-weight: 680; border-radius: var(--radius-sm); padding: .2rem .35rem; cursor: pointer; color: var(--muted); background: var(--subtle); }
.tile-condition.very-good { color: var(--success-text); background: var(--success-bg); }
.tile-condition.good { color: var(--info-text); background: var(--info-bg); }
.tile-condition.medium { color: var(--warning-text); background: var(--warning-bg); }
.tile-condition.critical { color: var(--danger-text); background: var(--danger-bg); }
.dashboard-attention { border-inline-start: 3px solid var(--meter-warning); }
.owner-alerts { list-style: none; margin: .45rem 0 0; padding: 0; }
.owner-alerts li { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: .65rem; align-items: center; padding-block: .6rem; border-bottom: 1px solid var(--border); }
.owner-alerts li:last-child { border: 0; padding-bottom: 0; }
.owner-alerts li svg { color: var(--warning-text); }
.owner-alerts p { margin: .12rem 0 0; color: var(--muted); }
.owner-dashboard :deep(.easy-checklist), .owner-dashboard .easy-tasks { margin: 0; }
.owner-dashboard .easy-task-grid { margin-top: .65rem; }
.admin-task { grid-template-columns: minmax(0, 1fr) auto; }
.service-chip { flex-wrap: wrap; align-items: center; justify-content: space-between; }
.activity-entry { flex-wrap: wrap; }
@media (max-width: 1320px) {
  .dashboard-counts { grid-template-columns: repeat(4, minmax(0, 1fr)); }
}
@media (max-width: 780px) {
  .dashboard-tiles, .dashboard-counts, .dashboard-columns { grid-template-columns: minmax(0, 1fr); }
  .dashboard-tile { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: .2rem .5rem; }
  .tile-title { grid-column: 1; }
  .tile-reading, .dashboard-counts .tile-reading { grid-column: 1; display: flex; }
  .tile-rule { grid-column: 2; grid-row: 1 / 3; text-align: right; margin: 0; }
  .tile-rule[open] { grid-column: 1 / -1; grid-row: 3; text-align: start; }
  .tile-condition { min-height: 44px; }
  .owner-alerts li { grid-template-columns: auto minmax(0, 1fr); }
  .owner-alerts li a { grid-column: 2; justify-self: start; }
}
</style>
