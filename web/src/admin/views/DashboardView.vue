<script setup lang="ts">
import { ArrowUpRight, Archive, CircleAlert, CircleCheck, CircleHelp, Database, Globe, HardDrive, Mail, ShieldCheck, Users } from '@lucide/vue'
import { computed, watch } from 'vue'

import { useGuardApi, type GuardFinding } from '../../shared/api/guard'
import GettingStarted from '../../shared/components/GettingStarted.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import UsageMeter from '../../shared/components/UsageMeter.vue'
import { formatMetric } from '../../shared/monitoring'
import { panelDate } from '../../shared/resource'
import { useSessionStore } from '../../shared/session'
import { useAdminApi, type AdminSchema } from '../api'
import { useAttention } from '../attention'
import DashboardTrend from '../components/DashboardTrend.vue'
import { adminChecklist, adminTasks, capacityCondition, capacityRule, conditionLabel, dashboardAttention, securityCondition, securityRule } from '../dashboard'
import { useDashboardMonitoring } from '../dashboard-monitoring'
import { useLicense } from '../license'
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
const waf = useResource(api.waf, 'Could not load website firewall settings.')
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
  const open = findings.data.value?.map(({ finding }) => finding)
  const customers = clients.data.value
  const disabled = customers?.filter(({ status }) => status !== 'active').length
  const siteCount = sites.data.value?.length
  const dbCount = databases.data.value?.length
  const boxCount = mailboxRows.value?.length
  const mailboxCapacity = mailboxRows.value?.reduce((total, row) => total + row.quota_mb, 0)
  return [
    { label: 'Customers', value: customers?.length, detail: disabled !== undefined ? `${disabled} disabled` : 'Count unavailable',
      condition: capacityCondition(disabled, customers?.length), rule: `Share of customer sign-ins disabled. ${capacityRule}`, icon: Users, to: 'clients' },
    { label: 'Websites', value: siteCount, detail: totalCapacity('max_sites') === undefined ? 'Plan limits unavailable' : `${totalCapacity('max_sites')} plan slots`,
      condition: capacityCondition(siteCount, totalCapacity('max_sites')), rule: `Website count divided by hosting plan slots. ${capacityRule}`, icon: Globe, to: 'sites' },
    { label: 'FTP accounts', value: undefined, detail: ftp.data.value ? (ftp.data.value.enabled ? 'File transfer is on' : 'File transfer is off') : 'Service status unavailable',
      condition: undefined, rule: 'Server-wide file transfer account totals are not available from the panel.', icon: Archive, to: 'settings-ftp' },
    { label: 'Databases', value: dbCount, detail: totalCapacity('max_databases') === undefined ? 'Plan limits unavailable' : `${totalCapacity('max_databases')} plan slots`,
      condition: capacityCondition(dbCount, totalCapacity('max_databases')), rule: `Database count divided by hosting plan slots. ${capacityRule}`, icon: Database, to: 'databases' },
    { label: 'Mailboxes', value: boxCount, detail: mailboxCapacity === undefined ? 'Count unavailable' : `${mailboxCapacity} MiB allocated`,
      condition: capacityCondition(mailboxCapacity, totalCapacity('mail_quota_mb')),
      rule: `Storage set aside for mailboxes divided by the total plan mail allowance. ${capacityRule}`, icon: Mail, to: 'mail' },
    { label: 'Security', value: open?.length, detail: `Firewall ${firewall.data.value ? firewall.data.value.policy.enabled ? 'on' : 'off' : 'unknown'} · Web firewall ${waf.data.value ? waf.data.value.enabled ? 'on' : 'off' : 'unknown'}`,
      condition: securityCondition(open, firewall.data.value?.policy.enabled), rule: securityRule + ' Web firewall shows the optional ModSecurity component.', icon: ShieldCheck, to: 'guard' },
  ]
})

const emailConfigured = computed(() => relay.data.value?.enabled ? true : settings.data.value ? Boolean(settings.data.value.smtp_sender) : undefined)
const remoteBackup = computed(() => target.pending.value || target.error.value ? undefined : target.data.value !== null)
const diskPercent = computed(() => {
  const disk = system.data.value?.disk
  return disk && disk.total_bytes > 0 ? 100 * (disk.total_bytes - disk.available_bytes) / disk.total_bytes : undefined
})
const expiring = computed(() => sites.data.value?.filter(({ certificate }) =>
  certificate?.expires_at && panelDate(certificate.expires_at).getTime() <= Date.now() + 14 * 86_400_000,
))
const checklist = computed(() => adminChecklist({
  email: emailConfigured.value,
  plan: plans.data.value ? plans.data.value.plans.length > 0 : undefined,
  backup: remoteBackup.value === undefined || !backups.data.value ? undefined
    : remoteBackup.value && backups.data.value.some(({ frequency }) => frequency === 'daily' || frequency === 'weekly'),
  firewall: firewall.data.value?.policy.enabled,
  scan: guard.data.value?.scheduled,
  updates: attention.updates.data.value?.status?.auto_update,
}))
const alerts = computed(() => dashboardAttention({
  remoteBackup: remoteBackup.value, email: emailConfigured.value,
  firewall: firewall.data.value?.policy.enabled, firewallPending: Boolean(firewall.data.value?.pending),
  disk: diskPercent.value, orders: attention.pending.value, failedJobs: attention.failed.value,
  update: attention.updateAvailable.value,
  failedUpdate: ['failed', 'rolled_back', 'rollback_failed', 'needs_attention'].includes(attention.updates.data.value?.manual_status?.state ?? ''),
  guard: findings.data.value?.length, guardAccount: findings.data.value?.[0]?.account,
  certificates: expiring.value?.length, certificateDomain: expiring.value?.length === 1 ? expiring.value[0].domain : undefined,
  license: license.data.value?.state, services: services.data.value?.filter(({ critical, status }) => status === 'failed' || (critical && status === 'inactive')).length,
  recovery: Boolean(system.data.value?.health?.recovery_errors.length),
}))
const checks = [target, firewall, attention.orders, attention.jobs, attention.updates, findings, system, relay, settings, sites, license, services]
const healthText = computed(() => alerts.value.length
  ? `${alerts.value.length} ${alerts.value.length === 1 ? 'thing needs' : 'things need'} your attention`
  : checks.some(({ pending }) => pending.value) ? 'Checking your server…'
    : checks.some(({ error }) => error.value) ? 'Some checks are unavailable' : 'Everything is running')
const memory = computed(() => {
  const used = values.value['memory.used']
  const total = values.value['memory.total']
  return used !== undefined && total !== undefined ? `${formatMetric('memory.used', used)} of ${formatMetric('memory.total', total)} used` : 'Waiting for a reading'
})
const percent = (value?: number) => value === undefined ? 'Waiting for a reading' : `${value.toFixed(1)}%`
const activityName = (action: string) => ({
  'site.create': 'Website created', 'ssl.issue': 'Security certificate requested', 'order.approve': 'Hosting order approved',
  'account.create': 'Hosting account created', 'update.apply': 'Panel update started',
}[action] ?? 'Panel activity')
</script>

<template>
  <section class="owner-dashboard easy-touch">
    <PageHeader title="Dashboard" description="See how your server is running and take care of your hosting." />
    <section class="card dashboard-section" aria-labelledby="system-status">
      <div class="section-heading">
        <div>
          <h2 id="system-status">System status</h2>
          <p class="dashboard-health-line" aria-live="polite">
            <CircleAlert v-if="alerts.length" :size="18" aria-hidden="true" />
            <CircleCheck v-else-if="healthText === 'Everything is running'" :size="18" aria-hidden="true" />
            {{ healthText }}
          </p>
        </div>
        <label v-if="serverOptions.length > 1" class="field">Server
          <select v-model="server"><option v-for="item in serverOptions" :key="item.key" :value="item.key">{{ item.label }}</option></select>
        </label>
      </div>
      <div class="dashboard-meters">
        <div :title="'One-minute load divided by the number of CPU cores. Below 40% is Smooth, below 70% Normal, below 90% Busy, and 90% or more Heavy.'">
          <UsageMeter label="Server workload" :percent="load?.percent ?? null" :detail="load ? `${load.label} · ${percent(load.percent)} of capacity` : 'Waiting for a reading'" />
        </div>
        <UsageMeter label="CPU usage" :percent="values['cpu.total'] ?? null" :detail="values['cpu.total'] === undefined ? 'Waiting for a reading' : 'Processor time in use'" />
        <UsageMeter label="Memory (RAM)" :percent="values['memory.percent'] ?? null" :detail="memory" />
      </div>
      <p class="dashboard-meta">
        {{ latest.error.value || (selected?.live ? 'Live readings refresh about every 10 seconds.' : 'Waiting for live readings from this server.') }}
        <RouterLink :to="{ name: 'monitoring' }">Open monitoring</RouterLink>
        <RouterLink :to="{ name: 'disk-usage' }"><HardDrive :size="15" aria-hidden="true" /> {{ diskPercent !== undefined ? `Panel disk ${percent(diskPercent)} used` : 'Disk usage' }}</RouterLink>
      </p>
    </section>

    <section class="dashboard-counters" aria-label="Hosting at a glance">
      <article v-for="tile in counterTiles" :key="tile.label" class="card dashboard-counter">
        <RouterLink :to="{ name: tile.to }" class="counter-link">
          <component :is="tile.icon" :size="17" aria-hidden="true" /><span>{{ tile.label }}</span>
          <strong>{{ tile.value ?? '—' }}</strong>
          <small>{{ tile.detail }}</small>
        </RouterLink>
        <details class="counter-rule">
          <summary :title="tile.rule" :class="['counter-condition', tile.condition]">
            <CircleHelp v-if="!tile.condition" :size="15" aria-hidden="true" />
            <CircleAlert v-else-if="tile.condition === 'critical' || tile.condition === 'medium'" :size="15" aria-hidden="true" />
            <CircleCheck v-else :size="15" aria-hidden="true" />
            {{ tile.condition ? conditionLabel[tile.condition] : 'Status unavailable' }}
          </summary>
          <small>{{ tile.rule }}</small>
        </details>
      </article>
    </section>

    <div class="dashboard-owner-graphs">
      <section class="card dashboard-section">
        <div class="section-heading">
          <h2>Network traffic</h2>
          <label class="field">Time range
            <select v-model="period"><option value="1h">Last hour</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option></select>
          </label>
        </div>
        <label v-if="traffic.length > 1" class="field dashboard-device">Network connection
          <select :value="selectedTraffic?.device" @change="trafficDevice = ($event.target as HTMLSelectElement).value">
            <option v-for="item in traffic" :key="item.device">{{ item.device }}</option>
          </select>
        </label>
        <ResourceState :pending="history.pending.value && !graphs" :error="history.error.value" @retry="history.refresh">
          <DashboardTrend title="Network traffic" :data="graphs?.traffic" />
        </ResourceState>
      </section>
      <section class="card dashboard-section">
        <div class="section-heading"><h2>Disk activity</h2><small>Data read and written</small></div>
        <label v-if="disks.length > 1" class="field dashboard-device">Disk
          <select :value="selectedDisk?.device" @change="diskDevice = ($event.target as HTMLSelectElement).value">
            <option v-for="item in disks" :key="item.device">{{ item.device }}</option>
          </select>
        </label>
        <ResourceState :pending="history.pending.value && !graphs" :error="history.error.value" @retry="history.refresh">
          <DashboardTrend title="Disk activity" :data="graphs?.disk" />
        </ResourceState>
      </section>
    </div>

    <section class="card dashboard-section">
      <h2>Needs attention</h2>
      <ul v-if="alerts.length" class="owner-alerts">
        <li v-for="item in alerts" :key="item.title">
          <CircleAlert :size="19" aria-hidden="true" />
          <div><strong>{{ item.title }}</strong><p>{{ item.help }}</p></div>
          <RouterLink class="button-link" :to="item.to">{{ item.action }}</RouterLink>
        </li>
      </ul>
      <p v-else>{{ healthText === 'Everything is running' ? 'There are no issues to act on right now.' : healthText }}</p>
      <p v-if="alerts.length && checks.some(({ error }) => error.value)" class="dashboard-meta">Some other checks could not be completed.</p>
    </section>

    <GettingStarted title="Server setup checklist" :storage-key="`lpanel:admin-setup:${session.user?.id}`" :items="checklist" />
    <section class="easy-tasks" aria-labelledby="admin-actions">
      <h2 id="admin-actions">Quick actions</h2>
      <nav class="easy-task-grid" aria-labelledby="admin-actions">
        <RouterLink v-for="task in adminTasks" :key="task.label" class="card easy-task admin-task" :to="task.to">
          <span><strong>{{ task.label }}</strong><small>{{ task.help }}</small></span><ArrowUpRight :size="16" aria-hidden="true" />
        </RouterLink>
      </nav>
    </section>

    <details class="card dashboard-section easy-advanced">
      <summary>Advanced server details and activity</summary>
      <dl v-if="system.data.value" class="guided-summary">
        <div><dt>Panel version</dt><dd>{{ system.data.value.version ?? 'Unavailable' }}</dd></div>
        <div><dt>Operating system</dt><dd>{{ system.data.value.distro ?? 'Unavailable' }}</dd></div>
        <div><dt>Kernel</dt><dd>{{ system.data.value.kernel ?? 'Unavailable' }}</dd></div>
      </dl>
      <p v-for="issue in system.data.value?.health?.recovery_errors" :key="issue.service + issue.message" class="error">{{ issue.service }} · {{ issue.message }}</p>
      <p><RouterLink :to="{ name: 'services' }">Manage services</RouterLink> · <RouterLink :to="{ name: 'audit-log' }">View all activity</RouterLink></p>
      <ResourceState :pending="activity.pending.value" :error="activity.error.value" @retry="activity.refresh">
        <ul v-if="activity.data.value?.length"><li v-for="entry in activity.data.value" :key="entry.id" :title="entry.action">
          {{ activityName(entry.action) }}{{ entry.target ? ` · ${entry.target}` : '' }}
        </li></ul>
        <p v-else>No activity to show.</p>
      </ResourceState>
    </details>
  </section>
</template>

<style scoped>
.owner-dashboard { display: grid; gap: 1rem; }
.dashboard-section { padding: clamp(1rem, 2vw, 1.5rem); min-width: 0; }
.dashboard-section h2, .owner-dashboard h2 { margin: 0; font-size: 1.15rem; }
.section-heading { flex-wrap: wrap; }
.dashboard-health-line, .dashboard-meta { display: flex; flex-wrap: wrap; align-items: center; gap: .4rem 1rem; }
.dashboard-health-line { margin: .4rem 0 0; font-weight: 650; }
.dashboard-meta { color: var(--muted); font-size: .875rem; margin-bottom: 0; }
.dashboard-meta a { display: inline-flex; gap: .3rem; align-items: center; }
.dashboard-meters { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 1rem; margin-block: 1.1rem; }
.dashboard-counters { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: .65rem; align-items: start; }
.dashboard-counter { padding: .85rem; min-width: 0; }
.counter-link { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: .3rem .4rem; align-items: center; color: inherit; text-decoration: none; }
.counter-link:hover span { text-decoration: underline; }
.counter-link strong, .counter-link small { grid-column: 1 / -1; }
.counter-link strong { font-size: 1.6rem; }
.counter-link small { color: var(--muted); }
.counter-rule { margin-top: .65rem; }
.counter-rule small { display: block; margin-top: .4rem; color: var(--muted); }
.counter-condition { display: flex; align-items: center; gap: .3rem; width: fit-content; font-size: .8rem; font-weight: 650; border-radius: .4rem; padding: .3rem; cursor: pointer; color: var(--muted); }
.counter-condition.very-good { color: var(--success-text); background: var(--success-bg); }
.counter-condition.good { color: var(--info-text); background: var(--info-bg); }
.counter-condition.medium { color: var(--warning-text); background: var(--warning-bg); }
.counter-condition.critical { color: var(--danger-text); background: var(--danger-bg); }
.dashboard-owner-graphs { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1rem; }
.dashboard-owner-graphs .section-heading { min-block-size: 4.5rem; align-items: start; }
.dashboard-device { margin-top: .6rem; max-inline-size: 15rem; }
.owner-alerts { list-style: none; margin: .65rem 0 0; padding: 0; }
.owner-alerts li { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: .65rem; align-items: center; padding-block: .8rem; border-bottom: 1px solid var(--border); }
.owner-alerts li:last-child { border: 0; }
.owner-alerts li svg { color: var(--warning-text); align-self: start; }
.owner-alerts p { margin: .13rem 0 0; color: var(--muted); }
.owner-dashboard .easy-checklist, .owner-dashboard .easy-tasks, .owner-dashboard .easy-advanced { margin: 0; }
.owner-dashboard .easy-task-grid { margin-top: .7rem; }
.admin-task { grid-template-columns: minmax(0, 1fr) auto; }
@media (max-width: 1090px) { .dashboard-counters { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
@media (max-width: 700px) {
  .dashboard-counters { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .dashboard-meters, .dashboard-owner-graphs { grid-template-columns: minmax(0, 1fr); }
  .dashboard-owner-graphs .section-heading { min-block-size: 0; }
  .owner-alerts li { grid-template-columns: auto minmax(0, 1fr); }
  .owner-alerts li a { grid-column: 2; justify-self: start; }
  .counter-condition { min-height: 44px; }
}
</style>
