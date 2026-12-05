<script setup lang="ts">
import { Activity, ArrowUpCircle, ArrowUpRight, ClipboardList, Database, Globe, KeyRound, Package, Server, Settings, ShieldCheck, UserRound } from '@lucide/vue'
import { computed, onMounted, onScopeDispose, ref } from 'vue'
import { RouterLink } from 'vue-router'

import { useAdminApi, type AdminSchema } from '../api'
import { useResource } from '../resource'
import { licenseStateLabel, useLicense } from '../license'
import Badge from '../../shared/components/StatusPill.vue'
import Card from '../../shared/components/PanelCard.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import StatTile from '../../shared/components/StatTile.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import UsageMeter from '../../shared/components/UsageMeter.vue'
import { panelDate } from '../../shared/resource'

const api = useAdminApi()
const license = useLicense()
const accounts = useResource(api.accounts, 'Could not load account totals.')
const sites = useResource(api.sites, 'Could not load site totals.')
const databases = useResource(api.databases, 'Could not load database totals.')
const orders = useResource((signal) => api.orders(undefined, signal), 'Could not load pending orders.')
const activity = useResource(async (signal) => (await api.auditLog(undefined, signal)).items.slice(0, 5), 'Could not load recent activity.')
const licenseTone = { active: 'success', grace: 'warning', restricted: 'danger' } as const
const licenseState = computed(() => license.data.value?.state)

const tiles = computed(() => {
  const orderPage = orders.data.value
  const pending = orderPage?.items.filter(({ status }) => status === 'pending').length
  const active = accounts.data.value?.filter(({ status }) => status === 'active').length
  const secured = sites.data.value?.filter(({ ssl_enabled }) => ssl_enabled).length
  const phpMyAdmin = databases.data.value?.filter(({ phpmyadmin_available }) => phpmyadmin_available).length
  const expiry = license.data.value?.expires_at

  return [
    { label: 'Accounts', value: accounts.data.value?.length, hint: active == null ? undefined : `${active} active`, resource: accounts, icon: Server, to: 'accounts' },
    { label: 'Sites', value: sites.data.value?.length, hint: secured == null ? undefined : `${secured} with SSL`, resource: sites, icon: Globe, to: 'sites' },
    { label: 'Databases', value: databases.data.value?.length, hint: phpMyAdmin ? `${phpMyAdmin} with phpMyAdmin` : undefined, resource: databases, icon: Database, to: 'databases' },
    {
      label: 'Orders',
      value: orderPage?.next_before_id ? `${orderPage.items.length}+` : orderPage?.items.length,
      hint: pending == null ? undefined : `${pending} pending${orderPage?.next_before_id ? ' on latest page' : ''}`,
      warning: Boolean(pending),
      resource: orders, icon: ClipboardList, to: 'orders',
    },
    { label: 'License', hint: expiry ? `Expires ${panelDate(expiry).toLocaleDateString()}` : undefined, resource: license, icon: KeyRound, to: 'license' },
  ]
})
const system = useResource(api.system, 'Could not load system information.')
const services = useResource(async (signal) => {
  const { php_versions } = system.data.value ?? await api.system(signal)
  const names = ['nginx', 'mariadb', 'postfix', ...(php_versions ?? []).map((version) => `php${version}-fpm`)]
  return Promise.all(names.map((name) => api.serviceStatus(name, signal)))
}, 'Could not load service status.')
const updates = useResource(api.updates, 'Could not load update status.')
const { data: settings, pending, error, refresh } = useResource(api.settings, 'Could not load the setup checklist.')
const checklist = computed(() => {
  const site = settings.value
  if (!site) return []
  return [
    { label: 'Set your branding', to: { name: 'settings' }, done: site.branding_configured },
    { label: 'Publish a hosting plan', to: { name: 'plans' }, done: site.has_public_plan },
    { label: 'Configure the SMTP sender', to: { name: 'settings', hash: '#smtp' }, done: Boolean(site.smtp_sender) },
    { label: 'Open signups to clients', to: { name: 'settings' }, done: site.signups_open },
  ]
})

function capacity(value: AdminSchema['Capacity'] | null) {
  if (!value) return '—'
  const gib = (bytes: number) => (bytes / 2 ** 30).toFixed(1)
  return `${gib(value.total_bytes - value.available_bytes)} / ${gib(value.total_bytes)} GiB used`
}

function capacityPercent(value: AdminSchema['Capacity'] | null) {
  return value && value.total_bytes > 0 ? (value.total_bytes - value.available_bytes) * 100 / value.total_bytes : null
}

function uptime(seconds: number | null) {
  if (seconds == null) return '—'
  return `${Math.floor(seconds / 86400)}d ${Math.floor(seconds / 3600) % 24}h ${Math.floor(seconds / 60) % 60}m`
}

const activityIcons = new Map([
  ['account', Server], ['appinstall', Package], ['auth', UserRound], ['db', Database],
  ['license', KeyRound], ['order', ClipboardList], ['plan', Package], ['service', Server],
  ['settings', Settings], ['site', Globe], ['ssl', ShieldCheck], ['update', ArrowUpCircle], ['user', UserRound],
])
const relative = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto', style: 'short' })
const now = ref(Date.now())
let clock: ReturnType<typeof globalThis.setInterval> | undefined
onMounted(() => { clock = globalThis.setInterval(() => { now.value = Date.now() }, 30_000) })
onScopeDispose(() => globalThis.clearInterval(clock))

function relativeTime(date: Date) {
  const elapsed = (date.getTime() - now.value) / 1000
  if (Math.abs(elapsed) < 60) return relative.format(0, 'second')
  if (Math.abs(elapsed) < 3600) return relative.format(Math.trunc(elapsed / 60), 'minute')
  if (Math.abs(elapsed) < 86400) return relative.format(Math.trunc(elapsed / 3600), 'hour')
  return relative.format(Math.trunc(elapsed / 86400), 'day')
}

const timeline = computed(() => activity.data.value?.map((entry) => {
  const date = panelDate(entry.created_at)
  const valid = Number.isFinite(date.getTime())
  return {
    ...entry,
    icon: activityIcons.get(entry.action.split('.')[0]) ?? Activity,
    dateTime: valid ? date.toISOString() : undefined,
    absolute: valid ? date.toLocaleString() : '—',
    relative: valid ? relativeTime(date) : '—',
  }
}))

const activeServices = computed(() => services.data.value?.filter(({ status }) => status === 'active').length ?? 0)
const loadPercent = computed(() => system.data.value?.load ? system.data.value.load[0] * 100 : null)
</script>

<template>
  <section>
    <PageHeader title="Dashboard" description="Monitor server health, hosting resources, and recent activity.">
      <RouterLink class="button-link primary" :to="{ name: 'updates' }">Updates <ArrowUpRight :size="15" aria-hidden="true" /></RouterLink>
    </PageHeader>

    <div v-if="updates.data.value?.status?.state === 'available'" class="admin-banner">
      <span class="actions"><ArrowUpRight :size="18" aria-hidden="true" /> Lpanel {{ updates.data.value.status.latest }} is available.</span>
      <RouterLink :to="{ name: 'updates' }">View update</RouterLink>
    </div>

    <section aria-label="Workspace summary" class="stat-grid">
      <StatTile
        v-for="tile in tiles"
        :key="tile.label"
        :label="tile.label"
        :value="tile.value ?? '—'"
        :hint="tile.resource.pending.value ? 'Loading…' : tile.hint"
        :warning="tile.warning && !tile.resource.pending.value"
        :icon="tile.icon"
      >
        <template v-if="tile.to === 'license' && licenseState" #value>
          <Badge :tone="licenseTone[licenseState]">{{ licenseStateLabel[licenseState] }}</Badge>
        </template>
        <button v-if="tile.resource.error.value" class="ghost tile-retry" type="button" :aria-label="`Retry ${tile.label.toLowerCase()}`" @click="tile.resource.refresh">
          Retry
        </button>
        <RouterLink v-else class="tile-link" :to="{ name: tile.to }">View {{ tile.label.toLowerCase() }} <ArrowUpRight :size="13" aria-hidden="true" /></RouterLink>
      </StatTile>
    </section>

    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <section v-if="checklist.some(({ done }) => !done)" class="admin-surface setup-checklist">
        <h3>Get ready for clients</h3>
        <ul>
          <li v-for="item in checklist" :key="item.label">
            <RouterLink :to="item.to">{{ item.label }}</RouterLink>
            <Badge :tone="item.done ? 'success' : 'warning'">{{ item.done ? 'Complete' : 'To do' }}</Badge>
          </li>
        </ul>
      </section>
    </ResourceState>

    <div class="dashboard-health">
      <section class="admin-surface system-card">
        <h3 class="actions"><Server :size="17" aria-hidden="true" /> System information</h3>
        <ResourceState :pending="system.pending.value" :error="system.error.value" @retry="system.refresh">
          <template v-if="system.data.value">
            <div class="system-meters">
              <UsageMeter ring label="Memory" :percent="capacityPercent(system.data.value.memory)" :detail="capacity(system.data.value.memory)" />
              <UsageMeter ring label="Disk" :percent="capacityPercent(system.data.value.disk)" :detail="capacity(system.data.value.disk)" />
              <UsageMeter ring label="Load" :percent="loadPercent" detail="1 min · 1.0 load = 100%" />
            </div>
            <dl class="admin-details system-details">
              <dt>Distribution</dt><dd>{{ system.data.value.distro ?? '—' }}</dd>
              <dt>Kernel</dt><dd>{{ system.data.value.kernel ?? '—' }}</dd>
              <dt>Lpanel version</dt><dd>{{ system.data.value.version ?? '—' }}</dd>
              <dt>Uptime</dt><dd>{{ uptime(system.data.value.uptime_seconds) }}</dd>
              <dt>Load averages</dt><dd>{{ system.data.value.load?.join(' / ') ?? '—' }}</dd>
              <dt>Memory</dt><dd>{{ capacity(system.data.value.memory) }}</dd>
              <dt>Disk</dt><dd>{{ capacity(system.data.value.disk) }}</dd>
              <dt>PHP versions</dt><dd>{{ system.data.value.php_versions?.join(', ') || '—' }}</dd>
            </dl>
            <ul v-if="system.data.value.health.recovery_errors.length" class="error" aria-label="Recovery errors">
              <li v-for="error in system.data.value.health.recovery_errors" :key="error.service + error.message">
                {{ error.service }} · {{ error.message }}
              </li>
            </ul>
          </template>
        </ResourceState>
      </section>

      <div class="dashboard-operations">
        <section class="admin-surface services-card">
          <div class="section-heading dashboard-card-heading">
            <h3 class="actions"><ShieldCheck :size="17" aria-hidden="true" /> Service status</h3>
            <small v-if="services.data.value?.length">{{ activeServices }} of {{ services.data.value.length }} active</small>
          </div>
          <ResourceState :pending="services.pending.value" :error="services.error.value" @retry="services.refresh">
            <ul v-if="services.data.value?.length" class="service-grid" aria-label="System services">
              <li v-for="service in services.data.value" :key="service.service" class="service-chip">
                <span class="service-dot" :class="service.status === 'active' ? 'success' : service.status === 'failed' ? 'danger' : 'warning'" aria-hidden="true" />
                <div><strong>{{ service.service === 'mariadb' ? 'MySQL / MariaDB' : service.service }}</strong><small>{{ service.status }}</small></div>
              </li>
            </ul>
            <p v-else>No services reported.</p>
          </ResourceState>
        </section>

        <Card class="activity-card" aria-labelledby="recent-activity-title">
          <div class="section-heading dashboard-card-heading">
            <h3 id="recent-activity-title" class="actions"><Activity :size="17" aria-hidden="true" /> Recent activity</h3>
            <RouterLink :to="{ name: 'audit-log' }">View audit log</RouterLink>
          </div>
          <ResourceState :pending="activity.pending.value" :error="activity.error.value" @retry="activity.refresh">
            <ol v-if="timeline?.length" class="activity-list">
              <li v-for="entry in timeline" :key="entry.id">
                <span class="activity-icon"><component :is="entry.icon" :size="15" aria-hidden="true" /></span>
                <div class="activity-entry">
                  <div><strong>{{ entry.action }}</strong><small v-if="entry.target" class="activity-target">{{ entry.target }}</small></div>
                  <time v-if="entry.dateTime" :datetime="entry.dateTime" :title="entry.absolute">{{ entry.relative }}</time>
                  <small v-else>—</small>
                </div>
              </li>
            </ol>
            <EmptyState v-else title="No recent activity." />
          </ResourceState>
        </Card>
      </div>
    </div>
  </section>
</template>
