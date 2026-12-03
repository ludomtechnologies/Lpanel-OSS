<script setup lang="ts">
import { Activity, ArrowUpRight, ClipboardList, Database, Globe, KeyRound, Server } from '@lucide/vue'
import { computed } from 'vue'
import { RouterLink } from 'vue-router'

import { useAdminApi, type AdminSchema } from '../api'
import { formatDate, useResource } from '../resource'
import { licenseStateLabel, useLicense } from '../license'
import Badge from '../../shared/components/StatusPill.vue'
import Card from '../../shared/components/PanelCard.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import StatTile from '../../shared/components/StatTile.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'

const api = useAdminApi()
const license = useLicense()
const accounts = useResource(api.accounts, 'Could not load account totals.')
const sites = useResource(api.sites, 'Could not load site totals.')
const databases = useResource(api.databases, 'Could not load database totals.')
const orders = useResource((signal) => api.orders(undefined, signal), 'Could not load pending orders.')
const activity = useResource(async (signal) => (await api.auditLog(undefined, signal)).items.slice(0, 5), 'Could not load recent activity.')
const pendingOrders = computed(() => orders.data.value?.items.filter(({ status }) => status === 'pending').length)

const tiles = computed(() => {
  const orderPage = orders.data.value
  const pending = pendingOrders.value
  const state = license.data.value?.state

  return [
    { label: 'Accounts', value: accounts.data.value?.length, resource: accounts, icon: Server, to: 'accounts' },
    { label: 'Sites', value: sites.data.value?.length, resource: sites, icon: Globe, to: 'sites' },
    { label: 'Databases', value: databases.data.value?.length, resource: databases, icon: Database, to: 'databases' },
    {
      label: 'Pending orders',
      value: pending != null && orderPage?.next_before_id && pending > 0 ? `${pending}+` : pending,
      hint: orderPage?.next_before_id ? 'Latest page only' : undefined,
      resource: orders, icon: ClipboardList, to: 'orders',
    },
    { label: 'License', value: state && licenseStateLabel[state], resource: license, icon: KeyRound, to: 'license' },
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

function uptime(seconds: number | null) {
  if (seconds == null) return '—'
  return `${Math.floor(seconds / 86400)}d ${Math.floor(seconds / 3600) % 24}h ${Math.floor(seconds / 60) % 60}m`
}
</script>

<template>
  <section>
    <div class="section-heading">
      <h2>Dashboard</h2>
      <RouterLink class="button-link" :to="{ name: 'updates' }">Updates <ArrowUpRight :size="15" aria-hidden="true" /></RouterLink>
    </div>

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
        :icon="tile.icon"
      >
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

    <div class="dashboard-grid">
      <section class="admin-surface">
        <h3>System information</h3>
        <ResourceState :pending="system.pending.value" :error="system.error.value" @retry="system.refresh">
          <template v-if="system.data.value">
            <dl class="admin-details">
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

      <section class="admin-surface">
        <h3>Service status</h3>
        <ResourceState :pending="services.pending.value" :error="services.error.value" @retry="services.refresh">
          <dl v-if="services.data.value?.length" class="admin-details">
            <template v-for="service in services.data.value" :key="service.service">
              <dt>{{ service.service }}</dt>
              <dd><Badge :tone="service.status === 'active' ? 'success' : 'warning'">{{ service.status }}</Badge></dd>
            </template>
          </dl>
          <p v-else>No services reported.</p>
        </ResourceState>
      </section>
    </div>

    <Card class="activity-card" aria-labelledby="recent-activity-title">
      <div class="section-heading">
        <h3 id="recent-activity-title" class="actions"><Activity :size="17" aria-hidden="true" /> Recent activity</h3>
        <RouterLink :to="{ name: 'audit-log' }">View audit log</RouterLink>
      </div>
      <ResourceState :pending="activity.pending.value" :error="activity.error.value" @retry="activity.refresh">
        <ul v-if="activity.data.value?.length" class="activity-list">
          <li v-for="entry in activity.data.value" :key="entry.id">
            <span><strong>{{ entry.action }}</strong> <span v-if="entry.target" class="activity-target">{{ entry.target }}</span></span>
            <small>{{ formatDate(entry.created_at) }}</small>
          </li>
        </ul>
        <EmptyState v-else title="No recent activity." />
      </ResourceState>
    </Card>
  </section>
</template>
