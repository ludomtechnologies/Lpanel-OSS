<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink } from 'vue-router'

import { useAdminApi, type AdminSchema } from '../api'
import { useResource } from '../resource'
import ResourceState from '../../shared/components/ResourceState.vue'

const api = useAdminApi()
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
      <RouterLink :to="{ name: 'updates' }">Updates</RouterLink>
    </div>

    <div v-if="updates.data.value?.status?.state === 'available'" class="admin-banner">
      <span>Lpanel {{ updates.data.value.status.latest }} is available.</span>
      <RouterLink :to="{ name: 'updates' }">View update</RouterLink>
    </div>

    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <section v-if="checklist.some(({ done }) => !done)" class="admin-surface setup-checklist">
        <h3>Get ready for clients</h3>
        <ul>
          <li v-for="item in checklist" :key="item.label">
            <RouterLink :to="item.to">{{ item.label }}</RouterLink>
            <span class="status" :class="{ healthy: item.done }">{{ item.done ? 'Complete' : 'To do' }}</span>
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
              <dd><span class="status" :class="{ healthy: service.status === 'active' }">{{ service.status }}</span></dd>
            </template>
          </dl>
          <p v-else>No services reported.</p>
        </ResourceState>
      </section>
    </div>
  </section>
</template>
