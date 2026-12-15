<script setup lang="ts">
import { Box, ChartNoAxesCombined, Clock, FolderOpen, Globe, HardDrive, LockKeyhole } from '@lucide/vue'
import { computed } from 'vue'

import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import UsageBar from '../../shared/components/UsageBar.vue'
import { formatMetric } from '../../shared/monitoring'
import { appLabels } from '../../shared/quick-apps'
import { formatDate, useResource } from '../../shared/resource'
import { useClientApi, type ClientSchema } from '../api'
import { siteRoute } from '../site-tabs'

const props = defineProps<{ site: ClientSchema['SiteView']; account: ClientSchema['ClientAccountView'] }>()
const api = useClientApi()
const active = computed(() => props.account.status === 'active')
const ready = computed(() => props.site.pending_action === null)
const backups = useResource(api.backups, 'Could not load backups.')
const archives = computed(() => backups.data.value?.find(({ id }) =>
  id === (props.account.id_exact ?? String(props.account.id)),
)?.backups.slice(0, 3) ?? [])
const apps = useResource((signal) => api.installedApps(props.site.id, signal), 'Could not load installed apps.')
const month = new Date().toISOString().slice(0, 7)
const uptime = useResource(async (signal) => (await api.siteUptimeReport(props.site.id, month, signal)).sites[0],
  'Could not load site uptime.')
const backupStatus = { queued: 'Queued', running: 'In progress', ok: 'Ready', failed: 'Failed' } as const
const uptimeStatus = { up: 'Online', down: 'Offline', unknown: 'Awaiting a check' } as const
</script>

<template>
  <div class="site-overview">
    <section class="client-surface overview-summary">
      <h3>Website at a glance</h3>
      <dl class="site-summary">
        <div><dt>Status</dt><dd><StatusPill :tone="active && ready ? 'success' : 'warning'">{{ !ready ? 'Change in progress' : active ? 'Ready to use' : 'Ask your provider to activate hosting' }}</StatusPill></dd></div>
        <div>
          <dt>Security certificate (HTTPS)</dt>
          <dd>
            <RouterLink :to="siteRoute(site.id, 'ssl')">{{ site.ssl_enabled ? 'Secure browsing is on' : site.ssl_pending ? 'We’re requesting a free certificate' : 'Set up secure browsing' }}</RouterLink>
            <small v-if="site.ssl_enabled && site.certificate_expires_at" class="certificate-expiry">Expires {{ formatDate(site.certificate_expires_at) }}</small>
          </dd>
        </div>
        <div><dt>PHP version</dt><dd><RouterLink :to="siteRoute(site.id, 'runtime')">{{ site.php_version }}</RouterLink></dd></div>
        <div><dt>Website addresses</dt><dd><RouterLink :to="siteRoute(site.id, 'domains')">{{ 1 + site.aliases.length + site.pointers.length }} attached</RouterLink></dd></div>
      </dl>
      <h3>Quick actions</h3>
      <div class="actions">
        <RouterLink class="button-link primary" :to="siteRoute(site.id, 'files')"><FolderOpen :size="16" aria-hidden="true" />Open file manager</RouterLink>
        <RouterLink class="button-link" :to="{ name: 'connect-domain', query: { site: site.id } }"><Globe :size="16" aria-hidden="true" />Connect domain</RouterLink>
        <RouterLink class="button-link" :to="siteRoute(site.id, 'ssl')"><LockKeyhole :size="16" aria-hidden="true" />Manage HTTPS</RouterLink>
        <RouterLink class="button-link" :to="siteRoute(site.id, 'apps')"><Box :size="16" aria-hidden="true" />Manage apps</RouterLink>
      </div>
    </section>

    <section class="client-surface">
      <div class="section-heading"><h3><ChartNoAxesCombined :size="17" aria-hidden="true" />Hosting account usage</h3></div>
      <div v-if="account.plan" class="account-usage">
        <UsageBar v-if="account.disk_used_mb != null" label="Disk space" :used="account.disk_used_mb" :limit="account.plan.disk_mb" unit="MiB" />
        <UsageBar v-if="account.bandwidth_used_gb != null" label="Monthly bandwidth" :used="account.bandwidth_used_gb" :limit="account.plan.bandwidth_gb" unit="GB" />
        <UsageBar label="Sites" :used="account.site_count" :limit="account.plan.max_sites" />
        <UsageBar label="Databases" :used="account.database_count" :limit="account.plan.max_databases" />
      </div>
      <p v-if="account.disk_used_mb == null || account.bandwidth_used_gb == null" class="context-note">
        {{ account.disk_used_mb == null && account.bandwidth_used_gb == null ? 'Disk and bandwidth readings are unavailable.' : account.disk_used_mb == null ? 'Disk usage is unavailable.' : 'Bandwidth usage is unavailable.' }}
      </p>
    </section>

    <section class="client-surface">
      <div class="section-heading">
        <h3><Clock :size="17" aria-hidden="true" />Site uptime</h3>
        <RouterLink :to="siteRoute(site.id, 'uptime')">View uptime report</RouterLink>
      </div>
      <ResourceState :pending="uptime.pending.value" :error="uptime.error.value" @retry="uptime.refresh">
        <template v-if="uptime.data.value">
          <div class="uptime-reading">
            <strong v-if="uptime.data.value.uptime_percent != null">{{ uptime.data.value.uptime_percent.toFixed(2) }}%</strong>
            <StatusPill :tone="uptime.data.value.status === 'up' ? 'success' : uptime.data.value.status === 'down' ? 'danger' : undefined">{{ uptimeStatus[uptime.data.value.status] }}</StatusPill>
          </div>
          <p v-if="uptime.data.value.uptime_percent != null" class="context-note">Uptime this month (UTC)</p>
          <p v-else class="context-note">No uptime measurements this month.</p>
        </template>
        <p v-else>No uptime measurements this month.</p>
      </ResourceState>
    </section>

    <section class="client-surface">
      <div class="section-heading">
        <h3><HardDrive :size="17" aria-hidden="true" />Recent account backups</h3>
        <RouterLink :to="siteRoute(site.id, 'backups')">Manage backups</RouterLink>
      </div>
      <ResourceState :pending="backups.pending.value" :error="backups.error.value" @retry="backups.refresh">
        <ul v-if="archives.length" class="overview-list">
          <li v-for="archive in archives" :key="archive.id">
            <div><strong>{{ formatDate(archive.created_at) }}</strong><small v-if="archive.size_bytes != null">{{ formatMetric('disk.space.backup.used', archive.size_bytes) }}</small></div>
            <StatusPill :tone="archive.status === 'ok' ? 'success' : archive.status === 'failed' ? 'danger' : 'info'">{{ backupStatus[archive.status] }}</StatusPill>
          </li>
        </ul>
        <p v-else>No backups for this hosting account.</p>
      </ResourceState>
    </section>

    <section class="client-surface">
      <div class="section-heading">
        <h3><Box :size="17" aria-hidden="true" />Installed apps</h3>
        <RouterLink :to="siteRoute(site.id, 'apps')">View apps</RouterLink>
      </div>
      <ResourceState :pending="apps.pending.value" :error="apps.error.value" @retry="apps.refresh">
        <ul v-if="apps.data.value?.length" class="overview-list">
          <li v-for="app in apps.data.value.slice(0, 4)" :key="app.path">
            <div><strong>{{ appLabels[app.app] }}</strong><small>{{ app.path === '/' ? 'Website root' : app.path }}</small></div>
            <span class="badge">{{ app.version }}</span>
          </li>
        </ul>
        <p v-else>No apps listed for this site.</p>
      </ResourceState>
      <RouterLink v-if="site.app_install_job_id" :to="{ name: 'job', params: { id: site.app_install_job_id } }">Installation job</RouterLink>
    </section>
  </div>
</template>

<style scoped>
.site-overview { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1rem; }
.site-overview .client-surface { min-width: 0; margin: 0; }
.overview-summary { grid-column: 1 / -1; }
.overview-summary .actions { margin-top: .55rem; }
.site-overview h3 { display: flex; align-items: center; gap: .4rem; }
.site-overview h3 svg { color: var(--link); flex: none; }
.site-overview .section-heading { margin-bottom: .65rem; }
.site-overview p:last-child { margin-bottom: 0; }
.site-overview small, .context-note { color: var(--muted); }
.certificate-expiry { display: block; font-weight: 400; }
.context-note { font-size: var(--text-sm); margin-top: .65rem; }
.uptime-reading { display: flex; align-items: baseline; gap: .65rem; flex-wrap: wrap; }
.uptime-reading strong { font-size: 1.85rem; line-height: 1.25; font-variant-numeric: tabular-nums; }
.overview-list { list-style: none; padding: 0; margin: 0; }
.overview-list li { display: flex; justify-content: space-between; align-items: center; gap: .45rem; padding-block: .45rem; }
.overview-list li + li { border-top: 1px solid var(--border); }
.overview-list small { display: block; overflow-wrap: anywhere; }
@media (max-width: 700px) { .site-overview { grid-template-columns: minmax(0, 1fr); } }
</style>
