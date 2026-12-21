<script setup lang="ts">
import { formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'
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
const backups = useResource(api.backups, t('couldNotLoadBackups'))
const archives = computed(() => backups.data.value?.find(({ id }) =>
  id === (props.account.id_exact ?? String(props.account.id)),
)?.backups.slice(0, 3) ?? [])
const apps = useResource((signal) => api.installedApps(props.site.id, signal), t('couldNotLoadInstalledApps'))
const month = new Date().toISOString().slice(0, 7)
const uptime = useResource(async (signal) => (await api.siteUptimeReport(props.site.id, month, signal)).sites[0],
  t('couldNotLoadSiteUptime'))
const backupStatus = { get queued() { return t('queued') }, get running() { return t('inProgress') }, get ok() { return t('ready') }, get failed() { return t('failed') } } as const
const uptimeStatus = { get up() { return t('online') }, get down() { return t('offline') }, get unknown() { return t('awaitingACheck') } } as const
</script>

<template>
  <div class="site-overview">
    <section class="client-surface overview-summary">
      <h3>{{ t('websiteAtAGlance') }}</h3>
      <dl class="site-summary">
        <div><dt>{{ t('status') }}</dt><dd><StatusPill :tone="active && ready ? 'success' : 'warning'">{{ !ready ? t('changeInProgress') : active ? t('readyToUse') : t('askYourProviderToActivateHosting') }}</StatusPill></dd></div>
        <div>
          <dt>{{ t('securityCertificateHttps') }}</dt>
          <dd>
            <RouterLink :to="siteRoute(site.id, 'ssl')">{{ site.ssl_enabled ? t('secureBrowsingIsOn') : site.ssl_pending ? t('wereRequestingAFreeCertificate') : t('setUpSecureBrowsing') }}</RouterLink>
            <small v-if="site.ssl_enabled && site.certificate_expires_at" class="certificate-expiry">{{ t('expiresFormatdate', { formatDate: formatDate(site.certificate_expires_at) }) }}</small>
          </dd>
        </div>
        <div><dt>{{ t('phpVersion') }}</dt><dd><RouterLink :to="siteRoute(site.id, 'runtime')">{{ site.php_version }}</RouterLink></dd></div>
        <div><dt>{{ t('websiteAddresses') }}</dt><dd><RouterLink :to="siteRoute(site.id, 'domains')">{{ t('lengthAttached', { length: 1 + site.aliases.length + site.pointers.length }) }}</RouterLink></dd></div>
      </dl>
      <h3>{{ t('quickActions') }}</h3>
      <div class="actions">
        <RouterLink class="button-link primary" :to="siteRoute(site.id, 'files')"><FolderOpen :size="16" aria-hidden="true" />{{ t('openFileManager') }}</RouterLink>
        <RouterLink class="button-link" :to="{ name: 'connect-domain', query: { site: site.id } }"><Globe :size="16" aria-hidden="true" />{{ t('connectDomain') }}</RouterLink>
        <RouterLink class="button-link" :to="siteRoute(site.id, 'ssl')"><LockKeyhole :size="16" aria-hidden="true" />{{ t('manageHttps') }}</RouterLink>
        <RouterLink class="button-link" :to="siteRoute(site.id, 'apps')"><Box :size="16" aria-hidden="true" />{{ t('manageApps') }}</RouterLink>
      </div>
    </section>

    <section class="client-surface">
      <div class="section-heading"><h3><ChartNoAxesCombined :size="17" aria-hidden="true" />{{ t('hostingAccountUsage') }}</h3></div>
      <div v-if="account.plan" class="account-usage">
        <UsageBar v-if="account.disk_used_mb != null" :label="t('diskSpace')" :used="account.disk_used_mb" :limit="account.plan.disk_mb" unit="MiB" />
        <UsageBar v-if="account.bandwidth_used_gb != null" :label="t('monthlyBandwidth')" :used="account.bandwidth_used_gb" :limit="account.plan.bandwidth_gb" unit="GB" />
        <UsageBar :label="t('sites')" :used="account.site_count" :limit="account.plan.max_sites" />
        <UsageBar :label="t('databases')" :used="account.database_count" :limit="account.plan.max_databases" />
      </div>
      <p v-if="account.disk_used_mb == null || account.bandwidth_used_gb == null" class="context-note">
        {{ account.disk_used_mb == null && account.bandwidth_used_gb == null ? t('diskAndBandwidthReadingsAreUnavailable') : account.disk_used_mb == null ? t('diskUsageIsUnavailable') : t('bandwidthUsageIsUnavailable') }}
      </p>
    </section>

    <section class="client-surface">
      <div class="section-heading">
        <h3><Clock :size="17" aria-hidden="true" />{{ t('siteUptime') }}</h3>
        <RouterLink :to="siteRoute(site.id, 'uptime')">{{ t('viewUptimeReport') }}</RouterLink>
      </div>
      <ResourceState :pending="uptime.pending.value" :error="uptime.error.value" @retry="uptime.refresh">
        <template v-if="uptime.data.value">
          <div class="uptime-reading">
            <strong v-if="uptime.data.value.uptime_percent != null">{{ formatNumber(uptime.data.value.uptime_percent / 100, { style: 'percent', minimumFractionDigits: 2, maximumFractionDigits: 2 }) }}</strong>
            <StatusPill :tone="uptime.data.value.status === 'up' ? 'success' : uptime.data.value.status === 'down' ? 'danger' : undefined">{{ uptimeStatus[uptime.data.value.status] }}</StatusPill>
          </div>
          <p v-if="uptime.data.value.uptime_percent != null" class="context-note">{{ t('uptimeThisMonthUtc') }}</p>
          <p v-else class="context-note">{{ t('noUptimeMeasurementsThisMonth') }}</p>
        </template>
        <p v-else>{{ t('noUptimeMeasurementsThisMonth') }}</p>
      </ResourceState>
    </section>

    <section class="client-surface">
      <div class="section-heading">
        <h3><HardDrive :size="17" aria-hidden="true" />{{ t('recentAccountBackups') }}</h3>
        <RouterLink :to="siteRoute(site.id, 'backups')">{{ t('manageBackups') }}</RouterLink>
      </div>
      <ResourceState :pending="backups.pending.value" :error="backups.error.value" @retry="backups.refresh">
        <ul v-if="archives.length" class="overview-list">
          <li v-for="archive in archives" :key="archive.id">
            <div><strong>{{ formatDate(archive.created_at) }}</strong><small v-if="archive.size_bytes != null">{{ formatMetric('disk.space.backup.used', archive.size_bytes) }}</small></div>
            <StatusPill :tone="archive.status === 'ok' ? 'success' : archive.status === 'failed' ? 'danger' : 'info'">{{ backupStatus[archive.status] }}</StatusPill>
          </li>
        </ul>
        <p v-else>{{ t('noBackupsForThisHostingAccount') }}</p>
      </ResourceState>
    </section>

    <section class="client-surface">
      <div class="section-heading">
        <h3><Box :size="17" aria-hidden="true" />{{ t('installedApps') }}</h3>
        <RouterLink :to="siteRoute(site.id, 'apps')">{{ t('viewApps') }}</RouterLink>
      </div>
      <ResourceState :pending="apps.pending.value" :error="apps.error.value" @retry="apps.refresh">
        <ul v-if="apps.data.value?.length" class="overview-list">
          <li v-for="app in apps.data.value.slice(0, 4)" :key="app.path">
            <div><strong>{{ appLabels[app.app] }}</strong><small>{{ app.path === '/' ? t('websiteRoot') : app.path }}</small></div>
            <span class="badge">{{ app.version }}</span>
          </li>
        </ul>
        <p v-else>{{ t('noAppsListedForThisSite') }}</p>
      </ResourceState>
      <RouterLink v-if="site.app_install_job_id" :to="{ name: 'job', params: { id: site.app_install_job_id } }">{{ t('installationJob') }}</RouterLink>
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
