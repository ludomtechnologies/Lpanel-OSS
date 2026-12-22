<script setup lang="ts">
import { adminStatus } from '../status'
import { formatDate, formatRelativeTime } from '../../shared/format'
import { t } from '../../shared/i18n'

import { Activity, Cpu, HardDrive, MemoryStick, Network, RefreshCw, Server } from '@lucide/vue'
import { computed, ref, watch } from 'vue'

import DataTable from '../../shared/components/DataTable.vue'
import MonitoringChart from '../../shared/components/MonitoringChart.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import StatusPill from '../../shared/components/StatusPill.vue'
import UptimeReport from '../../shared/components/UptimeReport.vue'
import { describeMetric, formatMetric } from '../../shared/monitoring'
import { useResource } from '../../shared/resource'
import { useAdminApi } from '../api'
import DashboardSparkline from '../components/DashboardSparkline.vue'
import DashboardTrend from '../components/DashboardTrend.vue'
import { metricPoints, rootDiskMetric } from '../dashboard'
import { useDashboardMonitoring } from '../dashboard-monitoring'
import { settingsRead } from '../settings-form'

const api = useAdminApi()
const { server, period, serverOptions, values, trends, live, liveError, graphs, trafficDevice, diskDevice,
  age, stale, pending, chartError, refresh, autoRefresh, servers, receivedAt } = useDashboardMonitoring({ breakdown: true })
const sampleAge = computed(() => {
  const sample = live.value?.sampled_at
  return sample ? formatRelativeTime(sample * 1000, (sample + (age.value ?? 0)) * 1000) : ''
})
const periods = computed(() => [
  ['live', t('live')], ['1h', t('count1Hour')], ['24h', t('count24Hours')], ['7d', t('count7Days')], ['30d', t('count30Days')],
] as const)
const services = useResource(settingsRead(api.managedServices), () => t('couldNotLoadPanelServices'), { keepDataOnError: true })
const chosenServer = computed(() => servers.data.value?.find(({ key }) => key === server.value))
const metric = ref('')
const explorer = useResource((signal) => metric.value
  ? api.metricHistory(server.value, period.value === 'live' ? '1h' : period.value, metric.value, signal)
  : Promise.resolve(null), () => t('couldNotLoadMetricHistory'))
watch([server, period, metric], () => {
  explorer.data.value = null
  void explorer.refresh()
})
watch(server, () => { metric.value = '' })
const readings = (key: string) => values.value[key] === undefined ? '—' : formatMetric(key, values.value[key])
const networkKeys = computed(() => live.value?.network ? ['rx', 'tx'].map((direction) => `network.${live.value?.network}.${direction}_bytes_per_s`) : [])
const networkReading = computed(() => {
  if (networkKeys.value.length !== 2 || networkKeys.value.some((key) => values.value[key] === undefined)) return '—'
  return formatMetric('network.total_bytes_per_s', networkKeys.value.reduce((sum, key) => sum + values.value[key], 0))
})
const networkTrend = computed(() => {
  if (!live.value || networkKeys.value.length !== 2) return []
  const [rx, tx] = networkKeys.value
  return live.value.buckets.flatMap(({ at, values }) => values[rx] !== undefined && values[tx] !== undefined ? [{ at, value: values[rx] + values[tx] }] : [])
})
const tiles = computed(() => [
  { label: 'CPU', icon: Cpu, reading: readings('cpu.total'), detail: live.value?.cores ? t('coresCores', { cores: live.value.cores }) : t('allCores'), points: trends.value?.cpu },
  { label: t('memory'), icon: MemoryStick, reading: readings('memory.percent'), detail: `${readings('memory.used')} / ${readings('memory.total')}`, points: trends.value?.memory },
  { label: t('diskSpace'), icon: HardDrive, reading: readings(rootDiskMetric), detail: t('rootFilesystem'), points: live.value && metricPoints(live.value, rootDiskMetric) },
  { label: t('load'), icon: Activity, reading: readings('load.1m'), detail: t('count1MinuteAverage'), points: live.value && metricPoints(live.value, 'load.1m'), rate: true },
  { label: t('network'), icon: Network, reading: networkReading.value, detail: live.value?.network ?? t('noActiveInterface'), points: networkTrend.value, rate: true },
])
const filesystems = computed(() => Object.keys(values.value).filter((key) => key.startsWith('disk.space.') && key.endsWith('.percent'))
  .map((key) => ({ name: key.slice(11, -8), percent: readings(key) })))
const metricCatalog = useResource(settingsRead((signal) => api.metricHistory(server.value, '1h', undefined, signal)),
  () => t('couldNotLoadTheMetricCatalog'))
watch(server, () => {
  metricCatalog.data.value = null
  void metricCatalog.refresh()
})
const metricOptions = computed(() => [...new Set([...Object.keys(values.value), ...Object.keys(metricCatalog.data.value?.latest ?? {})])]
  .sort((a, b) => describeMetric(a).localeCompare(describeMetric(b))))
watch(receivedAt, () => {
  if (server.value === 'panel' && !services.pending.value) void services.refresh()
})

function reload() {
  if (!servers.pending.value) void servers.refresh()
  if (server.value === 'panel' && !services.pending.value) void services.refresh()
  void refresh()
}
</script>

<template>
  <section class="monitoring-page">
    <PageHeader :title="t('monitoring')" :description="t('resourceUsageDeviceActivityAndServiceHealth')">
      <button type="button" :disabled="pending" @click="reload"><RefreshCw :size="16" aria-hidden="true" /> {{ t('refresh') }}</button>
    </PageHeader>
    <section class="admin-surface monitoring-toolbar" :aria-label="t('monitoringControls')">
      <label class="field">{{ t('server') }}
        <select v-model="server"><option v-for="item in serverOptions" :key="item.key" :value="item.key">{{ item.label }}</option></select>
      </label>
      <div class="segmented monitor-periods" role="group" :aria-label="t('timeRange')">
        <button v-for="[key, label] in periods" :key="key" type="button" :aria-pressed="period === key" @click="period = key">{{ label }}</button>
      </div>
      <div class="monitor-freshness">
        <label><input v-model="autoRefresh" type="checkbox" role="switch"> {{ t('autoRefresh') }}</label>
        <small v-if="live?.sampled_at" :title="formatDate(live.sampled_at * 1000)">{{ t('lastSampleTime', { time: sampleAge }) }}</small>
        <small v-else>{{ t('awaitingFirstSample') }}</small>
      </div>
    </section>
    <ResourceState :pending="false" :error="servers.error.value" @retry="servers.refresh">
      <div class="actions" v-if="stale || chosenServer?.alerts.length">
        <StatusPill v-if="stale" tone="warning">{{ live?.sampled_at ? t('samplesDelayed') : t('awaitingSamples') }}</StatusPill>
        <StatusPill v-for="alert in chosenServer?.alerts" :key="alert" tone="warning">{{ t('alertAboveThreshold', { alert }) }}</StatusPill>
      </div>
    </ResourceState>
    <ResourceState :pending="pending && !live" :error="liveError" @retry="refresh">
      <div v-if="live" class="monitor-kpis">
        <DashboardSparkline v-for="tile in tiles" :key="tile.label" :label="tile.label" :reading="tile.reading" :detail="tile.detail"
          :description="t('labelTrendForTheLast15Minutes', { label: tile.label })" :points="tile.points" :start="trends?.start" :step="trends?.step" :rate="tile.rate" />
      </div>
    </ResourceState>
    <ResourceState :pending="pending && !graphs" :error="chartError" @retry="refresh">
      <div class="monitor-charts">
        <article class="admin-surface monitor-chart">
          <h2>{{ t('cpuUtilization') }}</h2><DashboardTrend :title="t('cpuUtilization')" unit="%" :data="graphs?.cpu" />
        </article>
        <article class="admin-surface monitor-chart">
          <h2>{{ t('memoryUtilization') }}</h2><DashboardTrend :title="t('memoryUtilization')" unit="%" :data="graphs?.memory" />
        </article>
        <article class="admin-surface monitor-chart">
          <h2>{{ t('networkThroughput') }}</h2>
          <label v-if="live?.interfaces.length" class="field monitor-device">{{ t('interface') }}
            <select :value="trafficDevice || live.network" @change="trafficDevice = ($event.target as globalThis.HTMLSelectElement).value">
              <option v-for="item in live.interfaces" :key="item">{{ item }}</option>
            </select>
          </label>
          <DashboardTrend :title="t('networkThroughput')" unit="Mbit/s" :data="graphs?.traffic" />
        </article>
        <article class="admin-surface monitor-chart">
          <h2>{{ t('diskThroughput') }}</h2>
          <label v-if="live?.disks.length" class="field monitor-device">{{ t('device') }}
            <select :value="diskDevice || live.disk" @change="diskDevice = ($event.target as globalThis.HTMLSelectElement).value">
              <option v-for="item in live.disks" :key="item">{{ item }}</option>
            </select>
          </label>
          <DashboardTrend :title="t('diskThroughput')" unit="MB/s" :data="graphs?.disk" />
        </article>
      </div>
    </ResourceState>
    <div class="monitor-charts">
      <section class="admin-surface" aria-labelledby="monitor-disks">
        <h2 id="monitor-disks">{{ t('disksAndFilesystems') }}</h2>
        <DataTable v-if="live?.disks.length" :label="t('diskDevices')" :rows="live.disks" compact v-slot="{ rows }">
          <thead><tr><th scope="col">{{ t('device') }}</th><th scope="col">{{ t('read') }}</th><th scope="col">{{ t('write') }}</th></tr></thead>
          <tbody><tr v-for="name in rows" :key="name"><th scope="row"><code>{{ name }}</code></th>
            <td :data-label="t('read')">{{ readings(`disk.io.${name}.read_bytes_per_s`) }}</td><td :data-label="t('write')">{{ readings(`disk.io.${name}.write_bytes_per_s`) }}</td>
          </tr></tbody>
        </DataTable>
        <p v-else>{{ t('noDiskReadingsReported') }}</p>
        <dl v-if="filesystems.length" class="monitor-filesystems">
          <template v-for="item in filesystems" :key="item.name"><dt>{{ item.name }}</dt><dd>{{ t('percentUsed', { percent: item.percent }) }}</dd></template>
        </dl>
      </section>
      <section class="admin-surface" aria-labelledby="monitor-network">
        <h2 id="monitor-network">{{ t('networkInterfaces') }}</h2>
        <DataTable v-if="live?.interfaces.length" :label="t('networkInterfaces')" :rows="live.interfaces" compact v-slot="{ rows }">
          <thead><tr><th scope="col">{{ t('device') }}</th><th scope="col">{{ t('receive') }}</th><th scope="col">{{ t('transmit') }}</th></tr></thead>
          <tbody><tr v-for="name in rows" :key="name"><th scope="row"><code>{{ name }}</code></th>
            <td :data-label="t('receive')">{{ readings(`network.${name}.rx_bytes_per_s`) }}</td><td :data-label="t('transmit')">{{ readings(`network.${name}.tx_bytes_per_s`) }}</td>
          </tr></tbody>
        </DataTable>
        <p v-else>{{ t('noInterfaceReadingsReported') }}</p>
      </section>
    </div>
    <section class="admin-surface" aria-labelledby="monitor-services">
      <div class="section-heading"><h2 id="monitor-services">{{ server === 'panel' ? t('panelServices') : t('nodeHealth') }}</h2><RouterLink v-if="server === 'panel'" :to="{ name: 'services' }">{{ t('manageServices') }}</RouterLink></div>
      <ResourceState v-if="server === 'panel'" :pending="services.pending.value && !services.data.value" :error="services.error.value" @retry="services.refresh">
        <ul v-if="services.data.value?.services.length" class="monitor-services">
          <li v-for="service in services.data.value.services" :key="service.service">
            <Server :size="16" aria-hidden="true" /><strong>{{ service.service }}</strong>
            <StatusPill :tone="service.status === 'active' ? 'success' : service.status === 'failed' ? 'danger' : undefined">{{ adminStatus(service.status) }}</StatusPill>
          </li>
        </ul>
        <p v-else>{{ t('noManagedServiceReadingsReported') }}</p>
      </ResourceState>
      <p v-else><StatusPill :tone="chosenServer?.live ? 'success' : 'warning'">{{ chosenServer?.live ? t('reportingSamples') : t('awaitingSamples') }}</StatusPill> {{ t('serviceChecksAreAvailableForThePanelServer') }}</p>
    </section>
    <section class="admin-surface">
      <h2>{{ t('exploreMetrics') }}</h2>
      <ResourceState :pending="metricCatalog.pending.value && !metricOptions.length" :error="metricCatalog.error.value" @retry="metricCatalog.refresh">
        <label class="field monitor-device">{{ t('metric') }}
        <select v-model="metric"><option value="">{{ t('chooseAMetric') }}</option><option v-for="key in metricOptions" :key="key" :value="key">{{ describeMetric(key) }}</option></select>
      </label>
      </ResourceState>
      <ResourceState v-if="metric" :pending="explorer.pending.value" :error="explorer.error.value" @retry="explorer.refresh">
        <MonitoringChart v-if="explorer.data.value" :history="explorer.data.value" />
      </ResourceState>
    </section>
    <div class="admin-surface"><UptimeReport :load="api.uptimeReport" :load-incidents="api.uptimeIncidents" /></div>
  </section>
</template>

<style scoped>
.monitoring-page { display: grid; gap: var(--space-4); }
.monitoring-page :deep(.page-header), .monitoring-page .admin-surface { margin-bottom: 0; }
.monitoring-toolbar { display: flex; gap: var(--space-3) var(--space-5); flex-wrap: wrap; align-items: end; }
.monitoring-toolbar .field { margin: 0; }
.monitoring-toolbar select { min-width: min(11rem, 100%); }
.monitor-periods { flex-wrap: wrap; }
.monitor-freshness { display: grid; gap: var(--space-1); margin-inline-start: auto; }
.monitor-freshness small { color: var(--muted); }
.monitor-kpis, .monitor-services { display: grid; gap: var(--space-3); grid-template-columns: repeat(auto-fit, minmax(min(100%, 9rem), 1fr)); }
.monitor-kpis :deep(.status-reading) { background: var(--surface); }
.monitor-charts { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--space-4); }
@media (max-width: 900px) { .monitor-charts { grid-template-columns: minmax(0, 1fr); } }
.monitor-chart { display: flex; flex-direction: column; gap: var(--space-2); min-height: 16rem; }
.monitor-chart :deep(.trend-frame) { min-height: 11rem; }
.monitor-device { max-width: 19rem; }
.monitor-services { margin: var(--space-3) 0 0; padding: 0; list-style: none; grid-template-columns: repeat(auto-fit, minmax(min(100%, 13rem), 1fr)); }
.monitor-services li { display: flex; align-items: center; flex-wrap: wrap; gap: var(--space-2); padding: var(--space-2); background: var(--subtle); border: 1px solid var(--border); border-radius: var(--radius-control); }
.monitor-services .badge { margin-inline-start: auto; }
.monitor-filesystems { display: grid; grid-template-columns: 1fr auto; gap: var(--space-1); margin-bottom: 0; overflow-wrap: anywhere; }
.monitor-filesystems dd { margin: 0; font-variant-numeric: tabular-nums; }
</style>
