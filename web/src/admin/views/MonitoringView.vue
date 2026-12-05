<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef, watch } from 'vue'

import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import Badge from '../../shared/components/StatusPill.vue'
import UptimeReport from '../../shared/components/UptimeReport.vue'
import { describeMetric, formatMetric } from '../../shared/monitoring'
import { useResource } from '../../shared/resource'
import { useAdminApi } from '../api'

const api = useAdminApi()
const period = ref<'1h' | '24h' | '7d' | '30d'>('1h')
const server = ref('panel')
const metric = ref('')
const windows = [
  { value: '1h', label: 'Last hour' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
] as const
const servers = useResource(api.monitoringServers, 'Could not load monitoring servers.', { keepDataOnError: true })
const chart = shallowRef<typeof import('../../shared/components/MonitoringChart.vue')['default']>()
const history = useResource(
  async (signal) => {
    const [view, data] = await Promise.all([
      import('../../shared/components/MonitoringChart.vue'),
      api.metricHistory(server.value, period.value, metric.value || undefined, signal),
    ])
    chart.value = view.default
    return data
  },
  'Could not load metrics.',
  { keepDataOnError: true },
)
const chosenServer = computed(() => servers.data.value?.find(({ key }) => key === server.value))
const options = computed(() => {
  const keys = Object.keys(history.data.value?.latest ?? {})
  if (metric.value && !keys.includes(metric.value)) keys.push(metric.value)
  return keys.map((key) => ({ key, label: describeMetric(key) }))
    .sort((a, b) => a.label.localeCompare(b.label, undefined, { numeric: true }))
})
const gauges = computed(() => {
  const values = history.data.value?.latest ?? {}
  return ['cpu.total', 'memory.percent', 'swap.percent', 'disk.space.root /.percent', 'load.1m']
    .filter((key) => Object.hasOwn(values, key))
    .map((key) => ({ key, label: describeMetric(key), value: formatMetric(key, values[key]) }))
})
const loaded = ref(false)
watch([server, period, metric], () => {
  loaded.value = false
  void history.refresh()
})
watch(history.data, () => { loaded.value = history.data.value !== null })

function changeServer() {
  metric.value = ''
}
function refresh() {
  if (!servers.pending.value) void servers.refresh()
  if (!history.pending.value) void history.refresh()
}
let timer: ReturnType<typeof globalThis.setInterval> | undefined
onMounted(() => { timer = globalThis.setInterval(refresh, 15000) })
onScopeDispose(() => { globalThis.clearInterval(timer) })
</script>

<template>
  <section class="monitoring-page">
    <PageHeader title="Monitoring" description="Track server resources, service health, and site uptime." />
    <section class="admin-surface monitoring-card" aria-labelledby="server-metrics">
      <div class="section-heading">
        <h2 id="server-metrics">Server metrics</h2>
        <button type="button" :disabled="history.pending.value || servers.pending.value" @click="refresh">Refresh metrics</button>
      </div>
      <ResourceState :pending="servers.pending.value && !servers.data.value" :error="servers.error.value" @retry="servers.refresh">
        <div class="monitoring-filters">
          <label class="field">Server
            <select v-model="server" @change="changeServer">
              <option v-for="item in servers.data.value" :key="item.key" :value="item.key">{{ item.label }}</option>
            </select>
          </label>
          <label class="field">Period
            <select v-model="period">
              <option v-for="window in windows" :key="window.value" :value="window.value">{{ window.label }}</option>
            </select>
          </label>
          <label class="field">Metric
            <select v-model="metric" :disabled="!loaded || !options.length">
              <option value="">Default metric</option>
              <option v-for="item in options" :key="item.key" :value="item.key">{{ item.label }}</option>
            </select>
          </label>
        </div>
        <div v-if="chosenServer" class="actions">
          <Badge :tone="chosenServer.live ? 'success' : 'warning'">{{ chosenServer.live ? 'Live' : 'Awaiting samples' }}</Badge>
          <span v-if="chosenServer.sampled_at">Last sample {{ new Date(chosenServer.sampled_at * 1000).toLocaleString() }}</span>
          <Badge v-for="alert in chosenServer.alerts" :key="alert" tone="warning">{{ alert }} above threshold</Badge>
        </div>
      </ResourceState>
      <ResourceState :pending="history.pending.value && !loaded" :error="history.error.value" @retry="history.refresh">
        <template v-if="loaded && history.data.value">
          <dl v-if="gauges.length" class="monitoring-gauges">
            <div v-for="gauge in gauges" :key="gauge.key">
              <dt>{{ gauge.label }}</dt>
              <dd>{{ gauge.value }}</dd>
            </div>
          </dl>
          <component :is="chart" :history="history.data.value" />
        </template>
      </ResourceState>
    </section>
    <div class="admin-surface monitoring-card">
      <UptimeReport :load="api.uptimeReport" :load-incidents="api.uptimeIncidents" />
    </div>
  </section>
</template>

<style scoped>
.monitoring-page { display: grid; gap: 1rem; }
.monitoring-card { padding: clamp(1rem, 2vw, 1.5rem); }
.monitoring-filters, .monitoring-gauges { display: flex; flex-wrap: wrap; gap: 1rem; margin: 1rem 0; }
.monitoring-filters > * { min-width: min(12rem, 100%); max-width: 100%; }
.monitoring-filters select { width: 100%; }
.monitoring-gauges > div { flex: 1 1 10rem; }
.monitoring-gauges dd { margin: 0; font-size: 1.4rem; font-weight: 600; }
</style>
