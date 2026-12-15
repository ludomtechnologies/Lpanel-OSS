import { computed, onMounted, onScopeDispose, ref, watch } from 'vue'

import { useAdminApi } from './api'
import { graphData, graphMetrics, loadStatus } from './dashboard'
import { useResource } from './resource'

export function useDashboardMonitoring() {
  const api = useAdminApi()
  const server = ref('panel')
  const period = ref<'1h' | '24h' | '7d'>('1h')
  const servers = useResource(api.monitoringServers, 'Could not load monitoring servers.', { keepDataOnError: true })
  const nodes = useResource(api.servers, 'Could not load joined servers.')
  const serverOptions = computed(() => {
    const reported = servers.data.value ?? [{ key: 'panel', label: 'Panel server', live: false }]
    return [...reported, ...(nodes.data.value?.items ?? []).filter(({ id, name }) =>
      !reported.some(({ key, label }) => key === id || key === `node:${id}` || label === name),
    ).map(({ id, name }) => ({ key: `node:${id}`, label: name, live: false }))]
  })
  const selected = computed(() => servers.data.value?.find(({ key }) => key === server.value))
  const latest = useResource(async (signal) => {
    if (server.value !== 'panel' && !selected.value) return null
    return { server: server.value, values: (await api.metricHistory(server.value, '1h', undefined, signal)).latest }
  }, 'Could not load current usage. Try refreshing the dashboard.', { keepDataOnError: true })
  const values = computed(() => latest.data.value?.server === server.value ? latest.data.value?.values ?? {} : {})
  const load = computed(() => loadStatus(values.value['load.1m'], Object.keys(values.value).filter((key) => /^cpu\.core\.\d+$/.test(key)).length))
  const traffic = computed(() => graphMetrics(values.value, 'traffic'))
  const disks = computed(() => graphMetrics(values.value, 'disk'))
  const trafficDevice = ref('')
  const diskDevice = ref('')
  const selectedTraffic = computed(() => traffic.value.find(({ device }) => device === trafficDevice.value) ?? traffic.value[0])
  const selectedDisk = computed(() => disks.value.find(({ device }) => device === diskDevice.value) ?? disks.value[0])
  const chartKey = computed(() => [server.value, period.value, selectedTraffic.value?.device, selectedDisk.value?.device].join('|'))

  const history = useResource(async (signal) => {
    const key = chartKey.value
    const current = server.value
    const window = period.value
    const loadGraph = async (keys: string[], labels: string[]) =>
      graphData(await Promise.all(keys.map((metric) => api.metricHistory(current, window, metric, signal))), labels)
    if (current !== 'panel' && !selected.value) return { key }
    const [cpu, memory, traffic, disk] = await Promise.all([
      loadGraph(['cpu.total'], ['CPU usage']),
      loadGraph(['memory.percent'], ['Memory usage']),
      loadGraph(selectedTraffic.value?.keys ?? [], ['In', 'Out']),
      loadGraph(selectedDisk.value?.keys ?? [], ['Read', 'Write']),
    ])
    return { key, cpu, memory, traffic, disk }
  }, 'Could not load monitoring history. Choose a period or try again.', { keepDataOnError: true })
  const graphs = computed(() => history.data.value?.key === chartKey.value ? history.data.value : undefined)
  watch([server, () => selected.value?.key], latest.refresh)
  watch([chartKey, () => selected.value?.key], history.refresh)
  let timer: ReturnType<typeof globalThis.setInterval> | undefined
  let count = 0
  onMounted(() => {
    timer = globalThis.setInterval(() => {
      if (!servers.pending.value) void servers.refresh()
      if (!latest.pending.value) void latest.refresh()
      if (++count % 3 === 0 && !history.pending.value) void history.refresh()
    }, 10_000)
  })
  onScopeDispose(() => globalThis.clearInterval(timer))

  return { server, period, serverOptions, selected, values, load, latest, history, graphs, traffic, disks, trafficDevice, diskDevice, selectedTraffic, selectedDisk }
}
