import { t } from '../shared/i18n'

import { computed, onMounted, onScopeDispose, ref, shallowRef, watch } from 'vue'

import { useAdminApi } from './api'
import { graphData, loadStatus, metricPoints, rootDiskMetric, type Samples } from './dashboard'
import { useResource } from './resource'

type Window = NonNullable<NonNullable<Parameters<ReturnType<typeof useAdminApi>['dashboardSamples']>[1]>['window']>
type Snapshot = { server: string; window: Window; samples: Samples }

const interval = 15_000

function mergeSamples(previous: Samples | undefined, next: Samples): Samples {
  if (!previous || previous.network !== next.network || previous.disk !== next.disk || previous.step !== next.step) return next
  const from = next.buckets[0]?.at ?? Infinity
  return { ...next, buckets: [
    ...previous.buckets.filter(({ at }) => at >= next.start && at < from),
    ...next.buckets,
  ] }
}

export function useDashboardMonitoring({ breakdown = false } = {}) {
  const api = useAdminApi()
  const server = ref('panel')
  const autoRefresh = ref(true)
  const period = ref<Window>('live')
  const trafficDevice = ref('')
  const diskDevice = ref('')
  const servers = useResource(api.monitoringServers, () => t('couldNotLoadMonitoringServers'), { keepDataOnError: true })
  const nodes = useResource(api.servers, () => t('couldNotLoadJoinedServers'))
  const serverOptions = computed(() => {
    const reported = servers.data.value ?? [{ key: 'panel', label: t('panelServer') }]
    return [...reported.map(item => item.key === 'panel' && item.label === 'Panel server'
      ? { ...item, label: t('panelServer') } : item), ...(nodes.data.value?.items ?? []).filter(({ id }) =>
      !reported.some(({ key }) => key === 'node:' + id),
    ).map(({ id, name }) => ({ key: 'node:' + id, label: name }))]
  })
  const recent = shallowRef<Snapshot>()
  const history = shallowRef<Snapshot>()
  const liveError = ref('')
  const historyError = ref('')
  const pending = ref(true)
  const live = computed(() => recent.value?.server === server.value ? recent.value.samples : undefined)
  const chartSamples = computed(() => {
    if (period.value === 'live') return live.value
    return history.value?.server === server.value && history.value.window === period.value ? history.value.samples : undefined
  })
  const values = computed(() => live.value?.latest ?? {})
  const load = computed(() => loadStatus(values.value['load.1m'], live.value?.cores))
  const trends = computed(() => {
    const samples = live.value
    if (!samples) return
    const disk = metricPoints(samples, rootDiskMetric)
    const flatDisk = disk.length > 1 && disk.every(({ value }) => Math.round(value * 10) === Math.round(disk[0].value * 10))
    const diskIo = flatDisk && samples.disk ? samples.buckets.flatMap(({ at, values }) => {
      const read = values['disk.io.' + samples.disk + '.read_bytes_per_s']
      const write = values['disk.io.' + samples.disk + '.write_bytes_per_s']
      return read !== undefined && write !== undefined ? [{ at, value: read + write }] : []
    }) : []
    const showDiskIo = diskIo.length > 1 && diskIo.some(({ value }) => value > 0)
    return {
      start: samples.start,
      step: samples.step,
      load: metricPoints(samples, 'load.1m').flatMap(({ at, value }) => {
        const status = loadStatus(value, samples.cores)
        return status ? [{ at, value: status.percent }] : []
      }),
      cpu: metricPoints(samples, 'cpu.total'),
      memory: metricPoints(samples, 'memory.percent'),
      disk: showDiskIo ? diskIo : disk,
      showDiskIo,
    }
  })
  const graphs = computed(() => {
    const samples = chartSamples.value
    if (!samples) return
    return {
      cpu: graphData(samples, [[t('cpuUsage'), 'cpu.total']]),
      memory: graphData(samples, [[t('memoryUsage'), 'memory.percent']]),
      traffic: samples.network ? graphData(samples, [
        [t('in2'), 'network.' + samples.network + '.rx_bytes_per_s'], [t('out'), 'network.' + samples.network + '.tx_bytes_per_s'],
      ]) : undefined,
      disk: samples.disk ? graphData(samples, [
        [t('read'), 'disk.io.' + samples.disk + '.read_bytes_per_s'], [t('write'), 'disk.io.' + samples.disk + '.write_bytes_per_s'],
      ]) : undefined,
    }
  })
  const now = ref(Date.now())
  const receivedAt = ref(now.value)
  const waitingSince = ref(now.value)
  const age = computed(() => live.value?.sampled_at == null ? undefined
    : Math.max(0, live.value.end - live.value.sampled_at + Math.floor((now.value - receivedAt.value) / 1000)))
  const stale = computed(() => (age.value ?? (now.value - waitingSince.value) / 1000) > 60)
  const chartError = computed(() => period.value === 'live' ? liveError.value : historyError.value)

  let request: AbortController | undefined
  let timer: ReturnType<typeof globalThis.setInterval> | undefined
  let nextPoll = 0

  async function refresh() {
    if (globalThis.document?.hidden) return
    request?.abort()
    const controller = request = new globalThis.AbortController()
    const { signal } = controller
    const source = server.value
    const window = period.value
    nextPoll = Date.now() + interval
    liveError.value = historyError.value = ''
    pending.value = true

    async function read(range: Window, previous: Samples | undefined, known: Samples | undefined) {
      const network = trafficDevice.value || known?.network || undefined
      const disk = diskDevice.value || known?.disk || undefined
      const baseline = previous && previous.network === (network ?? null) && previous.disk === (disk ?? null) ? previous : undefined
      const after = baseline?.buckets.at(-1)?.at
      const samples = await api.dashboardSamples(source, { window: range, network, disk, after, breakdown: breakdown && range === 'live' ? true : undefined },
        globalThis.AbortSignal.any([signal, globalThis.AbortSignal.timeout(10_000)]))
      return mergeSamples(baseline, samples)
    }

    try {
      const samples = await read('live', live.value, live.value)
      if (signal.aborted) return
      receivedAt.value = now.value = Date.now()
      recent.value = { server: source, window: 'live', samples }
    } catch {
      if (signal.aborted) return
      liveError.value = t('couldNotRefreshLiveReadings')
    }

    if (window !== 'live') {
      try {
        const previous = history.value?.server === source && history.value.window === window ? history.value.samples : undefined
        const samples = await read(window, previous, live.value)
        if (signal.aborted) return
        history.value = { server: source, window, samples }
      } catch {
        if (signal.aborted) return
        historyError.value = t('couldNotRefreshResourceHistory')
      }
    }
    pending.value = false
    request = undefined
  }

  watch(server, () => {
    waitingSince.value = Date.now()
    trafficDevice.value = diskDevice.value = ''
  })
  watch([server, period, trafficDevice, diskDevice], () => { void refresh() })

  function poll() {
    now.value = Date.now()
    if (autoRefresh.value && now.value >= nextPoll && !request) {
      if (!servers.pending.value) void servers.refresh()
      void refresh()
    }
  }

  function visibilityChanged() {
    if (globalThis.document?.hidden) {
      globalThis.clearInterval(timer)
      timer = undefined
      request?.abort()
      request = undefined
      return
    }
    if (timer === undefined) {
      timer = globalThis.setInterval(poll, 1000)
      nextPoll = 0
    }
    poll()
  }

  watch(autoRefresh, (enabled) => { if (enabled) { nextPoll = 0; poll() } })

  onMounted(() => {
    globalThis.document?.addEventListener('visibilitychange', visibilityChanged)
    globalThis.addEventListener?.('focus', visibilityChanged)
    visibilityChanged()
  })
  onScopeDispose(() => {
    globalThis.document?.removeEventListener('visibilitychange', visibilityChanged)
    globalThis.removeEventListener?.('focus', visibilityChanged)
    globalThis.clearInterval(timer)
    request?.abort()
  })

  return { server, period, serverOptions, values, load, trends, live, liveError, graphs, trafficDevice, diskDevice,
    age, stale, pending, chartError, refresh, autoRefresh, servers, receivedAt }
}
