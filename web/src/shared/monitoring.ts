import { formatNumber } from './format'
import { t } from './i18n'

import type { components } from './api/schema'

const names: Record<string, string> = {
  get 'cpu.total'() { return t('cpuAllCores') },
  get 'load.1m'() { return t('load1Minute') },
  get 'load.5m'() { return t('load5Minutes') },
  get 'load.15m'() { return t('load15Minutes') },
}
const directions: Record<string, string> = { get read() { return t('read') }, get write() { return t('write') }, get rx() { return t('receive') }, get tx() { return t('transmit') } }

export function describeMetric(key: string) {
  if (Object.hasOwn(names, key)) return names[key]
  if (key.startsWith('cpu.core.')) return t('cpuCoreValue', { value: key.slice('cpu.core.'.length) })
  const capacity = /^(memory|swap|disk\.space\.(.+)|disk\.inodes\.(.+))\.(used|total|percent)$/.exec(key)
  if (capacity) {
    const [, kind, space, inodes, measurement] = capacity
    const label = space ? t('diskSpaceSpace', { space }) : inodes ? t('inodesInodes', { inodes }) : kind === 'memory' ? t('memory') : t('swap')
    return `${label} · ${{ percent: t('utilization'), used: t('used'), total: t('total') }[measurement]}`
  }
  const rate = /^(disk\.io|network)\.(.+)\.(read|write|rx|tx)_(.+)_per_s$/.exec(key)
  if (rate) {
    const [, kind, device, direction, unit] = rate
    return t('valueDeviceValue2UnitS', { value: kind === 'disk.io' ? t('diskIO') : t('network'), device, value2: directions[direction], unit })
  }
  return key
}

export function formatMetric(key: string, value: number) {
  if (key.startsWith('cpu.') || key.endsWith('.percent')) return `${formatNumber(value, { maximumFractionDigits: 2 })}%`
  if (key.endsWith('_bytes_per_s') || /^(memory|swap|disk\.space\..+)\.(used|total)$/.test(key)) {
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', t('pib'), t('eib')]
    let i = 0
    while (value >= 1024 && i < units.length - 1) {
      value /= 1024
      i++
    }
    return `${formatNumber(value, { maximumFractionDigits: 2 })} ${units[i]}${key.endsWith('_per_s') ? '/s' : ''}`
  }
  return `${formatNumber(value, { maximumFractionDigits: 2 })}${key.endsWith('_per_s') ? '/s' : ''}`
}

export function contiguousPoints(points: components['schemas']['MetricPoint'][], step: number) {
  const runs: (typeof points)[] = []
  for (const point of points) {
    const run = runs.at(-1)
    const last = run?.at(-1)
    if (last && point.at - last.at <= step) run?.push(point)
    else runs.push([point])
  }
  return runs
}
