import type { components } from './api/schema'

const names: Record<string, string> = {
  'cpu.total': 'CPU · All cores',
  'load.1m': 'Load · 1 minute',
  'load.5m': 'Load · 5 minutes',
  'load.15m': 'Load · 15 minutes',
}
const directions: Record<string, string> = { read: 'Read', write: 'Write', rx: 'Receive', tx: 'Transmit' }

export function describeMetric(key: string) {
  if (Object.hasOwn(names, key)) return names[key]
  if (key.startsWith('cpu.core.')) return `CPU · Core ${key.slice('cpu.core.'.length)}`
  const capacity = /^(memory|swap|disk\.space\.(.+)|disk\.inodes\.(.+))\.(used|total|percent)$/.exec(key)
  if (capacity) {
    const [, kind, space, inodes, measurement] = capacity
    const label = space ? `Disk space · ${space}` : inodes ? `Inodes · ${inodes}` : kind === 'memory' ? 'Memory' : 'Swap'
    return `${label} · ${{ percent: 'Utilization', used: 'Used', total: 'Total' }[measurement]}`
  }
  const rate = /^(disk\.io|network)\.(.+)\.(read|write|rx|tx)_(.+)_per_s$/.exec(key)
  if (rate) {
    const [, kind, device, direction, unit] = rate
    return `${kind === 'disk.io' ? 'Disk I/O' : 'Network'} · ${device} · ${directions[direction]} ${unit}/s`
  }
  return key
}

const number = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 })
export function formatMetric(key: string, value: number) {
  if (key.startsWith('cpu.') || key.endsWith('.percent')) return `${number.format(value)}%`
  if (key.endsWith('_bytes_per_s') || /^(memory|swap|disk\.space\..+)\.(used|total)$/.test(key)) {
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB']
    let i = 0
    while (value >= 1024 && i < units.length - 1) {
      value /= 1024
      i++
    }
    return `${number.format(value)} ${units[i]}${key.endsWith('_per_s') ? '/s' : ''}`
  }
  return `${number.format(value)}${key.endsWith('_per_s') ? '/s' : ''}`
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
