import { computed, ref } from 'vue'

import { panelDate } from '../shared/resource'

export const dateRanges = [
  { value: '', label: 'Any time' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
  { value: 'custom', label: 'Custom dates' },
] as const

export function dateBounds(range: string, first: string, last: string, now = Date.now()) {
  if (range === 'custom') {
    const since = first ? new Date(first + 'T00:00:00') : undefined
    const until = last ? new Date(last + 'T00:00:00') : undefined
    if (until) until.setDate(until.getDate() + 1)
    return { since: since?.toISOString(), until: until?.toISOString() }
  }
  const days = { '24h': 1, '7d': 7, '30d': 30 }[range]
  return days ? { since: new Date(now - days * 86_400_000).toISOString() } : {}
}

export function relativeTime(date: string, now = Date.now()) {
  const seconds = Math.round((panelDate(date).getTime() - now) / 1_000)
  if (!Number.isFinite(seconds)) return '—'
  const format = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' })
  if (Math.abs(seconds) < 60) return format.format(seconds, 'second')
  if (Math.abs(seconds) < 3600) return format.format(Math.trunc(seconds / 60), 'minute')
  if (Math.abs(seconds) < 86400) return format.format(Math.trunc(seconds / 3600), 'hour')
  return format.format(Math.trunc(seconds / 86400), 'day')
}

export function initials(name: string) {
  return name.trim().split(/\s+/).slice(0, 2).map((part) => Array.from(part)[0]?.toUpperCase() ?? '').join('')
}

export function browserLabel(agent: string | null | undefined) {
  if (!agent) return '—'
  const browser = /Edg(?:A|iOS)?\//.test(agent) ? 'Edge'
    : /OPR\/|Opera\//.test(agent) ? 'Opera'
      : /Firefox\/|FxiOS\//.test(agent) ? 'Firefox'
        : /Chrome\/|CriOS\//.test(agent) ? 'Chrome'
          : /Safari\//.test(agent) ? 'Safari' : null
  const os = /iPhone|iPad|iPod/.test(agent) ? 'iOS'
    : /Android/.test(agent) ? 'Android'
      : /Windows/.test(agent) ? 'Windows'
        : /Macintosh|Mac OS X/.test(agent) ? 'macOS'
          : /Linux/.test(agent) ? 'Linux' : null
  return [browser, os].filter(Boolean).join(' · ') || 'Unknown agent'
}

export function useLogPages() {
  const cursors = ref<string[]>([])
  const expanded = ref<string>()
  const before = computed(() => cursors.value.at(-1))
  function move(next?: string | null) {
    expanded.value = undefined
    if (next) cursors.value.push(next)
    else cursors.value.pop()
  }
  function reset() {
    expanded.value = undefined
    cursors.value = []
  }
  function toggle(id: string) {
    expanded.value = expanded.value === id ? undefined : id
  }
  return { cursors, expanded, before, move, reset, toggle }
}

const targetRoutes: Record<string, string> = {
  account: 'accounts', site: 'sites', order: 'orders', job: 'jobs',
  plan: 'plans', node: 'servers', user: 'clients',
}

export function auditTarget(target: string, details?: Record<string, unknown> | null) {
  if (/^job:[1-9][0-9]{0,18}$/.test(target)) return { name: 'job', params: { id: target.slice(4) } }
  if (/^site:[1-9][0-9]*$/.test(target)) return { name: 'sites', query: { site: target.slice(5) } }
  if (/^account:[1-9][0-9]*$/.test(target)) return { name: 'accounts', query: { account: target.slice(8) } }
  if (target.startsWith('guard:')) {
    const account = details?.account_id
    return typeof account === 'number' || typeof account === 'string'
      ? { name: 'guard', query: { account: String(account) } } : { name: 'guard' }
  }
  const match = /^([a-z]+):([1-9][0-9]*|[a-f0-9]{32})$/.exec(target)
  const name = match && Object.hasOwn(targetRoutes, match[1]) && targetRoutes[match[1]]
  return name ? { name } : undefined
}
