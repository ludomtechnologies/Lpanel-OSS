import { i18n } from './i18n'

const dateOptions: Intl.DateTimeFormatOptions = {
  year: 'numeric', month: 'numeric', day: 'numeric',
  hour: 'numeric', minute: 'numeric', second: 'numeric',
}

export function panelDate(value: string) {
  // The panel database stores UTC. Its older rows carry no timezone suffix.
  return new Date(/^(?:\d{4}-\d{2}-\d{2})$|(?:Z|[+-]\d\d:\d\d)$/i.test(value) ? value : `${value}Z`)
}

export function formatDate(value: string | Date | number | null | undefined, options = dateOptions) {
  if (value == null || value === '') return '—'
  const date = typeof value === 'string' ? panelDate(value) : value
  if (!Number.isFinite(typeof date === 'number' ? date : date.valueOf())) return '—'
  return new Intl.DateTimeFormat(i18n.global.locale.value, options).format(date)
}

export function formatNumber(value: number | bigint, options?: Intl.NumberFormatOptions) {
  return new Intl.NumberFormat(i18n.global.locale.value, options).format(value)
}

export function formatMinorUnits(value: bigint) {
  const whole = value / 100n
  const fraction = value < 0 ? -(value % 100n) : value % 100n
  const formatter = new Intl.NumberFormat(i18n.global.locale.value, {
    minimumFractionDigits: 2, maximumFractionDigits: 2,
  })
  return formatter.formatToParts(value < 0 && whole === 0n ? -0 : whole)
    .map(part => part.type === 'fraction'
      ? formatNumber(fraction, { minimumIntegerDigits: 2, useGrouping: false })
      : part.value).join('')
}

export function formatRelativeTime(value: string | Date | number, now = Date.now()) {
  const date = typeof value === 'string' ? panelDate(value) : value
  const seconds = Math.round((Number(date) - now) / 1_000)
  if (!Number.isFinite(seconds)) return '—'
  const formatter = new Intl.RelativeTimeFormat(i18n.global.locale.value, { numeric: 'auto' })
  const age = Math.abs(seconds)
  if (age < 60) return formatter.format(seconds, 'second')
  if (age < 3600) return formatter.format(Math.trunc(seconds / 60), 'minute')
  if (age < 86400) return formatter.format(Math.trunc(seconds / 3600), 'hour')
  return formatter.format(Math.trunc(seconds / 86400), 'day')
}
