import { t } from '../shared/i18n'

export const weekdayLabels = () => [t('sunday'), t('monday'), t('tuesday'), t('wednesday'), t('thursday'), t('friday'), t('saturday')]
type Frequency = 'hour' | 'day' | 'week'

export function readSchedule(value: string): { type: Frequency | 'custom'; time: string; day: number } {
  const [minute, hour, monthDay, month, day, extra] = value.trim().split(/\s+/)
  const validMinute = /^[0-5]?\d$/.test(minute ?? '')
  if (!validMinute || monthDay !== '*' || month !== '*' || extra) return { type: 'custom', time: '09:00', day: 1 }
  const minutes = String(Number(minute)).padStart(2, '0')
  if (hour === '*' && day === '*') return { type: 'hour', time: `00:${minutes}`, day: 1 }
  if (!/^(?:[01]?\d|2[0-3])$/.test(hour ?? '')) return { type: 'custom', time: '09:00', day: 1 }
  const time = `${String(Number(hour)).padStart(2, '0')}:${minutes}`
  if (day === '*') return { type: 'day', time, day: 1 }
  if (/^[0-6]$/.test(day ?? '')) return { type: 'week', time, day: Number(day) }
  return { type: 'custom', time, day: 1 }
}

export function scheduleExpression(type: Frequency, time: string, day: number) {
  const [hour, minute] = time.split(':').map(Number)
  return `${minute} ${type === 'hour' ? '*' : hour} * * ${type === 'week' ? day : '*'}`
}
