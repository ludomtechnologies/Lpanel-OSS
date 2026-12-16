import { readFileSync } from 'node:fs'
import { expect, test } from 'vitest'

import { adminChecklist, capacityCondition, chartValue, dashboardAttention, graphData, loadStatus, securityCondition, type Samples } from '../src/admin/dashboard'
import { registrarRecords } from '../src/panel/domain-flow'
import { restoreSummary } from '../src/panel/restore-flow'
import { readSchedule, scheduleExpression } from '../src/panel/schedule'
import { clientChecklist } from '../src/panel/tasks'
import { appRequest } from '../src/panel/website-flow'
import { ApiError } from '../src/shared/api/panel'
import { wizardError } from '../src/shared/wizard'

test('the admin shell removes the page width cap for the dashboard and lists', () => {
  const styles = readFileSync(new URL('../src/admin/styles.css', import.meta.url), 'utf8')
  expect(styles).toMatch(/\.admin \.page\s*\{\s*max-width:\s*none/)
})

test.each([[0, 'Smooth'], [39, 'Smooth'], [40, 'Normal'], [70, 'Busy'], [90, 'Heavy'], [200, 'Heavy']])('load at %i percent of CPU cores is %s', (percent, label) => {
  expect(loadStatus(percent / 25, 4)).toEqual({ percent, label })
})

test.each([[0, 'very-good'], [39, 'very-good'], [40, 'good'], [70, 'medium'], [90, 'critical']])('used capacity %i has condition %s', (value, state) => {
  expect(capacityCondition(value, 100)).toBe(state)
})

test('unavailable measurements stay unknown and security escalates each condition', () => {
  expect(loadStatus(2, 0)).toBeUndefined()
  expect(capacityCondition(undefined, 5)).toBeUndefined()
  expect(capacityCondition(0, 0)).toBe('very-good')
  expect(capacityCondition(1, 0)).toBe('critical')
  expect(securityCondition([], true)).toBe('very-good')
  expect(securityCondition([{ severity: 'low', status: 'detected' }], true)).toBe('good')
  expect(securityCondition([], false)).toBe('medium')
  expect(securityCondition([{ severity: 'medium', status: 'detected' }], true)).toBe('medium')
  expect(securityCondition([{ severity: 'high', status: 'detected' }], true)).toBe('critical')
  expect(securityCondition([{ severity: 'low', status: 'conflict' }], true)).toBe('critical')
  expect(securityCondition(undefined, true)).toBeUndefined()
})

test('graphs group corresponding traffic and disk rates, retain timestamps, and handle missing series', () => {
  const write = 'disk.io.sda.write_bytes_per_s'
  const keys: [string, string][] = [['Read', 'disk.io.sda.read_bytes_per_s'], ['Write', write]]
  const empty: Samples = { step: 15, start: 0, end: 60, latest: {}, cores: 0,
    network: null, disk: 'sda', interfaces: [], disks: ['sda'], sampled_at: null, buckets: [] }
  expect(graphData(empty, keys)).toBeUndefined()
  expect(graphData({ ...empty, buckets: [{ at: 30, values: { [write]: 4 } }], latest: { [write]: 4 } }, keys)).toEqual({
    start: 0, end: 60, step: 15, series: [
      { label: 'Read', latest: undefined, points: [] }, { label: 'Write', latest: 4, points: [{ at: 30, value: 4 }] },
    ],
  })
  expect(chartValue(2_887_500, 'Mbit/s')).toBe(23.1)
  expect(chartValue(1_275_000, 'Mbit/s')).toBe(10.2)
  expect(chartValue(7_300_000, 'MB/s')).toBe(7.3)
  expect(chartValue(1_800_000, 'MB/s')).toBe(1.8)
})

test('attention and checklists reflect false, complete, and unknown independently', () => {
  expect(dashboardAttention({}).length).toBe(0)
  const alerts = dashboardAttention({ certificates: 2, license: 'restricted', services: 1, failedUpdate: true, recovery: true, firewallPending: true })
  expect(alerts.map(({ to, action }) => [to, action])).toEqual([
    [{ name: 'firewall' }, 'Review firewall'], [{ name: 'updates' }, 'Review update'],
    [{ name: 'sites', query: { certificate: 'all' } }, 'Review certificates'], [{ name: 'license' }, 'Review license'],
    [{ name: 'services' }, 'Review services'], [{ name: 'services' }, 'Review services'],
  ])
  expect(clientChecklist({ site: true, domain: false, https: true, email: false }).map(({ done }) => done)).toEqual([true, false, true, false, undefined])
  expect(adminChecklist({ email: true, plan: true, firewall: false, scan: true, updates: true, runtimes: false }).map(({ done }) => done))
    .toEqual([true, true, undefined, false, true, false, true, undefined])
})

test('advanced schedules round-trip while simple schedules supply complete expressions', () => {
  expect(scheduleExpression('week', '08:30', 4)).toBe('30 8 * * 4')
  expect(readSchedule('30 8 * * 4')).toEqual({ type: 'week', time: '08:30', day: 4 })
  expect(readSchedule('*/5 * * * *').type).toBe('custom')
  expect(scheduleExpression('hour', '00:20', 1)).toBe('20 * * * *')
})

test('workflow summaries, record types, and errors reflect supported server operations', () => {
  expect(restoreSummary('avery', 'Monday')).toContain('Matching files are overwritten')
  expect(restoreSummary('avery', 'Monday', 'blog')).toContain('Restore blog for avery from Monday')
  expect(registrarRecords({ domain: 'site.test', aliases: ['www.site.test'], pointers: [] }, '2001:db8::1'))
    .toEqual(['site.test', 'www.site.test'].map((name) => ({ name, type: 'AAAA', value: '2001:db8::1' })))
  expect(wizardError(new ApiError(429, 'unfriendly'), 'Check your choices.')).toContain('Wait a few minutes')
  expect(appRequest('laravel', '^12.0', 'admin', 'owner@test.example')).toEqual({ app: 'laravel', version: '^12.0', path: '/' })
  expect(appRequest('wordpress', '6.8', 'admin', 'owner@test.example')).toEqual({
    app: 'wordpress', version: '6.8', path: '/', admin_user: 'admin', admin_email: 'owner@test.example',
  })
})
