// @vitest-environment vue-renderer

import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import type { Component } from 'vue'

import MonitoringView from '../src/admin/views/MonitoringView.vue'
import UptimeView from '../src/panel/views/UptimeView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { i18n, loadLocale, t } from '../src/shared/i18n'
import { contiguousPoints, formatMetric } from '../src/shared/monitoring'
import { renderer, TestNode } from './renderer'

afterEach(() => {
  i18n.global.locale.value = 'en'
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

async function mount(view: Component, role: 'admin' | 'client', respond: (url: URL) => Response) {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const requests: URL[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = new URL((input as Request).url)
    requests.push(url)
    return respond(url)
  })
  const app = renderer.createApp(view)
  app.provide(panelApiKey, createPanelApi(role, 'https://panel.example.test'))
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/', name: 'sites', component: view }, { path: '/services', name: 'services', component: view }],
  })
  app.use(router)
  await router.push('/')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return { root, requests }
}

function choose(select: TestNode, value: string) {
  for (const option of select.options) option.selected = option.value === value
  select.dispatchEvent(new Event('change'))
}

test('the admin switches servers, metric series, and history windows', async () => {
  const { root, requests } = await mount(MonitoringView, 'admin', (url) => {
    if (url.pathname === '/api/admin/monitoring/servers') return Response.json([
      { key: 'panel', label: 'Panel server', sampled_at: 300, live: true, alerts: [] },
      { key: 'node:01', label: 'Web node', sampled_at: 300, live: true, alerts: ['Memory'] },
      { key: 'node:02', label: 'Panel server', sampled_at: 300, live: true, alerts: [] },
    ])
    if (url.pathname.endsWith('/samples')) return Response.json({
      step: 15, start: 0, end: 300, sampled_at: 300, cores: 4,
      latest: { 'cpu.total': 30, 'network.eth0.rx_bytes_per_s': 1280 },
      interfaces: ['eth0'], disks: [], network: 'eth0', disk: null,
      buckets: [{ at: 285, values: { 'cpu.total': 30 } }, { at: 300, values: { 'cpu.total': 31 } }],
    })
    if (url.pathname.startsWith('/api/admin/monitoring/servers/')) return Response.json({
      step: 15, start: 0, end: 300,
      metric: url.searchParams.get('metric') || 'cpu.total',
      latest: { 'cpu.total': 30, 'network.eth0.rx_bytes_per_s': 1280 },
      points: [{ at: 285, value: 30 }, { at: 300, value: 31 }],
    })
    return Response.json({ month: '2026-12', sites: [], services: [], next_before_id: null })
  })
  await vi.waitFor(() => expect(root.content).toContain('30%'))
  const [server] = root.findAll('select')
  choose(server, 'node:01')
  await vi.waitFor(() => expect(requests.some((url) => /node(?::|%3A)01\/samples/.test(url.pathname))).toBe(true))
  await vi.waitFor(() => expect(root.content).toContain('Memory above threshold'))
  root.button('7 days').click()
  const metric = root.findAll('select').find(select => select.options.some(option => option.value === 'network.eth0.rx_bytes_per_s'))
  expect(metric).toBeDefined()
  choose(metric!, 'network.eth0.rx_bytes_per_s')
  await vi.waitFor(() => expect(requests.some(url => url.searchParams.get('metric') === 'network.eth0.rx_bytes_per_s'
    && url.searchParams.get('window') === '7d')).toBe(true))
  await vi.waitFor(() => expect(root.findAll('canvas')[0]?.props['aria-label']).toContain('Network · eth0 · Receive bytes/s'))
  await loadLocale('fil')
  i18n.global.locale.value = 'fil'
  const label = (key: string) => server.options.find(option => option.value === key)?.content
  await vi.waitFor(() => expect(label('panel')).toBe(t('panelServer')))
  expect(label('node:02')).toBe('Panel server')
})

test('the client sees monthly coverage and opens only the selected site incident log', async () => {
  const { root, requests } = await mount(UptimeView, 'client', (url) => {
    if (url.pathname === '/api/client/sites/9007199254740993/uptime/incidents') return Response.json({
      items: [{ started_at: 300, ended_at: 360, recovery_observed: true, reason: 'HTTP 503' }],
      next_before: null,
    })
    expect(url.pathname).toBe('/api/client/sites/uptime')
    return Response.json({
      month: url.searchParams.get('month'), services: [], next_before_id: null,
      sites: [{
        key: 'site:9007199254740993', label: 'alice.example.test', status: 'up', checked_at: 360,
        uptime_percent: 95, observed_seconds: 1200, downtime_seconds: 60,
      }],
    })
  })
  await vi.waitFor(() => expect(root.content).toContain('95.00%'))
  expect(root.content).toContain('20 min')
  const [month] = root.findAll('select')
  const previous = month.options[1].value
  choose(month, previous)
  await vi.waitFor(() => expect(requests.at(-1)?.searchParams.get('month')).toBe(previous))
  await vi.waitFor(() => expect(root.content).toContain('View incidents'))
  root.button('View incidents').click()
  await vi.waitFor(() => expect(root.content).toContain('HTTP 503'))
  expect(requests.at(-1)?.pathname).toContain('/9007199254740993/')
})

test('chart gaps separate missing samples and byte rates retain a readable unit', () => {
  expect(contiguousPoints([{ at: 10, value: 0 }, { at: 25, value: 1 }, { at: 55, value: 2 }], 15).map((run) => run.length)).toEqual([2, 1])
  expect(formatMetric('network.eth0.rx_bytes_per_s', 1280)).toMatch(/1[.,]25 KiB\/s/)
})
