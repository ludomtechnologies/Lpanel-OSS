// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick, type Component } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import { browserLabel, dateBounds, relativeTime } from '../src/admin/activity'
import { protectionStatus } from '../src/admin/guard-dashboard'
import AdminLoginLogsView from '../src/admin/views/AdminLoginLogsView.vue'
import AuditLogView from '../src/admin/views/AuditLogView.vue'
import GuardDashboardView from '../src/admin/views/GuardDashboardView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { renderer, TestNode } from './renderer'

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

async function mount(view: Component, respond: (url: URL) => Response) {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const document = Object.assign(new EventTarget(), { hidden: false })
  vi.stubGlobal('document', document)
  const requests: URL[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = new URL((input as Request).url)
    requests.push(url)
    return respond(url)
  })
  const app = renderer.createApp(view)
  app.provide(panelApiKey, createPanelApi('admin', 'https://admin.example.test'))
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/', component: view }, { path: '/sites', name: 'sites', component: view }],
  })
  app.use(createPinia()).use(router)
  await router.push('/')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return { root, requests, document }
}

test('audit viewer opens key-value changes and preserves its applied filter while paging', async () => {
  const { root, requests } = await mount(AuditLogView, (url) => {
    if (url.searchParams.has('before_id')) return Response.json({ items: [], next_before_id: null })
    return Response.json({ next_before_id: '1', items: [{
      id: 1, user_id: 2, actor: 'Morgan Price', action: 'site.create', target: 'site:24',
      ip: '192.0.2.15', created_at: '2026-12-17T08:00:00Z',
      details: { before: { state: 'pending' }, after: { state: 'active' }, revision: 4 },
    }] })
  })
  await vi.waitFor(() => expect(root.content).toContain('Morgan Price'))
  const detail = root.findAll('button').find(node => node.props['aria-label'] === 'Details for site.create event 1')
  detail?.click()
  await nextTick()
  expect(detail?.props['aria-expanded']).toBe(true)
  for (const text of ['Before', 'After', 'Metadata', 'pending', 'active', 'Copy JSON']) expect(root.content).toContain(text)
  expect(root.findAll('a').find(link => link.content === 'site:24')?.props.href).toBe('/sites?site=24')
  const input = root.findAll('input').find(node => node.props.placeholder === 'Name or ID')!
  input.value = 'Morgan'
  input.dispatchEvent(new Event('input'))
  const form = root.findAll('form')[0]
  ;(form.props.onSubmit as (event: Event) => void)(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(requests.at(-1)?.searchParams.get('actor')).toBe('Morgan'))
  await vi.waitFor(() => expect(root.content).toContain('Next'))
  root.button('Next').click()
  await vi.waitFor(() => expect(root.content).toContain('No audit events found'))
  expect(requests.at(-1)?.searchParams.get('actor')).toBe('Morgan')
  expect(requests.at(-1)?.searchParams.get('before_id')).toBe('1')
})

test('login log shows repeated failures and can retry a failed request', async () => {
  let fail = true
  const { root } = await mount(AdminLoginLogsView, (url) => {
    if (url.pathname.endsWith('/summary')) return Response.json({ failed: 7, unique_ips: 2, throttled: 1, approximate: false })
    if (fail) return new Response(null, { status: 503 })
    return Response.json({ next_before_id: null, items: [{
      id: '7', principal: 'morgan@example.test', source: 'panel', occurred_at: '2026-12-17T08:00:00Z',
      ip: '198.51.100.25', success: false, throttle_scope: 'pair', recent_ip_failures: 7,
      attempt_count: 1, user_agent: 'Mozilla/5.0 (Windows NT 10.0) Chrome/130.0',
    }] })
  })
  await vi.waitFor(() => expect(root.content).toContain('Could not load sign-in events.'))
  expect(root.content).toContain('Throttled sources')
  fail = false
  root.button('Retry').click()
  await vi.waitFor(() => expect(root.content).toContain('Chrome · Windows'))
  expect(root.content).toContain('7 failures in 24h')
  expect(root.findAll('tr').some(row => row.props.class === 'log-repeated')).toBe(true)
})

test('Guard polls visible tabs, renders an empty threat history, and suspends polling while hidden', async () => {
  vi.useFakeTimers()
  const { root, requests, document } = await mount(GuardDashboardView, (url) => {
    if (url.pathname.endsWith('/policy')) return Response.json({ scheduled: true, on_upload: true, quarantine: ['high'], retention_days: 30 })
    if (url.pathname.endsWith('/accounts')) return Response.json({ items: [], next_after: null })
    return Response.json({
      last_scan: null, active: [], queued: 0, files_24h: 0, files_7d: 0, threats: 0, quarantined: 0,
      restored: 0, days: [], accounts: [], rules: [], activity: [],
    })
  })
  await vi.waitFor(() => expect(root.content).toContain('Protected'))
  expect(root.content).toContain('No threats found')
  expect(root.findAll('button').find(button => button.props.id === 'scan-account')?.props.disabled).toBe(true)
  const polls = () => requests.filter(url => url.pathname.endsWith('/dashboard')).length
  const initial = polls()
  await vi.advanceTimersByTimeAsync(3_100)
  expect(polls()).toBeGreaterThan(initial)
  document.hidden = true
  document.dispatchEvent(new Event('visibilitychange'))
  const before = polls()
  await vi.advanceTimersByTimeAsync(10_000)
  expect(polls()).toBe(before)
  document.hidden = false
  document.dispatchEvent(new Event('visibilitychange'))
  await vi.waitFor(() => expect(polls()).toBe(before + 1))
})

test('range presets, browser labels, and protection reflect recorded states', () => {
  expect(dateBounds('7d', '', '', Date.UTC(2026, 11, 17))).toEqual({ since: '2026-12-10T00:00:00.000Z' })
  const custom = dateBounds('custom', '2026-12-17', '2026-12-17')
  expect(Date.parse(custom.until!) - Date.parse(custom.since!)).toBe(86_400_000)
  expect(relativeTime('2026-12-17T12:00:00Z', Date.UTC(2026, 11, 17, 12, 5))).toBe('5 minutes ago')
  expect(browserLabel('Mozilla (iPhone) AppleWebKit CriOS/1 Safari/1')).toBe('Chrome · iOS')
  expect(browserLabel(null)).toBe('—')
  const policy = { scheduled: true, on_upload: false, quarantine: [], retention_days: 30 }
  expect(protectionStatus(policy, false, false).label).toBe('Detect-only')
  expect(protectionStatus(policy, true, false).label).toBe('At risk')
  expect(protectionStatus({ ...policy, scheduled: false }, false, false).label).toBe('Disabled')
})
