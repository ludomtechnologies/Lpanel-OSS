// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick, type Component } from 'vue'

import ModSecurity from '../src/admin/views/ModSecurity.vue'
import WafView from '../src/panel/views/WafView.vue'
import { createPanelApi, panelApiKey, type PanelRole } from '../src/shared/api/panel'
import { renderer, TestNode } from './renderer'
import { mountAdminTerminal } from './terminal-fixture'

function mount(view: Component, role: PanelRole) {
  const panel = renderer.createApp(view)
  panel.provide(panelApiKey, createPanelApi(role, `https://${role}.example.test`)).use(createPinia())
  const root = new TestNode('root')
  panel.mount(root)
  onTestFinished(() => panel.unmount())
  return root
}

afterEach(() => vi.restoreAllMocks())

test('the administrator enables ModSecurity through a tracked job', async () => {
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ enabled: false, pending_job_id: null, unavailable_reason: null }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'waf-token' }))
    .mockResolvedValueOnce(Response.json({ job_id: '42' }, { status: 202 }))
    .mockResolvedValueOnce(Response.json({ id: '42', kind: 'waf.enable', status: 'ok', result: null }))
    .mockResolvedValueOnce(Response.json({ enabled: true, pending_job_id: null, unavailable_reason: null }))
  const root = await mountAdminTerminal(ModSecurity, '/settings/modsecurity')
  await vi.waitFor(() => expect(root.content).toContain('Enable ModSecurity'))
  root.button('Enable ModSecurity').click()
  await vi.waitFor(() => expect(root.content).toContain('Clients can configure'))
  expect(root.content).toContain('Completed')
  const requests = fetchMock.mock.calls.map(([request]) => request as Request)
  expect(requests.map(({ method, url }) => [method, new URL(url).pathname])).toEqual([
    ['GET', '/api/admin/tools/waf'], ['GET', '/api/auth/csrf'],
    ['POST', '/api/admin/tools/waf/enable'], ['GET', '/api/admin/jobs/42'],
    ['GET', '/api/admin/tools/waf'],
  ])
  expect(requests[2].headers.get('X-CSRF-Token')).toBe('waf-token')
})

test('the administrator sees why ModSecurity is unavailable and cannot start installation', async () => {
  const reason = 'ModSecurity requires a distribution build of libModSecurity v3 (3.0.9 or later).'
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ enabled: false, pending_job_id: null, unavailable_reason: reason }))
  const root = await mountAdminTerminal(ModSecurity, '/settings/modsecurity')
  await vi.waitFor(() => expect(root.content).toContain(reason))
  expect(root.content).not.toContain('Enable ModSecurity')
  expect(fetchMock).toHaveBeenCalledTimes(1)
})

test('a client saves validated settings and switches between per-site audit logs', async () => {
  const first = { mode: 'detection_only', paranoia_level: 1, exclusions: [] }
  const updated = { mode: 'on', paranoia_level: 4, exclusions: [920350, 941320] }
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/client/sites') return Response.json([
      { id: 1, domain: 'first.example.test', account_id: 1, pending_action: null },
      { id: 2, domain: 'second.example.test', account_id: 1, pending_action: null },
    ])
    if (path === '/api/client/accounts') return Response.json([{ id: 1, status: 'active' }])
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'waf-token' })
    if (path === '/api/client/sites/1/waf' && request.method === 'PUT') {
      expect(await request.json()).toEqual(updated)
      expect(request.headers.get('X-CSRF-Token')).toBe('waf-token')
      return Response.json({ enabled: true, settings: updated })
    }
    if (path.endsWith('/waf')) return Response.json({
      enabled: true,
      settings: first,
      inactive_reason: path.includes('/1/') ? 'WAF inactive: storage missing' : null,
    })
    if (path.endsWith('/audit')) return Response.json({ entries: [{
      time: '2026-12-05', client_ip: '192.0.2.5', method: 'GET', status: 403,
      path: path.includes('/1/') ? '/first-event' : '/second-event', rule_ids: [920350],
    }] })
    throw new Error(`Unexpected request ${path}`)
  })
  const root = mount(WafView, 'client')
  await vi.waitFor(() => expect(root.content).toContain('/first-event'))
  expect(root.content).toContain('WAF inactive: storage missing')
  const [site, mode, paranoia] = root.findAll('select')
  const [textarea] = root.findAll('textarea')
  const submit = root.findAll('form')[0].props.onSubmit as (event: Event) => void
  textarea.value = 'not a rule ID'
  textarea.dispatchEvent(new Event('input'))
  submit(new Event('submit', { cancelable: true }))
  await nextTick()
  expect(root.content).toContain('Enter up to 50 distinct CRS rule IDs')
  expect(fetchMock.mock.calls.some(([request]) => (request as Request).method === 'PUT')).toBe(false)

  for (const [select, label] of [[mode, 'On'], [paranoia, '4']] as const) {
    for (const option of select.options) option.selected = option.content === label
    select.dispatchEvent(new Event('change'))
  }
  textarea.value = '920350, 941320'
  textarea.dispatchEvent(new Event('input'))
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(fetchMock.mock.calls.some(([request]) => (request as Request).method === 'PUT')).toBe(true))

  site.value = '2'
  ;(site.props.onChange as (event: { target: TestNode }) => void)({ target: site })
  await vi.waitFor(() => expect(root.content).toContain('/second-event'))
  expect(root.content).not.toContain('/first-event')
  expect(root.content).not.toContain('WAF inactive: storage missing')
})
