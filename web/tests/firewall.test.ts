// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'

import type { AdminSchema } from '../src/admin/api'
import FirewallView from '../src/admin/views/FirewallView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { renderer, TestNode } from './renderer'

const origin = 'https://admin.example.test'
const policy: AdminSchema['FirewallPolicy'] = {
  enabled: false, default_drop: true, tcp_ports: [22, 80, 443],
  allow: [], deny: [], brute_force: true,
}
const initial: AdminSchema['FirewallStatus'] = {
  policy, revision: 0, protected_ip: null, pending: null,
  bans: [{ ip: '2001:db8::2', source: 'ssh', expires_at: 1_800_000_001 }],
}
const preview: AdminSchema['FirewallStatus'] = {
  ...initial, revision: 1,
  pending: { policy, protected_ip: '192.0.2.4', expires_at: 1_800_000_000, remaining_seconds: 90 },
}

function mount() {
  const app = renderer.createApp(FirewallView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return root
}

afterEach(() => {
  vi.restoreAllMocks()
  vi.useRealTimers()
})

test('the firewall stages, confirms and removes a ban through CSRF-protected admin routes', async () => {
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(initial))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'firewall-token' }))
    .mockResolvedValueOnce(Response.json(preview))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'firewall-token' }))
    .mockResolvedValueOnce(Response.json({ ...initial, revision: 2 }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'firewall-token' }))
    .mockResolvedValueOnce(Response.json({ ...initial, revision: 2, bans: [] }))
  const root = mount()
  await vi.waitFor(() => expect(root.content).toContain('2001:db8::2'))
  const submit = root.findAll('form')[0].props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.content).toContain('192.0.2.4'))
  expect(root.button('Unban').props.disabled).toBe(true)
  root.button('Keep changes').click()
  await vi.waitFor(() => expect(root.content).toContain('Firewall changes kept.'))
  root.button('Unban').click()
  await vi.waitFor(() => expect(root.content).toContain('No active bans.'))

  const calls = fetchMock.mock.calls.map(([request]) => request as Request)
  expect(calls.map(({ method, url }) => [method, new URL(url).pathname])).toEqual([
    ['GET', '/api/admin/firewall'], ['GET', '/api/auth/csrf'], ['PUT', '/api/admin/firewall'],
    ['GET', '/api/auth/csrf'], ['POST', '/api/admin/firewall/confirm'],
    ['GET', '/api/auth/csrf'], ['POST', '/api/admin/firewall/unban'],
  ])
  expect([calls[2], calls[4], calls[6]].map((request) => request.headers.get('X-CSRF-Token'))).toEqual(Array(3).fill('firewall-token'))
  expect(await calls[2].json()).toEqual({ revision: 0, policy })
  expect(await calls[4].json()).toEqual({ revision: 1 })
  expect(await calls[6].json()).toEqual({ ip: '2001:db8::2' })
})

test('the firewall refreshes when the pending rules time out', async () => {
  vi.useFakeTimers()
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(preview))
    .mockResolvedValueOnce(Response.json({ ...initial, revision: 2 }))
  const root = mount()
  await vi.waitFor(() => expect(root.content).toContain('Confirm firewall changes'))
  await vi.advanceTimersByTimeAsync(91_000)
  await nextTick()
  expect(root.content).toContain('The previous firewall rules were restored.')
  expect(fetchMock).toHaveBeenCalledTimes(2)
})
