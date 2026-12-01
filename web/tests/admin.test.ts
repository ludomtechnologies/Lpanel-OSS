// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'

import { createAdminApi, type AdminSchema } from '../src/admin/api'
import { boundedRequest, waitForUpdate } from '../src/admin/update'
import OrdersView from '../src/admin/views/OrdersView.vue'
import UpdatesView from '../src/admin/views/UpdatesView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { renderer, TestNode } from './renderer'

const origin = 'https://admin.example.test'
const baseline: AdminSchema['UpdateStatus'] = {
  current: '1.0.0', latest: '1.0.1', state: 'available', message: 'Update available',
  channel: 'stable', auto_update: false, checked_at: '2026-12-01T10:00:00Z',
}
const updating = { ...baseline, state: 'updating', message: 'Activating 1.0.1' }
const committed = { ...baseline, state: 'updated', current: '1.0.1', message: 'Updated from 1.0.0' }

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test('a reordered plan list is saved in a single CSRF-protected request', async () => {
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
  const api = createAdminApi(createPanelApi('admin', origin))

  await api.reorderPlans([3, 1, 2])

  const [csrf, save] = fetchMock.mock.calls.map(([request]) => request as Request)
  expect(csrf.url).toBe(`${origin}/api/auth/csrf`)
  expect(save.url).toBe(`${origin}/api/admin/plans/order`)
  expect(save.method).toBe('PUT')
  expect(save.headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await save.json()).toEqual({ ids: [3, 1, 2] })
})

test('database password reset uses only the one-time response and skips the cache', async () => {
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ password: 'generated-test-password' }))
  const api = createAdminApi(createPanelApi('admin', origin))

  const result = await api.resetDatabasePassword(42, new AbortController().signal)
  expect(result.password).toBe('generated-test-password')
  expect(fetchMock).toHaveBeenCalledTimes(2)
  const reset = fetchMock.mock.calls[1][0] as Request
  expect(reset.url).toBe(`${origin}/api/admin/databases/42/reset-password`)
  expect(reset.cache).toBe('no-store')
  expect(await reset.text()).toBe('')
})

test('a stale order decision refreshes the details and requires a new review', async () => {
  const order: AdminSchema['OrderView'] = {
    id: 4, user_id: 2, plan_id: 1, revision: 1, primary_domain: 'first.example.test',
    status: 'pending', confirmed_at: null, admin_note: null, created_at: '2026-12-01T10:00:00Z',
    plan_snapshot: {
      id: 1, slug: 'starter', name: 'Starter', price_cents: 0, currency: 'USD', period: 'monthly',
      disk_mb: 500, bandwidth_gb: 4, max_sites: 1, max_databases: 0,
    },
  }
  const latest = {
    ...order, revision: 2, plan_id: 3, primary_domain: 'owner.example.test', confirmed_at: order.created_at,
    plan_snapshot: { ...order.plan_snapshot, id: 3, slug: 'pro', name: 'Pro' },
  }
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json([order]))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ detail: 'This order changed. Refresh and review it again.' }, { status: 409 }))
    .mockResolvedValueOnce(Response.json([latest]))

  const app = renderer.createApp(OrdersView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('first.example.test'))

  expect(root.button('Approve').props.disabled).toBe(true)
  root.button('Reject').click()
  await vi.waitFor(() => expect(root.content).toContain('Plan ID 1'))
  const [form] = root.findAll('form')
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))

  await vi.waitFor(() => expect(root.content).toContain('owner.example.test'))
  expect(root.content).toContain('Pro')
  expect(root.findAll('form')).toHaveLength(0)
  expect(root.button('Approve').props.disabled).toBe(false)
  expect(fetchMock).toHaveBeenCalledTimes(4)
  const decision = fetchMock.mock.calls[2][0] as Request
  expect(decision.url).toBe(`${origin}/api/admin/orders/4/reject`)
  expect(await decision.json()).toEqual({ revision: 1, admin_note: null })
})

test('update polling shows activation progress and waits through a restart for the manual result', async () => {
  vi.useFakeTimers()
  const attemptId = 'a'.repeat(32)
  const manualStatus = { ...committed, attempt_id: attemptId }
  const updates = vi.fn()
    .mockResolvedValueOnce({ current_version: baseline.current, status: updating, manual_status: null })
    .mockRejectedValueOnce(new Error('Panel is restarting'))
    .mockResolvedValueOnce({ current_version: committed.current, status: committed, manual_status: null })
    .mockResolvedValue({ current_version: committed.current, status: committed, manual_status: manualStatus })
  const progress = vi.fn()
  const finished = vi.fn()
  const done = waitForUpdate(updates, attemptId, new AbortController().signal, progress)
  void done.then(finished)

  await vi.advanceTimersByTimeAsync(4_000)
  expect(updates).toHaveBeenCalledTimes(3)
  expect(finished).not.toHaveBeenCalled()
  expect(progress).toHaveBeenCalledWith(updating.message)
  expect(progress).toHaveBeenCalledWith('Waiting for the panel to reconnect…')

  await vi.advanceTimersByTimeAsync(2_000)
  await expect(done).resolves.toMatchObject({ manual_status: manualStatus })
})

test.each([
  ['rolled_back', 'Update rolled back to Lpanel 1.0.0.'],
  ['rollback_failed', 'Rollback failed. Restored release could not be verified.'],
  ['up_to_date', 'You are running the latest release.'],
] as const)('the Updates screen displays the %s result and stops watching', async (state, expected) => {
  const attemptId = 'a'.repeat(32)
  const status = { ...baseline, state, message: 'Restored release could not be verified.' }
  const result = { current_version: baseline.current, status, manual_status: { ...status, attempt_id: attemptId } }
  vi.stubGlobal('confirm', () => true)
  vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ current_version: baseline.current, status: baseline, manual_status: null }))
    .mockResolvedValueOnce(Response.json({ status: 'ok', version: baseline.current }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ started: true, attempt_id: attemptId }, { status: 202 }))
    .mockResolvedValueOnce(Response.json(result))
    .mockResolvedValueOnce(Response.json(result))

  const app = renderer.createApp(UpdatesView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.button('Update now').props.disabled).toBe(false))

  root.button('Update now').click()

  await vi.waitFor(() => expect(root.content).toContain(expected))
  expect(root.findAll('progress')).toHaveLength(0)
  expect(root.button('Check now').props.disabled).toBe(false)
})

test('update requests load, time out, and cancel without AbortSignal helpers', async () => {
  vi.useFakeTimers()
  vi.stubGlobal('AbortSignal', class {})
  const parent = new AbortController()
  const load = (signal: AbortSignal) => new Promise((_resolve, reject) => {
    signal.addEventListener('abort', () => reject(signal.reason), { once: true })
  })

  await expect(boundedRequest(parent.signal, async () => baseline)).resolves.toEqual(baseline)
  expect(vi.getTimerCount()).toBe(0)

  const timedOut = expect(boundedRequest(parent.signal, load)).rejects.toHaveProperty('name', 'AbortError')
  await vi.advanceTimersByTimeAsync(10_000)
  await timedOut
  expect(parent.signal.aborted).toBe(false)

  const cancelled = expect(boundedRequest(parent.signal, load)).rejects.toHaveProperty('name', 'AbortError')
  parent.abort()
  await cancelled
  await expect(boundedRequest(parent.signal, async (signal) => signal.aborted)).resolves.toBe(true)
  expect(vi.getTimerCount()).toBe(0)
})
