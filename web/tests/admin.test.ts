// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import { createAdminApi, type AdminSchema } from '../src/admin/api'
import { boundedRequest, waitForUpdate } from '../src/admin/update'
import OrdersView from '../src/admin/views/OrdersView.vue'
import PlansView from '../src/admin/views/PlansView.vue'
import UpdatesView from '../src/admin/views/UpdatesView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { useToasts } from '../src/shared/toasts'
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
  const starter: AdminSchema['AdminPlanView'] = {
    id: 1, name: 'Starter', slug: 'starter', sort_order: 0, price_cents: 500, currency: 'USD',
    period: 'monthly', created_at: '2026-12-01T10:00:00Z', description: '', features: [],
    disk_mb: 1024, bandwidth_gb: 10, max_sites: 1, max_databases: 1, is_public: true,
  }
  const plus = { ...starter, id: 2, name: 'Plus', slug: 'plus', sort_order: 1 }
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json([starter, plus]))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
    .mockResolvedValueOnce(Response.json([{ ...plus, sort_order: 0 }, { ...starter, sort_order: 1 }]))
  const app = renderer.createApp(PlansView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  const down = () => root.findAll('button').find((node) => node.props['aria-label'] === 'Move Starter down')
  await vi.waitFor(() => expect(down()?.props.disabled).toBe(false))
  down()?.click()
  await nextTick()
  root.button('Save order').click()

  await vi.waitFor(() => {
    expect(down()?.props.disabled).toBe(true)
    expect(root.content).not.toContain('Plan order has unsaved changes.')
  })
  const [, csrf, save] = fetchMock.mock.calls.map(([request]) => request as Request)
  expect(csrf.url).toBe(`${origin}/api/auth/csrf`)
  expect(save.url).toBe(`${origin}/api/admin/plans/order`)
  expect(save.method).toBe('PUT')
  expect(save.headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await save.json()).toEqual({ ids: [2, 1] })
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

test.each([
  ['approve', 'pending', 'Approve', 'Approve order', 202],
  ['reject', 'pending', 'Reject', 'Reject order', 204],
  ['approve', 'failed', 'Retry provisioning', 'Retry provisioning', 202],
  ['approve', 'pending', 'Approve', 'Approve order', 409],
] as const)('the Orders view handles %s of a %s order (%s, %s, HTTP %i)', async (decision, status, action, submitLabel, statusCode) => {
  const order: AdminSchema['OrderView'] = {
    id: 42, user_id: 3, plan_id: 7, primary_domain: 'customer.example.test',
    status, revision: 1, admin_note: ' Reviewed ',
    provision_error: status === 'failed' ? 'Primary site creation failed.' : null,
    created_at: '2026-12-01T10:00:00Z',
  }
  const approving = decision === 'approve'
  const conflict = statusCode === 409
  const nextOrder = conflict
    ? { ...order, revision: 2, plan_id: 8, primary_domain: 'updated.example.test' }
    : { ...order, status: approving ? 'approved' : 'rejected' }
  const changed = 'This order changed. Review its current details before approving.'
  const decisionResponse = conflict
    ? Response.json({ detail: changed }, { status: statusCode })
    : approving
      ? Response.json({ job_id: '9223372036854775807' }, { status: statusCode })
      : new Response(null, { status: statusCode })
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json([order]))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(decisionResponse)
    .mockResolvedValueOnce(Response.json([nextOrder]))

  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: OrdersView },
      { path: '/jobs/:id', name: 'job', component: { template: '<div />' } },
    ],
  })
  await router.push('/')
  const app = renderer.createApp(OrdersView)
  const pinia = createPinia()
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(pinia).use(router)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.button(action).props.disabled).toBe(false))
  if (order.provision_error) expect(root.content).toContain(order.provision_error)
  root.button(action).click()
  await vi.waitFor(() => expect(root.findAll('form')[0]?.button(submitLabel).props.disabled).toBe(false))
  if (approving) expect(root.findAll('form')[0].content).toContain('Plan ID 7')
  const submit = root.findAll('form')[0].props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))

  if (conflict) {
    await vi.waitFor(() => expect(useToasts(pinia).message).toBe(changed))
    expect(root.findAll('form')).toHaveLength(0)
    expect(root.content).toContain(nextOrder.primary_domain)
    expect(root.content).not.toContain('Provisioning queued.')
    root.button(action).click()
    await nextTick()
    expect(root.findAll('form')[0].content).toContain('Plan ID 8')
  } else {
    await vi.waitFor(() => expect(root.content).toContain(nextOrder.status))
  }
  const requests = fetchMock.mock.calls.map(([request]) => request as Request)
  expect(requests.map(({ url }) => new URL(url).pathname)).toEqual([
    '/api/admin/orders', '/api/auth/csrf', `/api/admin/orders/42/${decision}`, '/api/admin/orders',
  ])
  expect(requests[2].method).toBe('POST')
  expect(requests[2].headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await requests[2].json()).toEqual(
    approving ? { admin_note: 'Reviewed', revision: order.revision } : { admin_note: 'Reviewed' },
  )
  if (approving && !conflict) {
    expect(root.findAll('a').some((link) => link.props.href === '/jobs/9223372036854775807')).toBe(true)
  }
})

test('update polling shows activation progress and waits through a restart for the manual result', async () => {
  vi.useFakeTimers()
  const attemptId = 'a'.repeat(32)
  const manualStatus = { ...committed, attempt_id: attemptId }
  const updates = vi.fn()
    .mockResolvedValueOnce({ current_version: baseline.current, status: updating, manual_status: null })
    .mockRejectedValueOnce(new Error('Panel is restarting'))
    .mockResolvedValueOnce({ current_version: committed.current, status: committed, manual_status: null })
    .mockResolvedValueOnce({
      current_version: committed.current, status: committed, manual_status: manualStatus, updater_running: true,
    })
    .mockResolvedValue({
      current_version: committed.current, status: committed, manual_status: manualStatus, updater_running: false,
    })
  const progress = vi.fn()
  const finished = vi.fn()
  const done = waitForUpdate(updates, attemptId, new AbortController().signal, progress)
  void done.then(finished)

  await vi.advanceTimersByTimeAsync(6_000)
  expect(updates).toHaveBeenCalledTimes(4)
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
  ['failed', 'Restored release could not be verified.'],
] as const)('the Updates screen displays the %s result and stops watching', async (state, expected) => {
  const attemptId = 'a'.repeat(32)
  const status = { ...baseline, state, message: 'Restored release could not be verified.' }
  const result = {
    current_version: baseline.current,
    status: state === 'failed' ? updating : status,
    manual_status: { ...status, attempt_id: attemptId },
    updater_running: false,
  }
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

test('a stale updating status only unlocks the check when the updater lock is free', async () => {
  const stale = { current_version: baseline.current, status: updating, manual_status: null }
  vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ ...stale, updater_running: true }))
    .mockResolvedValueOnce(Response.json({ ...stale, updater_running: null }))
    .mockResolvedValueOnce(Response.json({ ...stale, updater_running: false }))
  const app = renderer.createApp(UpdatesView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.button('Check now').props.disabled).toBe(true))
  root.button('Refresh').click()
  await nextTick()
  await vi.waitFor(() => expect(root.button('Refresh').props.disabled).toBe(false))
  expect(root.button('Check now').props.disabled).toBe(true)
  root.button('Refresh').click()
  await vi.waitFor(() => expect(root.button('Check now').props.disabled).toBe(false))
  expect(root.button('Update now').props.disabled).toBe(true)
  expect(root.content).toContain('The updater stopped.')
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
