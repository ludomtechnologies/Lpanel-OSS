// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import Admin from '../src/admin/App.vue'
import LoginView from '../src/admin/LoginView.vue'
import { createAdminApi, type AdminSchema } from '../src/admin/api'
import { adminRoutes } from '../src/admin/routes'
import { boundedRequest, waitForUpdate } from '../src/admin/update'
import OrdersView from '../src/admin/views/OrdersView.vue'
import PlansView from '../src/admin/views/PlansView.vue'
import ToolsView from '../src/admin/views/ToolsView.vue'
import UpdatesView from '../src/admin/views/UpdatesView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { createPanelRouter } from '../src/shared/router'
import { useSessionStore } from '../src/shared/session'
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

test('admin settings guard stale saves and the license view follows the current license state', async () => {
  vi.useFakeTimers()
  const key = 'LPK-01234-56789-ABCDE-FGHJS'
  const masked = 'LPK-•••••-•••••-•••••-FGHJS'
  const portal = 'https://account.example.test/'
  const writeText = vi.fn().mockResolvedValue(undefined)
  vi.stubGlobal('navigator', { clipboard: { writeText } })
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const settings: AdminSchema['AdminSiteSettingsView'] = {
    brand_name: 'Example Hosting', logo_url: null, signups_open: false, revision: 0,
    branding_configured: true, has_public_plan: false, smtp_sender: null,
  }
  const license: AdminSchema['LicenseView'] = {
    state: 'grace', plan: 'yearly', expires_at: '2027-01-01T10:00:00Z',
    token_expires_at: '2026-12-08T10:00:00Z',
    checked_at: '2026-12-01T10:00:00Z', message: 'Using the current token.',
    masked_key: masked, account_url: portal,
  }
  let failLicensePoll = false
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/admin/me':
        return Response.json({ id: 1, role: 'admin' })
      case '/api/admin/settings': {
        if (request.method === 'PUT') {
          const update: AdminSchema['SiteSettingsInput'] = await request.clone().json()
          if (update.revision !== settings.revision) {
            return Response.json({ detail: 'Settings changed. Reload them and try again.' }, { status: 409 })
          }
          Object.assign(settings, update, { revision: settings.revision + 1 })
        }
        return Response.json(settings)
      }
      case '/api/admin/license':
        return failLicensePoll
          ? new Response(null, { status: 503 })
          : Response.json(license)
      case '/api/admin/license/key':
        return Response.json({ key })
      case '/api/auth/csrf':
        return Response.json({ csrf_token: 'admin-token' })
      case '/api/admin/license/check':
        Object.assign(license, { state: 'active', message: 'The license is active.' })
        return Response.json(license)
      default:
        throw new Error(`Unexpected request ${request.url}`)
    }
  })
  const api = createPanelApi('admin', origin)
  const pinia = createPinia()
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), adminRoutes)
  const app = renderer.createApp(Admin)
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/settings')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.content).toContain('License grace.'))
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  const [form] = root.findAll('form')
  const toggle = form.findAll('input').find((node) => node.props.role === 'switch')
  if (!toggle) throw new Error('Missing signup toggle')
  Object.assign(toggle, { checked: true })
  toggle.dispatchEvent(new Event('change'))
  await nextTick()
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.content).toContain('Settings saved.'))
  const save = fetchMock.mock.calls.map(([input]) => input as Request).find((request) => request.method === 'PUT')
  expect(save?.headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await save?.json()).toEqual({ signups_open: true, revision: 0 })

  Object.assign(settings, { signups_open: false, revision: 2 })
  const logo = form.findAll('input').find((node) => node.props.type === 'url')
  if (!logo) throw new Error('Missing logo input')
  logo.value = 'https://assets.example.test/logo.png'
  logo.dispatchEvent(new Event('input'))
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.content).toContain('Settings changed.'))
  const stale = fetchMock.mock.calls.map(([input]) => input as Request).filter((request) => request.method === 'PUT').at(-1)
  expect(await stale?.json()).toEqual({ logo_url: 'https://assets.example.test/logo.png', revision: 1 })
  expect(root.button('Save settings').props.disabled).toBe(true)
  expect(settings.signups_open).toBe(false)
  expect(settings.logo_url).toBeNull()
  root.button('Reload settings').click()
  await vi.waitFor(() => {
    const freshToggle = root.findAll('input').find((node) => node.props.role === 'switch')
    expect(freshToggle).toHaveProperty('checked', false)
    expect(root.findAll('fieldset')[0]?.props.disabled).toBe(false)
  })
  expect(root.button('Save settings').props.disabled).toBe(true)

  Object.assign(license, { state: 'restricted', message: 'The license needs attention.' })
  await router.push('/license')
  await vi.waitFor(() => expect(root.content).toContain('License restricted.'))
  expect(root.content).toContain(masked)
  expect(root.content).not.toContain(key)
  expect(root.content).toContain('yearly')
  expect(root.findAll('dt').map(({ content }) => content)).toContain('Subscription ends')
  expect(root.findAll('dt').map(({ content }) => content)).toContain('Offline cutoff (token expiry)')
  expect(root.content).toContain('Last check')
  expect(root.findAll('a').some((link) => link.props.href === portal)).toBe(true)

  failLicensePoll = true
  await vi.advanceTimersByTimeAsync(60_000)
  expect(root.content).toContain('License status refresh failed.')
  expect(root.content).toContain('License restricted.')
  expect(root.content).toContain(masked)
  failLicensePoll = false

  root.button('Copy key').click()
  await vi.waitFor(() => expect(writeText).toHaveBeenCalledWith(key))
  expect(root.content).not.toContain(key)
  const disclosure = fetchMock.mock.calls.map(([input]) => input as Request).find((request) => request.url.endsWith('/license/key'))
  expect(disclosure?.method).toBe('POST')
  expect(disclosure?.cache).toBe('no-store')
  expect(disclosure?.headers.get('X-CSRF-Token')).toBe('admin-token')

  root.button('Check now').click()
  await vi.waitFor(() => expect(root.content).toContain('The license is active.'))
  expect(root.findAll('aside')).toHaveLength(0)
  expect(root.content).not.toContain('License status refresh failed.')
})

const starter: AdminSchema['AdminPlanView'] = {
  id: 1, name: 'Starter', slug: 'starter', sort_order: 0, price_cents: 500, currency: 'USD',
  period: 'monthly', created_at: '2026-12-01T10:00:00Z', description: '', features: [],
  disk_mb: 1024, bandwidth_gb: 10, max_sites: 1, max_databases: 1, is_public: true,
  laravel_limits: null, revision: 0,
}

test('a reordered plan list is saved through CSRF-protected plan updates', async () => {
  const plus = { ...starter, id: 2, name: 'Plus', slug: 'plus', sort_order: 1 }
  const saved = [{ ...plus, sort_order: 0 }, { ...starter, sort_order: 1 }]
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json([starter, plus]))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json(saved[0]))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json(saved[1]))
    .mockResolvedValueOnce(Response.json(saved))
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
  const requests = fetchMock.mock.calls.map(([request]) => request as Request)
  expect(requests.map(({ method, url }) => [method, new URL(url).pathname])).toEqual([
    ['GET', '/api/admin/plans'],
    ['GET', '/api/auth/csrf'], ['PATCH', '/api/admin/plans/2'],
    ['GET', '/api/auth/csrf'], ['PATCH', '/api/admin/plans/1'],
    ['GET', '/api/admin/plans'],
  ])
  for (const [sortOrder, patch] of requests.filter(({ method }) => method === 'PATCH').entries()) {
    expect(patch.headers.get('X-CSRF-Token')).toBe('admin-token')
    expect(await patch.json()).toEqual({ sort_order: sortOrder, revision: 0 })
  }
})

test.each(['description', 'limits', 'disable'] as const)('a stale plan form sends only changed fields for %s and keeps the edit open on conflict', async (change) => {
  const limits = { memory_mb: 512, cpu_percent: 75, tasks_max: 20 }
  const opened = { ...starter, laravel_limits: limits, revision: 3 }
  const description = 'Updated plan description'
  const conflict = 'This plan changed. Cancel this edit and refresh the plan.'
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json([opened]))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ detail: conflict }, { status: 409 }))
  const pinia = createPinia()
  const app = renderer.createApp(PlansView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(pinia)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.button('Edit').props.disabled).toBe(false))
  root.button('Edit').click()
  await nextTick()
  const [form] = root.findAll('form')
  if (change === 'description') {
    const [textarea] = form.findAll('textarea')
    textarea.value = description
    textarea.dispatchEvent(new Event('input'))
  } else if (change === 'disable') {
    const toggle = form.findAll('label').find((node) => node.content.includes('Allow new Laravel installations'))?.findAll('input')[0]
    if (!toggle) throw new Error('Missing Laravel toggle')
    const toggleLaravel = toggle.props.onChange as () => void
    toggleLaravel()
  } else {
    const memory = form.findAll('label').find((node) => node.content.includes('Laravel memory'))?.findAll('input')[0]
    if (!memory) throw new Error('Missing Laravel memory field')
    memory.value = '768'
    memory.dispatchEvent(new Event('input'))
  }
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  const toast = useToasts(pinia)
  await vi.waitFor(() => expect(toast.message).toBe(conflict))
  const patch = fetchMock.mock.calls.map(([request]) => request as Request).find((request) => request.method === 'PATCH')
  expect(patch?.headers.get('X-CSRF-Token')).toBe('admin-token')
  const body = await patch?.json()
  if (change === 'description') {
    expect(body).toEqual({ description, revision: opened.revision })
  } else {
    expect(body).toEqual({
      laravel_limits: change === 'disable' ? null : { ...limits, memory_mb: 768 },
      revision: opened.revision,
    })
  }
  expect(root.findAll('form')).toHaveLength(1)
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
] as const)('the Orders view submits %s of a %s order with the reviewed revision', async (decision, status, action, submitLabel, statusCode) => {
  const order: AdminSchema['OrderView'] = {
    id: 42, user_id: 3, plan_id: 7, primary_domain: 'customer.example.test',
    status, revision: 3, admin_note: ' Reviewed ',
    retry_mode: status === 'failed' ? 'resume' : null,
    provision_error: status === 'failed' ? 'Primary site creation failed.' : null,
    confirmed_at: '2026-12-01T11:00:00Z', created_at: '2026-12-01T10:00:00Z',
    plan_snapshot: {
      id: 7, slug: 'starter', name: 'Starter', price_cents: 0, currency: 'USD', period: 'monthly',
      disk_mb: 500, bandwidth_gb: 4, max_sites: 1, max_databases: 0,
    },
  }
  const approving = decision === 'approve'
  const nextOrder = { ...order, status: approving ? 'approved' : 'rejected', revision: 4 }
  const decisionResponse = approving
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
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia()).use(router)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.button(action).props.disabled).toBe(false))
  if (order.provision_error) expect(root.content).toContain(order.provision_error)
  root.button(action).click()
  await nextTick()
  const [form] = root.findAll('form')
  expect(form.content).toContain('Starter (Plan ID 7)')
  expect(form.button(submitLabel).props.disabled).toBe(false)
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))

  await vi.waitFor(() => expect(root.content).toContain(nextOrder.status))
  const requests = fetchMock.mock.calls.map(([request]) => request as Request)
  expect(requests.map(({ method, url }) => [method, new URL(url).pathname])).toEqual([
    ['GET', '/api/admin/orders'], ['GET', '/api/auth/csrf'],
    ['POST', `/api/admin/orders/42/${decision}`], ['GET', '/api/admin/orders'],
  ])
  expect(requests[2].headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await requests[2].json()).toEqual({ admin_note: 'Reviewed', revision: order.revision })
  if (approving) {
    expect(root.findAll('a').some((link) => link.props.href === '/jobs/9223372036854775807')).toBe(true)
  }
})

const order: AdminSchema['OrderView'] = {
  id: 4, user_id: 2, plan_id: 1, revision: 1, primary_domain: 'first.example.test',
  status: 'pending', confirmed_at: null, admin_note: null, created_at: '2026-12-01T10:00:00Z',
  plan_snapshot: {
    id: 1, slug: 'starter', name: 'Starter', price_cents: 0, currency: 'USD', period: 'monthly',
    disk_mb: 500, bandwidth_gb: 4, max_sites: 1, max_databases: 0,
  },
}

test('a stale order decision refreshes the details and requires a new review', async () => {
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

test.each([false, true])('Tools polls a phpMyAdmin job to completion (resumed: %s)', async (resumed) => {
  vi.useFakeTimers()
  const status: AdminSchema['PhpMyAdminStatus'] = {
    installed_version: '5.2.9', latest_version: '5.2.10', update_available: true,
    auto_update: true, checked_at: null, check_failed: false, pending_job_id: resumed ? '42' : null,
  }
  const job: AdminSchema['JobView'] = {
    id: 42, kind: 'tools.phpmyadmin.install', status: 'running', result: null, error: null,
    created_at: '2026-12-01T10:00:00Z', finished_at: null,
  }
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(Response.json(status))
  if (!resumed) {
    fetchMock
      .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
      .mockResolvedValueOnce(Response.json({ job_id: '42' }, { status: 202 }))
  }
  fetchMock
    .mockResolvedValueOnce(Response.json(job))
    .mockResolvedValueOnce(Response.json({ ...job, status: 'ok', result: { version: '5.2.10' } }))
    .mockResolvedValueOnce(Response.json({
      ...status, installed_version: '5.2.10', update_available: false, pending_job_id: null,
    }))

  const app = renderer.createApp(ToolsView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.advanceTimersByTimeAsync(0)
  if (!resumed) root.button('Update').click()
  await vi.advanceTimersByTimeAsync(0)
  expect(root.content).toContain('Running')
  expect(root.button('Updating…').props.disabled).toBe(true)

  await vi.advanceTimersByTimeAsync(1_000)
  expect(root.content).toContain('Completed')
  expect(root.findAll('dd')[0].content).toBe('5.2.10')
  expect(root.findAll('progress')).toHaveLength(0)
  expect(root.button('Check now').props.disabled).toBe(false)
  const requests = fetchMock.mock.calls.map(([request]) => request as Request)
  const pollRequests = requests.filter((request) => request.url === `${origin}/api/admin/jobs/42`)
  expect(pollRequests.map((request) => request.method)).toEqual(['GET', 'GET'])
  expect(requests.filter((request) => request.method === 'POST')).toHaveLength(resumed ? 0 : 1)
})

test.each([false, true])('a failed order can be edited for retry with the reviewed revision (stale: %s)', async (stale) => {
  const failed: AdminSchema['OrderView'] = {
    ...order, status: 'failed', retry_mode: 'edit', confirmed_at: order.created_at,
  }
  const latest = stale ? { ...failed, revision: 2, primary_domain: 'updated.example.test' } : failed
  const conflict = stale ? 'This order changed. Refresh and review it again.' : 'Domain or alias is already in use.'
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json([failed]))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ detail: conflict }, { status: 409 }))
    .mockResolvedValueOnce(Response.json([latest]))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
    .mockResolvedValueOnce(Response.json([{ ...latest, status: 'rejected', retry_mode: null }]))
  const pinia = createPinia()
  const toast = useToasts(pinia)
  const app = renderer.createApp(OrdersView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(pinia)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => root.button('Edit and retry').click())
  await nextTick()
  const [edit] = root.findAll('form')
  const [domain] = edit.findAll('input')
  expect(domain.value).toBe(order.primary_domain)
  domain.value = 'corrected.example.test'
  domain.dispatchEvent(new Event('input'))
  const submitEdit = edit.props.onSubmit as (event: Event) => void
  submitEdit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(toast.message).toBe(conflict))
  const approval = fetchMock.mock.calls[2][0] as Request
  expect(approval.url).toBe(`${origin}/api/admin/orders/4/approve`)
  expect(await approval.json()).toEqual({ revision: 1, admin_note: null, primary_domain: 'corrected.example.test' })

  if (stale) {
    expect(root.findAll('form')).toHaveLength(0)
    expect(root.content).toContain(latest.primary_domain)
  } else {
    expect(root.findAll('form')).toHaveLength(1)
    expect(domain.value).toBe('corrected.example.test')
    root.button('Cancel').click()
  }
  root.button('Reject').click()
  await nextTick()
  const [reject] = root.findAll('form')
  expect(reject.content).toContain('Reject order for')
  expect(reject.findAll('input')).toHaveLength(0)
  const submit = reject.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(toast.message).toBe('Order rejected.'))
  const rejection = fetchMock.mock.calls[5][0] as Request
  expect(rejection.url).toBe(`${origin}/api/admin/orders/4/reject`)
  expect(await rejection.json()).toEqual({ revision: latest.revision, admin_note: null })
})

test('update polling shows activation progress and waits through a restart for the manual result', async () => {
  vi.useFakeTimers()
  const attemptId = 'a'.repeat(32)
  const manualStatus = { ...committed, attempt_id: attemptId }
  const updates = vi.fn()
    .mockResolvedValueOnce({ current_version: baseline.current, status: updating, manual_status: null })
    .mockRejectedValueOnce(new Error('Panel is restarting'))
    .mockResolvedValueOnce({
      current_version: committed.current, status: committed, manual_status: { ...manualStatus, attempt_id: 'b'.repeat(32) },
    })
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
