// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, beforeEach, expect, onTestFinished, test, vi } from 'vitest'
import { h, nextTick } from 'vue'
import { createMemoryHistory, RouterView } from 'vue-router'

import { adminChecklist } from '../src/admin/dashboard'
import Login from '../src/panel/LoginView.vue'
import { createPanelApi, panelApiKey, type PanelRole, type TwoFactorStep } from '../src/shared/api/panel'
import { createPanelRouter } from '../src/shared/router'
import { useSessionStore } from '../src/shared/session'
import TwoFactorView from '../src/shared/views/TwoFactorView.vue'
import DirectoryView from '../src/admin/views/DirectoryView.vue'
import { renderer, TestNode } from './renderer'

const base = '/api/auth/two-factor'
const user = { id: 4, username: null, email: 'client@example.test', role: 'client', name: 'Client', email_verified_at: null }
const denied = (step: TwoFactorStep) => Response.json({ detail: 'Complete two-factor sign-in first.' }, {
  status: 401, headers: { 'X-Panel-Two-Factor-Step': step },
})

beforeEach(() => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

async function mount(path: string, handler: (request: Request, url: string) => Response | Promise<Response>, role: PanelRole = 'client') {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const url = new URL(request.url).pathname
    if (url === '/api/auth/csrf') return Response.json({ csrf_token: 'current-csrf' })
    return handler(request, url)
  })
  const api = createPanelApi(role, `https://${role}.example.test`)
  const pinia = createPinia()
  const session = useSessionStore(pinia)
  const router = createPanelRouter(createMemoryHistory(), Login, api, session, [
    { path: '/', name: 'home', component: { render: () => h('p', 'Panel home') } },
    { path: '/two-factor', name: 'two-factor', component: TwoFactorView },
    { path: '/clients', name: 'clients', component: DirectoryView, props: { section: 'clients' } },
    { path: '/forgot-password', name: 'forgot-password', component: { render: () => h('p') }, meta: { public: true } },
    { path: '/request-verification', name: 'request-verification', component: { render: () => h('p') }, meta: { public: true } },
  ])
  const app = renderer.createApp(RouterView)
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push(path)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return { root, router, session }
}

function input(node: TestNode, value: string) {
  node.value = value
  node.dispatchEvent(new Event('input'))
}

function submit(root: TestNode, index = 0) {
  const handler = root.findAll('form')[index].props.onSubmit as (event: Event) => void
  handler(new Event('submit', { cancelable: true }))
}

test('password sign-in opens verification and remembers browsers only on opt-in', async () => {
  let state = 'anonymous'
  const attempts: unknown[] = []
  const { root, router, session } = await mount('/login?next=/', async (request, url) => {
    if (url === '/api/auth/login') {
      state = 'verify'
      return Response.json({ next_step: 'verify', csrf_token: 'pending' })
    }
    if (url === '/api/auth/me') return state === 'ready' ? Response.json(user) : denied('verify')
    if (url === base) return Response.json({ state, enabled: true, deadline: null })
    if (url === `${base}/verify`) {
      expect(request.headers.get('X-CSRF-Token')).toBe('current-csrf')
      const body = await request.json()
      attempts.push(body)
      if (!body.remember_device) return Response.json({ detail: 'Invalid verification code.' }, { status: 401 })
      state = 'ready'
      return Response.json({ user, csrf_token: 'authenticated' })
    }
    throw new Error(`Unexpected request ${url}`)
  })
  const [identifier, password] = root.findAll('input')
  input(identifier, user.email)
  input(password, 'customer-password')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Verify your sign-in'))
  expect(session.user).toBeNull()
  const [code, remember] = root.findAll('input')
  input(code, '000000')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Invalid verification code.'))
  expect(attempts).toEqual([{ code: '000000', remember_device: false }])
  input(code, 'CF10AB20-CC33DD44-11223344-EF567890')
  Object.assign(remember, { checked: true })
  remember.dispatchEvent(new Event('change'))
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Panel home'))
  expect(router.currentRoute.value.name).toBe('home')
  expect(session.user?.id).toBe(user.id)
  expect(attempts[1]).toEqual({ code: 'CF10AB20-CC33DD44-11223344-EF567890', remember_device: true })
})

test('required enrollment renders a local QR and recovery codes before resuming navigation', async () => {
  let enrolled = false
  const qr = [[false, true], [true, false]]
  const codes = Array.from({ length: 10 }, (_, index) => `recovery-${index}`)
  const { root, router } = await mount('/', async (request, url) => {
    if (url === '/api/auth/me') return enrolled ? Response.json(user) : denied('enroll')
    if (url === base) return Response.json({ state: 'enroll', enabled: false, deadline: '2026-12-19T00:00:00Z' })
    if (url === `${base}/setup`) {
      expect(await request.json()).toEqual({ password: 'customer-password' })
      return Response.json({ secret: 'MANUALSETUPKEY', qr })
    }
    if (url === `${base}/confirm`) {
      expect(await request.json()).toEqual({ code: '123456' })
      enrolled = true
      return Response.json({ recovery_codes: codes })
    }
    throw new Error(`Unexpected request ${url}`)
  })
  expect(router.currentRoute.value.name).toBe('two-factor-enroll')
  expect(root.content).not.toContain('Panel home')
  await vi.waitFor(() => expect(root.content).toContain('Show setup code'))
  input(root.findAll('input')[0], 'customer-password')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('MANUALSETUPKEY'))
  expect(root.findAll('svg').some((svg) => svg.props['aria-label'] === 'Authenticator setup QR code')).toBe(true)
  expect(root.findAll('img')).toHaveLength(0)
  input(root.findAll('input')[0], '123456')
  submit(root)
  await vi.waitFor(() => expect(root.findAll('code').map((node) => node.content)).toEqual(codes))
  expect(router.currentRoute.value.name).toBe('two-factor-enroll')
  root.button('Continue to panel').click()
  await vi.waitFor(() => expect(root.content).toContain('Panel home'))
})

test('admins can save role requirements and reset a client with fresh credentials', async () => {
  const clientId = '9007199254740993'
  let reset = false
  let deleted = false
  const requests: unknown[] = []
  const { root, router } = await mount('/two-factor', async (request, url) => {
    if (url === '/api/admin/me') return Response.json({ ...user, role: 'admin', two_factor_enabled: true })
    if (url === base) return Response.json({ state: 'ready', enabled: true, deadline: null })
    if (url === '/api/admin/two-factor/policy') {
      if (request.method === 'GET') return Response.json({ admin_deadline: null, client_deadline: null, grace_days: 7 })
      requests.push(await request.json())
      return Response.json({ admin_deadline: null, client_deadline: '2030-01-01T00:00:00Z', grace_days: 7 })
    }
    if (url === '/api/admin/clients') return Response.json({ items: deleted ? [] : [{ ...user, id: clientId, status: 'active', two_factor_enabled: !reset }] })
    if (url === `/api/admin/two-factor/clients/${clientId}/reset`) {
      requests.push(await request.json())
      reset = true
      return new Response(null, { status: 204 })
    }
    if (url === `/api/admin/users/${clientId}` && request.method === 'DELETE') {
      deleted = true
      return new Response(null, { status: 204 })
    }
    throw new Error(`Unexpected request ${url}`)
  }, 'admin')
  expect(adminChecklist({ twoFactor: true }).at(-1)).toMatchObject({ done: true, to: { name: 'two-factor' } })
  await vi.waitFor(() => expect(root.content).toContain('Save requirements'))
  const [, clients, , password] = root.findAll('input')
  Object.assign(clients, { checked: true })
  clients.dispatchEvent(new Event('change'))
  input(password, 'admin-password')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Client enrollment deadline'))
  expect(requests[0]).toEqual({ require_admins: false, require_clients: true, grace_days: 7, password: 'admin-password' })
  await router.push('/clients')
  await vi.waitFor(() => expect(root.content).toContain('Reset 2FA'))
  expect(root.content).toContain(clientId)
  root.button('Reset 2FA').click()
  await nextTick()
  const dialog = root.findAll('dialog')[0]
  const [adminPassword, code] = dialog.findAll('input')
  input(adminPassword, 'admin-password')
  input(code, '987654')
  submit(dialog)
  await vi.waitFor(() => expect(root.content).not.toContain('Reset 2FA'))
  expect(requests[1]).toEqual({ password: 'admin-password', code: '987654' })
  root.button('Delete').click()
  await nextTick()
  const confirmation = root.findAll('dialog')[0]
  expect(confirmation.content).toContain(`user #${clientId}`)
  input(confirmation.findAll('input')[0], 'DELETE')
  submit(confirmation)
  await vi.waitFor(() => expect(root.content).toContain('No results.'))
})

test.each(['enroll', 'verify'] as const)('an API response on an open page immediately routes to %s', async (step) => {
  const path = '/clients?filter=active#directory'
  let expired = false
  const { root, router, session } = await mount(path, (_request, url) => {
    if (url === '/api/admin/me') {
      expect(expired).toBe(false)
      return Response.json({ ...user, role: 'admin' })
    }
    if (url === '/api/admin/clients') return expired ? denied(step) : Response.json({ items: [] })
    if (url === base) return Response.json({ state: 'enroll', enabled: false, deadline: null })
    throw new Error(`Unexpected request ${url}`)
  }, 'admin')
  await vi.waitFor(() => expect(root.content).toContain('No results.'))
  expect(session.user?.role).toBe('admin')
  expired = true
  root.button('Refresh').click()
  await vi.waitFor(() => expect(router.currentRoute.value.name).toBe(`two-factor-${step}`))
  expect(router.currentRoute.value.query.next).toBe(path)
  expect(session.user).toBeNull()
  expect(session.twoFactorStep).toBe(step)
})
