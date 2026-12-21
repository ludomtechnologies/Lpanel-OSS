// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { h, nextTick } from 'vue'
import { createMemoryHistory, isNavigationFailure, NavigationFailureType } from 'vue-router'

import LoginView from '../src/admin/LoginView.vue'
import DatabasesView from '../src/admin/views/DatabasesView.vue'
import ClientDatabasesView from '../src/panel/views/DatabasesView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import AppShell from '../src/shared/components/AppShell.vue'
import { createPanelRouter } from '../src/shared/router'
import { useSessionStore } from '../src/shared/session'
import { renderer, TestNode } from './renderer'

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test.each(['admin', 'client'] as const)('the %s database list disables controls on a pending app reservation', async (role) => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === `/api/${role === 'admin' ? 'admin' : 'auth'}/me`) return Response.json({ role })
    if (path === `/api/${role}/accounts`) return Response.json([])
    if (path === `/api/${role}/databases`) {
      return Response.json([{ id: 42, account_id: 1, account_username: 'alice',
        db_user: 'alice_app', name: 'alice_app', pending_action: 'appinstall', phpmyadmin_available: false }])
    }
    throw new Error(`Unexpected request: ${request.method} ${path}`)
  })
  const app = renderer.createApp({ render: () => h(AppShell, { title: 'Lpanel' }) })
  const pinia = createPinia()
  const api = createPanelApi(role, `https://${role}.example.test`)
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), [
    { path: '/', name: 'home', component: { render: () => h('h2', 'Overview') } },
    { path: '/databases', name: 'databases', component: role === 'admin' ? DatabasesView : ClientDatabasesView },
  ])
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/databases')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('App installation pending'))
  expect(root.button('Delete').props.disabled).toBe(true)
  if (role === 'admin') expect(root.button('Reset password').props.disabled).toBe(true)
})

test.each(['admin', 'client'] as const)('the %s database page manages remote MySQL access', async (role) => {
  const base = `/api/${role}/databases`
  const database = { id: 42, id_exact: '42', name: 'alice_store', db_user: 'alice_app',
    account_id: 1, account_username: 'alice', engine: 'mariadb' }
  const updates: unknown[] = []
  let enabled = false
  let sources: string[] = []
  let revision = 0
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === `/api/${role === 'admin' ? 'admin' : 'auth'}/me`) return Response.json({ role })
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'token' })
    if (path === `/api/${role}/accounts`) return Response.json([])
    if (path === `${base}/postgresql`) return Response.json({ enabled: false })
    if (path === base) return Response.json([database])
    if (path === `${base}/remote-mysql`) {
      if (request.method === 'PUT') {
        const update = await request.json() as { enabled: boolean }
        updates.push(update)
        enabled = update.enabled
      }
      return Response.json({ supported: true, enabled })
    }
    if (path === `${base}/42/remote-mysql`) {
      if (request.method === 'PUT') {
        const update = await request.json() as { source: string; add: boolean; expected_revision: number }
        updates.push(update)
        if (update.expected_revision !== revision) {
          return Response.json({ detail: 'Remote MySQL sources changed.' }, { status: 409 })
        }
        sources = update.add ? [...sources, update.source] : sources.filter((source) => source !== update.source)
        revision += 1
      }
      return Response.json({
        enabled: true, revision, limit: 1, can_add: sources.length === 0, sources, used: sources.length,
        host: sources.length ? '203.0.113.8' : null,
        certificate: sources.length ? 'test certificate' : null,
      })
    }
    throw new Error(`Unexpected request: ${request.method} ${path}`)
  })
  const app = renderer.createApp({ render: () => h(AppShell, { title: 'Lpanel' }) })
  const pinia = createPinia()
  const api = createPanelApi(role, `https://${role}.example.test`)
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), [
    { path: '/', name: 'home', component: { render: () => h('h2', 'Overview') } },
    { path: '/databases', name: 'databases', component: role === 'admin' ? DatabasesView : ClientDatabasesView },
  ])
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/databases')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  if (role === 'admin') {
    await vi.waitFor(() => root.button('Allow remote access').click())
    await nextTick()
    root.button('Allow remote MySQL access').click()
    await vi.waitFor(() => expect(root.content).toContain('Allowed for plans with remote MySQL access.'))
    expect(updates).toEqual([{ enabled: true }])
  } else {
    await vi.waitFor(() => root.button('Remote access').click())
    await vi.waitFor(() => expect(root.content).toContain('No remote sources are allowed'))
    const form = root.findAll('form').find((item) => item.content.includes('Source IP or IPv4 CIDR'))!
    const source = form.findAll('input')[0]!
    source.value = '198.51.100.8'
    source.dispatchEvent(new Event('input'))
    await nextTick()
    const submit = form.props.onSubmit as (event: Event) => void
    submit(new Event('submit', { cancelable: true }))
    await vi.waitFor(() => expect(root.content).toContain('1 of 1 source rules'))
    expect(root.content).toContain('Require TLS')
    expect(root.content).toContain('203.0.113.8')
    expect(root.button('Download TLS certificate')).toBeDefined()
    expect(root.content).not.toContain('Add source')
    root.button('Remove').click()
    await vi.waitFor(() => expect(root.content).toContain('No remote sources are allowed'))
    expect(updates).toEqual([
      { source: '198.51.100.8', add: true, expected_revision: 0 },
      { source: '198.51.100.8', add: false, expected_revision: 1 },
    ])

    // A second session changed the sources while this form was open.
    sources = ['203.0.113.80']
    revision += 1
    const staleForm = root.findAll('form').find((item) => item.content.includes('Source IP or IPv4 CIDR'))!
    const staleInput = staleForm.findAll('input')[0]!
    staleInput.value = '198.51.100.8'
    staleInput.dispatchEvent(new Event('input'))
    await nextTick()
    const submitStale = staleForm.props.onSubmit as (event: Event) => void
    submitStale(new Event('submit', { cancelable: true }))
    await vi.waitFor(() => expect(root.content).toContain('203.0.113.80'))
    expect(root.content).toContain('Remote MySQL sources changed.')
    expect(sources).toEqual(['203.0.113.80'])
  }
})

test.each([
  ['creation', '/api/admin/databases'],
  ['reset', '/api/admin/databases/42/reset-password'],
])('database password %s blocks navigation and sign-out until acknowledged', async (action, endpoint) => {
  const windowEvents = new EventTarget()
  vi.stubGlobal('window', windowEvents)
  const unload = () => {
    const event = new Event('beforeunload', { cancelable: true })
    Object.defineProperty(event, 'returnValue', { writable: true })
    return windowEvents.dispatchEvent(event)
  }
  let finishRequest!: (response: Response) => void
  const response = new Promise<Response>((resolve) => { finishRequest = resolve })
  let finishRestore!: (response: Response) => void
  const restore = new Promise<Response>((resolve) => { finishRestore = resolve })
  const user = { role: 'admin' }
  const requests: Request[] = []
  let holdRestore = false
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    requests.push(request)
    const path = new URL(request.url).pathname
    if (path === '/api/admin/me') return holdRestore ? restore : Response.json(user)
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'admin-token' })
    if (path === endpoint && request.method === 'POST') return response
    if (path === '/api/admin/accounts') return Response.json([{ id: 1, username: 'alice' }])
    if (path === '/api/admin/databases') {
      return Response.json([{ id: 42, account_id: 1, db_user: 'alice_app', name: 'alice_app' }])
    }
    throw new Error(`Unexpected request: ${request.method} ${path}`)
  })

  const app = renderer.createApp({ render: () => h(AppShell, { title: 'Lpanel Admin' }) })
  const pinia = createPinia()
  const api = createPanelApi('admin', 'https://admin.example.test')
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), [
    { path: '/', name: 'home', component: { render: () => h('h2', 'Dashboard') } },
    { path: '/databases', name: 'databases', component: DatabasesView },
  ])
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/databases')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('alice_app'))
  expect(unload()).toBe(true)

  let navigation: ReturnType<typeof router.push> | undefined
  if (action === 'creation') {
    root.button('New database').click()
    await nextTick()
    const [select] = root.findAll('form')[0].findAll('select')
    select.options[1].selected = true
    select.dispatchEvent(new Event('change'))
    for (const input of root.findAll('input')) {
      input.value = 'app'
      input.dispatchEvent(new Event('input'))
    }
    await nextTick()
    const [form] = root.findAll('form')
    const submit = form.props.onSubmit as (event: Event) => void
    submit(new Event('submit', { cancelable: true }))
  } else {
    // Start navigation first and let it wait for the session check.
    holdRestore = true
    navigation = router.push('/')
    await vi.waitFor(() => expect(requests.filter(({ url }) => url.endsWith('/api/admin/me'))).toHaveLength(2))
    root.button('Reset password').click()
    await nextTick()
    root.findAll('dialog')[0].button('Reset password').click()
  }

  const mutation = () => requests.find(({ method, url }) => method === 'POST' && url.endsWith(endpoint))
  await vi.waitFor(() => expect(mutation()).toBeDefined())
  holdRestore = false
  finishRestore(Response.json(user))
  expect(isNavigationFailure(await (navigation ?? router.push('/')), NavigationFailureType.aborted)).toBe(true)
  expect(router.currentRoute.value.name).toBe('databases')
  expect(mutation()?.signal.aborted).toBe(false)
  expect(unload()).toBe(false)
  expect(root.button('Sign out').props.disabled).toBe(true)
  root.button('Sign out').click()
  await nextTick()
  expect(requests.some(({ url }) => url.endsWith('/api/auth/logout'))).toBe(false)

  finishRequest(Response.json({ password: 'generated-test-password' }))
  await vi.waitFor(() => expect(root.findAll('input')[0]?.value).toBe('generated-test-password'))
  expect(isNavigationFailure(await router.push('/'), NavigationFailureType.aborted)).toBe(true)
  expect(unload()).toBe(false)
  expect(root.button('Sign out').props.disabled).toBe(true)

  root.button('Done').click()
  await nextTick()
  expect(root.findAll('input').filter(({ props }) => props.type !== 'search')).toHaveLength(0)
  expect(unload()).toBe(true)
  expect(root.button('Sign out').props.disabled).toBe(false)
  await router.push('/')
  expect(router.currentRoute.value.name).toBe('home')
})

test.each(['admin', 'client'] as const)('the %s database page supports PostgreSQL', async (role) => {
  const account = { id: 1, username: 'alice', status: 'active', database_count: 0, plan: { max_databases: 1 } }
  let enabled = role === 'client'
  let created: unknown
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    const base = `/api/${role}`
    if (path === `/api/${role === 'admin' ? 'admin' : 'auth'}/me`) return Response.json({ role })
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'token' })
    if (path === `${base}/accounts`) return Response.json([account])
    if (path === `${base}/jobs/91`) {
      enabled = true
      return Response.json({ id: '91', kind: 'postgresql.enable', status: 'ok' })
    }
    if (path === `${base}/databases/postgresql`) {
      if (request.method === 'POST') return Response.json({ job_id: '91' }, { status: 202 })
      return Response.json({ enabled, socket: '/run/postgresql', port: 55432, pending_job_id: null })
    }
    if (path === `${base}/databases`) {
      if (request.method === 'POST') {
        created = await request.json()
        return Response.json({ password: 'generated-postgresql-password' }, { status: 201 })
      }
      return Response.json([{ id: 42, account_id: 1, account_username: 'alice',
        name: 'alice_existing', db_user: 'alice_existing', engine: 'postgresql', phpmyadmin_available: false }])
    }
    throw new Error(`Unexpected request: ${request.method} ${path}`)
  })

  const app = renderer.createApp({ render: () => h(AppShell, { title: 'Lpanel' }) })
  const pinia = createPinia()
  const api = createPanelApi(role, `https://${role}.example.test`)
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), [
    { path: '/', name: 'home', component: { render: () => h('h2', 'Overview') } },
    { path: '/databases', name: 'databases', component: role === 'admin' ? DatabasesView : ClientDatabasesView },
  ])
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/databases')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('alice_existing'))
  expect(root.content).not.toContain('Open phpMyAdmin')

  if (role === 'admin') {
    root.button('Enable PostgreSQL').click()
    await nextTick()
    root.findAll('dialog')[0].button('Enable PostgreSQL').click()
    await vi.waitFor(() => expect(root.content).toContain('Completed'))
    root.button('New database').click()
  }
  await vi.waitFor(() => expect(root.content).toContain('/run/postgresql'))
  await nextTick()
  const [form] = root.findAll('form')
  const [accountSelect, engineSelect] = form.findAll('select')
  accountSelect.options[1].selected = true
  accountSelect.dispatchEvent(new Event('change'))
  engineSelect.options[1].selected = true
  engineSelect.dispatchEvent(new Event('change'))
  for (const input of form.findAll('input')) {
    input.value = 'app'
    input.dispatchEvent(new Event('input'))
  }
  await nextTick()
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(created).toEqual({
    account_id: 1, engine: 'postgresql', name: 'alice_app', db_user: 'alice_app',
  }))
  await vi.waitFor(() => expect(root.findAll('input')[0]?.value).toBe('generated-postgresql-password'))
})
