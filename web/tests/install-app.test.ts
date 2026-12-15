// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { h, nextTick } from 'vue'
import { createMemoryHistory, isNavigationFailure, NavigationFailureType } from 'vue-router'

import LoginView from '../src/panel/LoginView.vue'
import WordPressManager from '../src/panel/components/WordPressManager.vue'
import { clientPanelRoutes } from '../src/panel/routes'
import JobView from '../src/panel/views/JobView.vue'
import { createPanelApi, panelApiKey, type Job } from '../src/shared/api/panel'
import Panel from '../src/panel/App.vue'
import { createPanelRouter } from '../src/shared/router'
import { useSessionStore } from '../src/shared/session'
import { renderer, TestNode } from './renderer'

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

async function mountSites(password: string | null) {
  vi.stubGlobal('window', new EventTarget())
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    requests.push(request)
    switch (new URL(request.url).pathname) {
      case '/api/auth/me':
        return Response.json({ id: 1, role: 'client', email: 'alice@example.test' })
      case '/api/client/accounts':
        return Response.json([{ id: 1, username: 'alice', status: 'active', plan: { max_sites: 1, max_domain_attachments: 10 }, site_count: 1 }])
      case '/api/client/sites':
        return Response.json([{ id: 5, account_id: 1, domain: 'alice.example.test', php_version: '8.3', aliases: [], pointers: [] }])
      case '/api/client/apps':
        return Response.json([
          {
            app: 'wordpress', enabled: true, default_version: '6.8.1',
            wordpress_sets: [{ slug: 'store', plugins: ['woocommerce'], theme: 'storefront' }],
          },
          { app: 'laravel', enabled: true, default_version: '^12.0' },
        ])
      case '/api/auth/csrf':
        return Response.json({ csrf_token: 'client-token' })
      case '/api/client/sites/5/appinstall':
        return Response.json({ job_id: '42', password }, { status: 202 })
      default:
        throw new Error(`Unexpected request ${request.method} ${request.url}`)
    }
  })
  const pinia = createPinia()
  const api = createPanelApi('client', 'https://panel.example.test')
  const loadJob = vi.spyOn(api, 'job')
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), [
    { path: '/', name: 'home', component: { render: () => h('h2', 'Overview') } },
    ...clientPanelRoutes.filter(({ name }) => name !== 'home'),
  ])
  const app = renderer.createApp(Panel)
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/sites')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('alice.example.test'))
  root.button('Install app').click()
  await vi.waitFor(() => expect(root.findAll('input')[0]?.value).toBe('6.8.1'))
  return { root, requests, loadJob, router }
}

function input(field: TestNode, value: string) {
  field.value = value
  field.dispatchEvent(new Event('input'))
}

async function submit(root: TestNode) {
  const [form] = root.findAll('form')
  const handler = form.props.onSubmit as (event: Event) => void
  handler(new Event('submit', { cancelable: true }))
  await nextTick()
}

function job(status: Job['status'], phase?: string, step = 0, error: string | null = null): Job {
  return {
    id: 42, kind: 'appinstall.run', status, result: phase ? { phase, step } : null,
    error, created_at: '', finished_at: null,
  }
}

test('pushing WordPress staging confirms replacement of the linked site', async () => {
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    requests.push(request)
    switch (new URL(request.url).pathname) {
      case '/api/client/sites/5/wordpress/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa':
        return Response.json({ ready: true, native_updates: 'off', core_auto_updates: 'off', plugins: [], themes: [] })
      case '/api/client/sites':
        return Response.json([
          { id: 6, account_id: 2, ssl_enabled: true, domain: 'alice.example.test' },
          { id: 7, account_id: 1, ssl_enabled: true, domain: 'alice.example.test' },
        ])
      case '/api/auth/csrf': return Response.json({ csrf_token: 'client-token' })
      case '/api/client/sites/5/wordpress/copy': return Response.json({ id: '42' }, { status: 202 })
      case '/api/client/jobs/42': return Response.json(job('ok'))
      default: throw new Error(`Unexpected request ${request.url}`)
    }
  })
  const app = renderer.createApp(WordPressManager, {
    siteId: 5, path: '/', installationId: 'a'.repeat(32), accountId: 1,
    domain: 'stage.alice.example.test', stagingFor: 'alice.example.test',
  })
  app.provide(panelApiKey, createPanelApi('client', 'https://panel.example.test')).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('Push to live'))
  root.button('Push to live').click()
  await vi.waitFor(() => expect(root.content).toContain('Back up and push'))
  await submit(root)
  expect(requests.every(request => request.method !== 'POST')).toBe(true)
  const confirmation = root.findAll('input').find(field => field.props.type === 'checkbox')!
  Object.assign(confirmation, { checked: true })
  confirmation.dispatchEvent(new Event('change'))
  await submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Completed'))
  const post = requests.find(request => request.url.endsWith('/wordpress/copy'))
  expect(post?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await post?.json()).toEqual({ mode: 'push', installation_id: 'a'.repeat(32), destination_site_id: 7 })
})

test('the client can recover the password from the installation job details', async () => {
  const password = 'recovered-password-for-test'
  vi.stubGlobal('window', new EventTarget())
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    requests.push(request)
    switch (new URL(request.url).pathname) {
      case '/api/auth/me': return Response.json({ id: 1, role: 'client' })
      case '/api/client/jobs/42': return Response.json({ ...job('ok'), app_install_password_available: true })
      case '/api/auth/csrf': return Response.json({ csrf_token: 'client-token' })
      case '/api/client/jobs/42/appinstall/password': return Response.json({ password })
      default: throw new Error(`Unexpected request ${request.method} ${request.url}`)
    }
  })
  const pinia = createPinia()
  const api = createPanelApi('client', 'https://panel.example.test')
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), undefined, JobView)
  const app = renderer.createApp(Panel)
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/jobs/42')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.content).toContain('Recover administrator password'))
  root.button('Recover administrator password').click()
  await vi.waitFor(() => expect(root.findAll('input')[0]?.value).toBe(password))
  const recovery = requests.find((request) => request.method === 'POST')
  expect(recovery?.url).toBe('https://panel.example.test/api/client/jobs/42/appinstall/password')
  expect(recovery?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(recovery?.cache).toBe('no-store')
  root.button('Done').click()
  await nextTick()
  expect(root.findAll('input')).toHaveLength(0)
  expect(root.content).not.toContain('Recover administrator password')
})

test('installs WordPress in a subfolder, shows its generated password once, and polls to completion', async () => {
  const password = 'generated-password-for-test'
  const copy = vi.fn().mockResolvedValue(undefined)
  vi.stubGlobal('navigator', { clipboard: { writeText: copy } })
  const stored = new Map<string, string>()
  vi.stubGlobal('sessionStorage', { getItem: (key: string) => stored.get(key), setItem: (key: string, value: string) => stored.set(key, value) })
  const { root, requests, loadJob, router } = await mountSites(password)
  const first = { ...job('running', 'download', 1), app_install_password_available: false, install_target: null,
    install_steps: [{ at: '2026-12-15T20:21:01Z', phase: 'download', message: 'Downloading and verifying the release' }] }
  const second = { ...first, ...job('running', 'create_database', 3), install_steps: [...first.install_steps,
    { at: '2026-12-15T20:21:03Z', phase: 'create_database', message: password },
    { at: '2026-12-15T20:21:04Z', phase: '/etc/lpanel/secrets.env', message: password }] }
  loadJob.mockResolvedValueOnce(first)
    .mockResolvedValueOnce(second)
    .mockResolvedValueOnce({ ...second, ...job('ok'), install_target: {
      site_id: 5, app: 'wordpress', domain: 'alice.example.test', path: '/blog', ssl_enabled: true, is_copy: false,
    } })
  vi.useFakeTimers()

  const [version, path] = root.findAll('input').filter(({ props }) => props.type !== 'search')
  expect(path.value).toBe('/')
  input(version, '6.8.2')
  input(path, '/blog')
  const extensionSet = root.findAll('select').find(field => field.options.some(option => option.content === 'store'))!
  extensionSet.options.find(option => option.content === 'store')!.selected = true
  extensionSet.dispatchEvent(new Event('change'))
  await submit(root)
  expect(root.content).toContain('WordPress 6.8.2 on alice.example.test/blog')
  expect(root.content).toContain('Extension set store')
  expect(root.findAll('input').filter(({ props }) => props.type !== 'search')[1].value).toBe('alice@example.test')
  input(root.findAll('input').filter(({ props }) => props.type !== 'search')[0], 'site-admin')
  await submit(root)

  await vi.waitFor(() => expect(root.findAll('input').filter(({ props }) => props.type !== 'search')[0]?.value).toBe(password))
  const request = requests.find((item) => item.url.endsWith('/api/client/sites/5/appinstall'))
  expect(request?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await request?.json()).toEqual({
    app: 'wordpress', version: '6.8.2', path: '/blog',
    admin_user: 'site-admin', admin_email: 'alice@example.test', wordpress_set: 'store',
  })
  expect(isNavigationFailure(await router.push('/'), NavigationFailureType.aborted)).toBe(true)
  const dialog = root.findAll('dialog')[0]
  expect(dialog.props['aria-label']).toBe('Installing WordPress on alice.example.test')
  expect(dialog.content).toContain('Downloading and verifying the release')
  dialog.button('Hide terminal').click()
  await nextTick()
  expect(root.findAll('dialog')).toHaveLength(0)
  await vi.advanceTimersByTimeAsync(1_000)
  const chip = root.findAll('button').find((node) => node.props['data-terminal-chip'] === 'job:42')!
  expect(chip.content).toContain('Installing…')
  chip.click()
  await nextTick()
  const log = root.findAll('dialog')[0].findAll('ol')[0]
  expect(log.content).toContain('Downloading and verifying the release')
  expect(log.content).toContain('Creating the database')
  expect(log.content).not.toContain(password)
  root.findAll('button').find((node) => node.content.trim() === 'Copy log')!.click()
  await nextTick()
  expect(copy.mock.calls[0]?.[0]).toContain('Creating the database')
  expect(copy.mock.calls[0]?.[0]).not.toMatch(/generated-password|secrets\.env/)
  expect([...stored.values()].join('')).not.toContain(password)

  root.button('Done').click()
  await nextTick()
  expect(root.findAll('input').filter(({ props }) => props.type !== 'search')).toHaveLength(0)
  await vi.advanceTimersByTimeAsync(1_000)
  expect(root.content).toContain('Completed')
  expect(root.findAll('a').some((node) => node.props.href === 'https://alice.example.test/blog/wp-login.php')).toBe(true)
  expect(root.findAll('input').filter(({ props }) => props.type !== 'search')).toHaveLength(0)
  await vi.advanceTimersByTimeAsync(2_000)
  expect(loadJob).toHaveBeenCalledTimes(3)
})

test('shows Laravel rollback while running and the failure after cleanup', async () => {
  const { root, requests, loadJob } = await mountSites(null)
  loadJob.mockResolvedValueOnce(job('running', 'composer_project', 1))
    .mockResolvedValueOnce(job('running', 'rollback'))
    .mockResolvedValueOnce(job('failed', 'rollback_complete', 0, 'The app installation could not be completed.'))
  vi.useFakeTimers()

  const [select] = root.findAll('main')[0].findAll('select')
  expect(select.options.map((option) => option.content)).toEqual(['WordPress', 'Laravel'])
  const laravel = select.options.find((option) => option.content === 'Laravel')
  expect(laravel).toBeDefined()
  laravel!.selected = true
  select.dispatchEvent(new Event('change'))
  await nextTick()
  expect(root.content).toContain('Laravel installs at the site root.')
  expect(root.findAll('input').filter(({ props }) => props.type !== 'search')).toHaveLength(1)
  expect(root.findAll('input').filter(({ props }) => props.type !== 'search')[0].value).toBe('^12.0')
  await submit(root)
  expect(root.content).toContain('Laravel starts without a built-in administrator login.')
  expect(root.findAll('input').filter(({ props }) => props.type !== 'search')).toHaveLength(0)
  await submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Creating the Laravel project'))
  expect(await requests.find((item) => item.url.endsWith('/appinstall'))?.json()).toEqual({
    app: 'laravel', version: '^12.0', path: '/',
  })
  await vi.advanceTimersByTimeAsync(1_000)
  expect(root.content).toContain('Rolling back installation changes')
  expect(root.content).not.toContain('Rollback completed')
  await vi.advanceTimersByTimeAsync(1_000)
  expect(root.content).toContain('Failed')
  expect(root.content).toContain('Rollback completed')
  expect(root.content).toContain('Check the install path and database capacity before trying again.')
  expect(root.findAll('progress')).toHaveLength(0)
})


test('a tracked installation resumes from its ID after reload and polls only while visible', async () => {
  vi.useFakeTimers()
  const storage = new Map([['lpanel.terminal-jobs.client.1', JSON.stringify([
    { source: 'job', id: '42', title: 'Installing WordPress on alice.example.test', startedAt: '2026-12-15T20:21:00Z', href: '' },
  ])]])
  vi.stubGlobal('sessionStorage', { getItem: (key: string) => storage.get(key), setItem: (key: string, value: string) => storage.set(key, value) })
  const visibility = Object.assign(new EventTarget(), { hidden: true })
  vi.stubGlobal('document', visibility)
  const calls = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const path = new URL((input as Request).url).pathname
    if (path === '/api/auth/me') return Response.json({ id: 1, role: 'client' })
    if (path === '/api/client/jobs/42') return Response.json(job('running', 'publish'))
    throw new Error(`Unexpected request ${path}`)
  })
  const pinia = createPinia()
  const api = createPanelApi('client', 'https://panel.example.test')
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), [
    { path: '/', name: 'home', component: { render: () => h('h2', 'Overview') } },
    { path: '/another-page', name: 'another-page', component: { render: () => h('h2', 'Another page') } },
  ], JobView)
  const app = renderer.createApp(Panel)
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.advanceTimersByTimeAsync(3_000)
  const jobRequests = () => calls.mock.calls.filter(([request]) => (request as Request).url.endsWith('/jobs/42')).length
  expect(jobRequests()).toBe(0)
  expect(root.content).toContain('Installing WordPress on alice.example.test')

  visibility.hidden = false
  visibility.dispatchEvent(new Event('visibilitychange'))
  await vi.advanceTimersByTimeAsync(0)
  expect(jobRequests()).toBe(1)
  await router.push('/another-page')
  root.findAll('button').find((node) => node.props['data-terminal-chip'] === 'job:42')!.click()
  await nextTick()
  expect(root.findAll('dialog')[0].content).toContain('Publishing the application')
  visibility.hidden = true
  visibility.dispatchEvent(new Event('visibilitychange'))
  await vi.advanceTimersByTimeAsync(3_000)
  expect(jobRequests()).toBe(1)
})
