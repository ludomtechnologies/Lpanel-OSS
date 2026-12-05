// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { h, nextTick } from 'vue'
import { createMemoryHistory, isNavigationFailure, NavigationFailureType } from 'vue-router'

import LoginView from '../src/panel/LoginView.vue'
import { clientPanelRoutes } from '../src/panel/routes'
import JobView from '../src/panel/views/JobView.vue'
import { createPanelApi, panelApiKey, type Job } from '../src/shared/api/panel'
import AppShell from '../src/shared/components/AppShell.vue'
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
      case '/api/client/me':
        return Response.json({ role: 'client', email: 'alice@example.test' })
      case '/api/client/accounts':
        return Response.json([{ id: 1, username: 'alice', status: 'active', plan: { max_sites: 1, max_domain_attachments: 10 }, site_count: 1 }])
      case '/api/client/sites':
        return Response.json([{ id: 5, account_id: 1, domain: 'alice.example.test', php_version: '8.3', aliases: [], pointers: [] }])
      case '/api/client/apps':
        return Response.json([
          { app: 'wordpress', enabled: true, default_version: '6.8.1' },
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
    ...clientPanelRoutes.filter(({ name }) => name === 'sites' || name === 'site-uptime'),
  ])
  const app = renderer.createApp({ render: () => h(AppShell, { title: 'Lpanel' }) })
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

test('the client can recover the password from the installation job details', async () => {
  const password = 'recovered-password-for-test'
  vi.stubGlobal('window', new EventTarget())
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    requests.push(request)
    switch (new URL(request.url).pathname) {
      case '/api/client/me': return Response.json({ role: 'client' })
      case '/api/client/jobs/42': return Response.json({ ...job('ok'), app_install_password_available: true })
      case '/api/auth/csrf': return Response.json({ csrf_token: 'client-token' })
      case '/api/client/jobs/42/appinstall/password': return Response.json({ password })
      default: throw new Error(`Unexpected request ${request.method} ${request.url}`)
    }
  })
  const pinia = createPinia()
  const api = createPanelApi('client', 'https://panel.example.test')
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), undefined, JobView)
  const app = renderer.createApp({ render: () => h(AppShell, { title: 'Lpanel' }) })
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
  const { root, requests, loadJob, router } = await mountSites(password)
  loadJob.mockResolvedValueOnce(job('queued'))
    .mockResolvedValueOnce(job('running', 'create_database', 3))
    .mockResolvedValueOnce(job('ok'))
  vi.useFakeTimers()

  const [version, path] = root.findAll('input')
  expect(path.value).toBe('/')
  input(version, '6.8.2')
  input(path, '/blog')
  await submit(root)
  expect(root.content).toContain('WordPress 6.8.2 on alice.example.test/blog')
  expect(root.findAll('input')[1].value).toBe('alice@example.test')
  input(root.findAll('input')[0], 'site-admin')
  await submit(root)

  await vi.waitFor(() => expect(root.findAll('input')[0]?.value).toBe(password))
  const request = requests.find((item) => item.url.endsWith('/api/client/sites/5/appinstall'))
  expect(request?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await request?.json()).toEqual({
    app: 'wordpress', version: '6.8.2', path: '/blog',
    admin_user: 'site-admin', admin_email: 'alice@example.test',
  })
  expect(isNavigationFailure(await router.push('/'), NavigationFailureType.aborted)).toBe(true)
  expect(root.content).toContain('Queued')
  await vi.advanceTimersByTimeAsync(1_000)
  expect(root.content).toContain('Step 3 · Creating the database')

  root.button('Done').click()
  await nextTick()
  expect(root.findAll('input')).toHaveLength(0)
  await vi.advanceTimersByTimeAsync(1_000)
  expect(root.content).toContain('Completed')
  expect(root.findAll('input')).toHaveLength(0)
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
  expect(root.findAll('input')).toHaveLength(1)
  expect(root.findAll('input')[0].value).toBe('^12.0')
  await submit(root)
  expect(root.content).toContain('Laravel starts without a built-in administrator login.')
  expect(root.findAll('input')).toHaveLength(0)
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
  expect(root.content).toContain('The app installation could not be completed.')
  expect(root.findAll('progress')).toHaveLength(0)
})
