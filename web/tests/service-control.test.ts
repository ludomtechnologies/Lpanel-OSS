// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'

import ServicesView from '../src/admin/views/ServicesView.vue'
import ResourceUsageView from '../src/panel/views/ResourceUsageView.vue'
import { createPanelApi, CSRF_HEADER, panelApiKey, type PanelRole } from '../src/shared/api/panel'
import { renderer, TestNode } from './renderer'

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

function mount(view: typeof ServicesView | typeof ResourceUsageView, role: PanelRole) {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const app = renderer.createApp(view)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi(role, 'https://panel.example.test'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return root
}

test('critical service controls require confirmation and refresh current status', async () => {
  const services = [
    { service: 'nginx', status: 'active', critical: true },
    { service: 'postfix', status: 'inactive', critical: false },
  ]
  const changes: { path: string; csrf: string | null; body: unknown }[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'session-token' })
    if (path === '/api/admin/system/service-operations/1') {
      services[0].status = 'inactive'
      return Response.json({ job_id: '1', service: 'nginx', action: 'stop', status: 'succeeded' })
    }
    if (path === '/api/admin/system/service-operations/2') {
      services[1].status = 'active'
      return Response.json({ job_id: '2', service: 'postfix', action: 'start', status: 'succeeded' })
    }
    if (request.method === 'GET') return Response.json({ services })
    const body = request.body ? await request.json() : null
    changes.push({ path, csrf: request.headers.get(CSRF_HEADER), body })
    if (path.endsWith('/nginx/stop/1')) return new Response(null, { status: 204 })
    return Response.json({ job_id: path.endsWith('/nginx/stop') ? '1' : '2' }, { status: 202 })
  })
  const root = mount(ServicesView, 'admin')
  await vi.waitFor(() => expect(root.content).toContain('nginxactive'))
  function click(label: string) {
    const button = root.findAll('button').find((element) => element.props['aria-label'] === label)
    expect(button).toBeDefined()
    button?.click()
  }
  click('Stop nginx')
  await vi.waitFor(() => expect(root.content).toContain('You will need server access'))
  expect(changes).toEqual([])
  root.findAll('dialog')[0].button('Cancel').click()
  await vi.waitFor(() => expect(root.findAll('dialog')).toHaveLength(0))
  expect(changes).toEqual([])
  click('Stop nginx')
  await vi.waitFor(() => expect(root.findAll('dialog')).toHaveLength(1))
  root.findAll('dialog')[0].button('Stop').click()
  await vi.waitFor(() => expect(root.content).toContain('nginxinactive'))
  click('Start postfix')
  await vi.waitFor(() => expect(root.content).toContain('postfixactive'))
  expect(changes).toEqual([
    { path: '/api/admin/system/services/nginx/stop', csrf: 'session-token', body: { confirmed: true } },
    { path: '/api/admin/system/services/nginx/stop/1', csrf: 'session-token', body: null },
    { path: '/api/admin/system/services/postfix/start', csrf: 'session-token', body: { confirmed: false } },
  ])
})

test('nginx restart recovers the verified job result after the panel disconnects', async () => {
  const services = [{ service: 'nginx', status: 'active', critical: true }]
  const saved = new Map<string, string>()
  vi.stubGlobal('sessionStorage', {
    getItem: (key: string) => saved.get(key),
    setItem: (key: string, value: string) => saved.set(key, value),
    removeItem: (key: string) => saved.delete(key),
  })
  const changes: string[] = []
  let polls = 0
  let inventoryReads = 0
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'session-token' })
    if (path === '/api/admin/system/services') {
      inventoryReads++
      return Response.json({ services })
    }
    if (request.method === 'POST') {
      changes.push(path)
      expect(request.headers.get(CSRF_HEADER)).toBe('session-token')
      if (path.endsWith('/restart')) {
        expect(await request.json()).toEqual({ confirmed: true })
        return Response.json({ job_id: '9007199254740993' }, { status: 202 })
      }
      expect(JSON.parse(saved.get('lpanel.service-operations') ?? '{}')).toEqual({ nginx: '9007199254740993' })
      throw new TypeError('nginx stopped during acknowledgement')
    }
    expect(path).toBe('/api/admin/system/service-operations/9007199254740993')
    polls++
    if (polls === 1) throw new TypeError('nginx is offline')
    if (polls === 2) return Response.json({ detail: 'Unavailable' }, { status: 503 })
    if (polls === 3) return Response.json({ job_id: '9007199254740993', service: 'nginx', action: 'restart', status: 'running' })
    return Response.json({ job_id: '9007199254740993', service: 'nginx', action: 'restart', status: 'succeeded' })
  })
  const root = mount(ServicesView, 'admin')
  await vi.waitFor(() => expect(root.content).toContain('nginxactive'))
  root.findAll('button').find((button) => button.props['aria-label'] === 'Restart nginx')?.click()
  await vi.waitFor(() => expect(root.findAll('dialog')).toHaveLength(1))
  expect(changes).toEqual([])
  root.findAll('dialog')[0].button('Restart').click()
  await vi.waitFor(() => expect(root.content).toContain('Waiting for the panel to reconnect'))
  expect(root.content).not.toContain('Restart completed')
  expect(inventoryReads).toBe(1)
  await vi.waitFor(() => expect(root.content).toContain('Restart completed for nginx.'), { timeout: 5_000 })
  expect(changes).toEqual([
    '/api/admin/system/services/nginx/restart',
    '/api/admin/system/services/nginx/restart/9007199254740993',
  ])
  expect(polls).toBe(4)
  expect(inventoryReads).toBe(2)
  expect(saved.get('lpanel.service-operations')).toBe('{}')
})

test('the Services page resumes a saved restart and reports the job failure', async () => {
  const removeItem = vi.fn()
  vi.stubGlobal('sessionStorage', {
    getItem: (key: string) => key === 'lpanel.nginx-restart-job' ? '42' : null,
    setItem: vi.fn(),
    removeItem,
  })
  const mockFetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    expect(request.method).toBe('GET')
    const path = new URL(request.url).pathname
    if (path === '/api/admin/system/service-operations/42') {
      return Response.json({ job_id: '42', service: 'nginx', action: 'restart', status: 'failed', error: 'nginx failed to start' })
    }
    return Response.json({ services: [{ service: 'nginx', status: 'active', critical: true }] })
  })
  const root = mount(ServicesView, 'admin')
  await vi.waitFor(() => expect(root.content).toContain('nginx failed to start'))
  expect(root.content).not.toContain('Restart completed')
  expect(removeItem).toHaveBeenCalledWith('lpanel.nginx-restart-job')
  expect(mockFetch.mock.calls.some(([input]) => (input as Request).url.endsWith('/service-operations/42'))).toBe(true)
})

test('a service conflict tracks the running operation while other controls remain available', async () => {
  const services = [
    { service: 'postfix', status: 'active', critical: false },
    { service: 'dovecot', status: 'inactive', critical: false },
  ]
  let polls = 0
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'session-token' })
    if (path === '/api/admin/system/services') return Response.json({ services })
    if (path.endsWith('/postfix/restart')) return Response.json({ job_id: '5' }, { status: 409 })
    if (path.endsWith('/dovecot/start')) return Response.json({ job_id: '6' }, { status: 202 })
    if (path.endsWith('/5')) {
      polls++
      return Response.json({
        job_id: '5', service: 'postfix', action: 'stop', status: polls === 1 ? 'running' : 'timed_out',
      })
    }
    expect(path).toBe('/api/admin/system/service-operations/6')
    return Response.json({ job_id: '6', service: 'dovecot', action: 'start', status: 'succeeded' })
  })
  const root = mount(ServicesView, 'admin')
  await vi.waitFor(() => expect(root.content).toContain('postfixactive'))
  root.findAll('button').find((button) => button.props['aria-label'] === 'Restart postfix')?.click()
  await vi.waitFor(() => expect(root.content).toContain('Stop running for postfix (operation 5).'))
  const otherService = root.findAll('button').find((button) => button.props['aria-label'] === 'Start dovecot')
  expect(otherService?.props.disabled).toBe(false)
  otherService?.click()
  await vi.waitFor(() => expect(root.content).toContain('Start completed for dovecot.'))
  await vi.waitFor(() => expect(root.content).toContain('Stop timed out for postfix.'), { timeout: 3_000 })
})

test('resource usage updates with account selection and distinguishes missing metrics from zero', async () => {
  const requests: string[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const path = new URL((input as Request).url).pathname
    requests.push(path)
    if (path === '/api/client/accounts') return Response.json([
      { id: 1, username: 'alice', status: 'active' },
      { id: 9007199254740992, id_exact: '9007199254740993', username: 'bob', status: 'suspended' },
      { id: 3, username: 'pending', status: 'deleting' },
    ])
    if (path.includes('/1/')) return Response.json({ supported: true, groups: [
      { label: 'alice.example.test/app', cpu_usec: 500_000, memory_bytes: 2048, read_bytes: 0, write_bytes: null, tasks: 6 },
    ] })
    return Response.json({ supported: false, groups: [] })
  })
  const root = mount(ResourceUsageView, 'client')
  await vi.waitFor(() => expect(root.content).toContain('alice.example.test/app'))
  expect(root.content).toContain('0.5 s2 KiB0 B—6')
  const [select] = root.findAll('select')
  expect(select.options.map((option) => option.content)).toEqual(['alice', 'bob'])
  for (const option of select.options) option.selected = option.value === '9007199254740993'
  select.dispatchEvent(new Event('change'))
  await vi.waitFor(() => expect(root.content).toContain('Resource accounting is unavailable'))
  expect(root.content).not.toContain('alice.example.test/app')
  expect(requests).toEqual([
    '/api/client/accounts', '/api/client/accounts/1/resource-usage', '/api/client/accounts/9007199254740993/resource-usage',
  ])
})
