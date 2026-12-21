// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'

import { createPanelApi, panelApiKey, type PanelRole } from '../src/shared/api/panel'
import PageCacheSettings from '../src/shared/components/PageCacheSettings.vue'
import { renderer, TestNode } from './renderer'

afterEach(() => vi.restoreAllMocks())

function mount(role: PanelRole) {
  const panel = renderer.createApp(PageCacheSettings, { siteId: 42 })
  panel.provide(panelApiKey, createPanelApi(role, 'https://panel.example.test')).use(createPinia())
  const root = new TestNode('root')
  panel.mount(root)
  onTestFinished(() => panel.unmount())
  return root
}

test.each(['admin', 'client'] as const)('%s can enable the cache and purge one URL or all URLs', async (role) => {
  const endpoint = '/api/' + role + '/sites/42/page-cache'
  const state = { enabled: false, wordpress: false, pending: false, error: null, size_mb: 0, plan_size_mb: 25, available: true, paused_for_protection: false }
  const operations: { method: string; body: unknown }[] = []
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'cache-token' })
    if (request.method === 'GET' && path === endpoint) return Response.json(state)
    expect(request.headers.get('X-CSRF-Token')).toBe('cache-token')
    operations.push({ method: request.method, body: await request.json() })
    if (request.method === 'PUT' && path === endpoint) {
      return Response.json({ ...state, enabled: true, size_mb: 25 })
    }
    expect(path).toBe(endpoint + '/purge')
    return new Response(null, { status: 204 })
  })
  const root = mount(role)
  await vi.waitFor(() => expect(root.content).toContain('Enable page cache'))
  expect(root.content).toContain('25 MiB')
  expect(root.content).toContain('Cache-Control: public')
  root.button('Enable page cache').click()
  await vi.waitFor(() => expect(root.content).toContain('Purge all'))
  expect(root.content).toContain('Exact URL or path')
  const [input] = root.findAll('input')
  input.value = '/news/'
  const update = input.props.onInput as (event: { target: TestNode }) => void
  update({ target: input })
  const [form] = root.findAll('form')
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(operations).toContainEqual({ method: 'POST', body: { url: '/news/' } }))
  await vi.waitFor(() => expect(input.value).toBe(''))
  root.button('Purge all').click()
  await vi.waitFor(() => expect(operations).toContainEqual({ method: 'POST', body: { url: null } }))
  expect(operations[0]).toEqual({ method: 'PUT', body: { enabled: true, wordpress: false } })
  expect(root.findAll('a')[0].props.href).toBe(endpoint + '/wordpress-helper')
  expect(fetchMock).toHaveBeenCalledTimes(7)
})

test('a pending WordPress profile shows the reconciliation error and hides purge controls', async () => {
  const state = {
    enabled: true,
    wordpress: false,
    pending: false,
    error: null,
    size_mb: 25,
    plan_size_mb: 25,
    available: true,
    paused_for_protection: false,
  }
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    if (new URL(request.url).pathname === '/api/auth/csrf') {
      return Response.json({ csrf_token: 'cache-token' })
    }
    if (request.method === 'GET') return Response.json(state)
    expect(await request.json()).toEqual({ enabled: true, wordpress: true })
    return Response.json({
      ...state,
      wordpress: true,
      pending: true,
      error: 'Could not apply page cache settings. The panel will retry.',
    })
  })
  const root = mount('client')
  await vi.waitFor(() => expect(root.content).toContain('Purge all'))
  const [profile] = root.findAll('select')
  profile.value = 'wordpress'
  const change = profile.props.onChange as (event: { target: TestNode }) => void
  change({ target: profile })
  await vi.waitFor(() => expect(root.content).toContain('The panel will retry.'))
  expect(root.content).not.toContain('Purge all')
  expect(fetchMock).toHaveBeenCalledTimes(3)
})
