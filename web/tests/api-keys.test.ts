// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'

import { adminSections } from '../src/admin/routes'
import { clientRoutes } from '../src/panel/routes'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import type { components } from '../src/shared/api/schema'
import ApiKeysView from '../src/shared/views/ApiKeysView.vue'
import { renderer, TestNode } from './renderer'

afterEach(() => vi.restoreAllMocks())

test.each(['client', 'admin'] as const)('the %s panel manages its own API keys and reveals a new key once', async (role) => {
  const path = '/api/auth/api-keys'
  const origin = `https://${role}.example.test`
  const token = 'lpk_test-only-token'
  const area = role === 'client' ? 'sites' : 'firewall'
  const scopes = { [area]: 'full' as const }
  const keyId = 'a'.repeat(32)
  let keys: components['schemas']['ApiKeyView'][] = []
  const writes: string[] = []
  const routes = role === 'client' ? clientRoutes : adminSections
  expect(routes.find((route) => route.name === 'api-keys')?.path).toBe('/api-keys')

  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const url = new URL(request.url)
    expect(url.origin).toBe(origin)
    expect(request.headers.has('Authorization')).toBe(false)
    if (url.pathname === '/api/auth/csrf') return Response.json({ csrf_token: 'browser-csrf' })
    if (url.pathname === path && request.method === 'GET') {
      return Response.json({ keys, areas: [{ area, permissions: ['read', 'full'] }] })
    }
    expect(request.headers.get('X-CSRF-Token')).toBe('browser-csrf')
    if (url.pathname === path && request.method === 'POST') {
      const body = await request.json() as components['schemas']['ApiKeyCreate']
      expect(body).toMatchObject({
        name: 'Deployment',
        allowed_ips: ['192.0.2.2', '2001:db8::/32'],
        scopes,
      })
      expect(Date.parse(body.expires_at)).toBeGreaterThan(Date.now())
      const metadata = {
        id: keyId, name: body.name, scopes, allowed_ips: body.allowed_ips ?? [],
        created_at: new Date().toISOString(), expires_at: body.expires_at, last_used_at: null,
      }
      writes.push('create')
      keys = [metadata]
      return Response.json({ metadata, token }, { status: 201 })
    }
    if (url.pathname === `${path}/${keyId}` && request.method === 'DELETE') {
      writes.push('revoke')
      keys = []
      return new Response(null, { status: 204 })
    }
    throw new Error(`Unexpected request: ${request.method} ${url.pathname}`)
  })

  const app = renderer.createApp(ApiKeysView)
  app.use(createPinia()).provide(panelApiKey, createPanelApi(role, origin))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('No API keys'))
  root.button('Create API key').click()
  await nextTick()
  const form = root.findAll('form')[0]!
  const name = form.findAll('input')[0]!
  const allowList = form.findAll('textarea')[0]!
  const scopeSelect = form.findAll('select')[0]!
  expect(form.content).toContain(role === 'client' ? 'Sites and SSL' : 'Firewall')
  expect(root.button('Create key').props.disabled).toBe(true)
  name.value = 'Deployment'
  name.dispatchEvent(new Event('input'))
  allowList.value = '192.0.2.2\n 2001:db8::/32'
  allowList.dispatchEvent(new Event('input'))
  scopeSelect.options.find(({ value }) => value === 'full')!.selected = true
  scopeSelect.dispatchEvent(new Event('change'))
  await nextTick()
  expect(root.button('Create key').props.disabled).toBe(false)
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit'))

  await vi.waitFor(() => expect(root.findAll('input').find(({ props }) => props.type !== 'search')?.value).toBe(token))
  expect(root.content).toContain('shown only once')
  root.button('Done').click()
  await vi.waitFor(() => expect(root.findAll('dialog')).toHaveLength(0))
  expect(root.content).toContain('Deployment')
  expect(root.content).toContain('Full access')
  expect(root.content).toContain('Never')
  expect(root.findAll('input').filter(({ props }) => props.type !== 'search')).toHaveLength(0)
  expect(root.content).not.toContain(token)

  root.button('Revoke').click()
  await vi.waitFor(() => expect(root.content).toContain('Revoke Deployment?'))
  root.button('Cancel').click()
  await vi.waitFor(() => expect(root.findAll('dialog')).toHaveLength(0))
  expect(writes).toEqual(['create'])
  root.button('Revoke').click()
  await vi.waitFor(() => expect(root.content).toContain('Revoke Deployment?'))
  root.button('Revoke key').click()
  await vi.waitFor(() => expect(root.content).toContain('No API keys'))
  expect(writes).toEqual(['create', 'revoke'])
})
