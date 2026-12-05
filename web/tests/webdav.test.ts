// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'

import { createClientApi } from '../src/panel/api'
import { clientRoutes } from '../src/panel/routes'
import WebdavView from '../src/panel/views/WebdavView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { renderer, TestNode } from './renderer'

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test('WebDAV management uses the selected account and protects writes with CSRF', async () => {
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    if (request.url.endsWith('/api/auth/csrf')) return Response.json({ csrf_token: 'client-csrf' })
    requests.push(request)
    return request.method === 'DELETE' ? new Response(null, { status: 204 }) : Response.json({})
  })
  const api = createClientApi(createPanelApi('client', 'https://panel.example.test'))
  const { signal } = new AbortController()
  const create = { name: 'share', site_id: 4, read_only: true, password: 'long-webdav-password' }
  const edit = { read_only: false, password: null }
  await api.webdavLogins(7, signal)
  await api.createWebdavLogin(7, create, signal)
  await api.updateWebdavLogin(7, 'share', edit, signal)
  await api.deleteWebdavLogin(7, 'share', signal)

  const path = '/api/client/accounts/7/webdav'
  expect(requests.map(({ method, url }) => [method, new URL(url).pathname])).toEqual([
    ['GET', path], ['POST', path], ['PUT', `${path}/share`], ['DELETE', `${path}/share`],
  ])
  expect(await requests[1].json()).toEqual(create)
  expect(await requests[2].json()).toEqual(edit)
  expect(requests.slice(1).every((request) => request.headers.get('X-CSRF-Token') === 'client-csrf')).toBe(true)
  expect(clientRoutes.find(({ name }) => name === 'webdav')?.path).toBe('/webdav')
})

test('a client can create, edit, and revoke access on a selected HTTPS site', async () => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const site = { id: 14, domain: 'bob.example.test' }
  const base = '/api/client/accounts'
  const url = 'https://bob.example.test/.well-known/lpanel-webdav/share/'
  const password = 'long-webdav-password'
  const csrfToken = '2b'.repeat(32)
  const row = { name: 'share', site_id: site.id, url, directory: '.lpanel-webdav-share', read_only: true, available: true }
  const mutations: string[] = []
  let logins: (typeof row & { csrf_token: string | null })[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'client-csrf' })
    if (path === base) return Response.json([
      { id: 3, username: 'alice', status: 'active' },
      { id: 7, username: 'bob', status: 'active' },
    ])
    if (path === `${base}/3/webdav`) return Response.json({ sites: [], logins: [], limit: 10 })
    if (request.method === 'GET' && path === `${base}/7/webdav`) {
      return Response.json({ sites: [site], logins, limit: 10 })
    }
    expect(path).toBe(`${base}/7/webdav${request.method === 'POST' ? '' : '/share'}`)
    mutations.push(request.method)
    if (request.method === 'DELETE') {
      logins = []
      return new Response(null, { status: 204 })
    }
    const body = await request.json()
    if (request.method === 'POST') {
      expect(body).toEqual({ name: 'share', site_id: site.id, read_only: true, password })
    } else {
      expect(body).toEqual({ read_only: false, password: null })
    }
    logins = [{ ...row, read_only: body.read_only, csrf_token: body.read_only ? null : csrfToken }]
    return Response.json(logins[0])
  })
  const app = renderer.createApp(WebdavView)
  app.use(createPinia()).provide(panelApiKey, createPanelApi('client', 'https://panel.example.test'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  const submit = () => {
    const [form] = root.findAll('form')
    const handler = form.props.onSubmit as (event: Event) => void
    handler(new Event('submit', { cancelable: true }))
  }
  await vi.waitFor(() => expect(root.content).toContain('Enable HTTPS'))
  const [account] = root.findAll('select')
  account.value = '7'
  const change = account.props.onChange as (event: { target: TestNode }) => void
  change({ target: account })
  await vi.waitFor(() => expect(root.content).toContain('Add WebDAV account'))
  root.button('Add WebDAV account').click()
  await nextTick()
  const [name, secret] = root.findAll('input')
  name.value = 'share'
  name.dispatchEvent(new Event('input'))
  secret.value = password
  secret.dispatchEvent(new Event('input'))
  submit()

  await vi.waitFor(() => expect(root.content).toContain(url))
  expect(root.content).toContain('Read only')
  expect(root.content).not.toContain('Write access token')
  root.button('Edit share').click()
  await nextTick()
  const [access] = root.findAll('form')[0].findAll('select')
  access.options[0].selected = false
  access.options[1].selected = true
  access.dispatchEvent(new Event('change'))
  submit()
  await vi.waitFor(() => {
    expect(root.findAll('form')).toHaveLength(0)
    expect(root.content).toContain('Read and write')
    expect(root.content).toContain('X-CSRF-Token')
    expect(root.content).toContain(csrfToken)
  })

  root.button('Remove share').click()
  await nextTick()
  expect(root.content).toContain('The files in .lpanel-webdav-share will stay in your home directory.')
  root.button('Remove access').click()
  await vi.waitFor(() => expect(root.content).toContain('No WebDAV accounts'))
  expect(mutations).toEqual(['POST', 'PUT', 'DELETE'])
})
