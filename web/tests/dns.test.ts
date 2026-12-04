// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'

import DnsView from '../src/shared/views/DnsView.vue'
import { createPanelApi, panelApiKey, type PanelRole } from '../src/shared/api/panel'
import { renderer, TestNode } from './renderer'

const domain = 'shop.customer.test'
const servers = ['ns1.dns.example.net', 'ns2.dns.example.net']
const record = { name: '@', type: 'A', ttl: 300, value: '192.0.2.5' }
const summary = { domain, status: 'published' }
const detail = { ...summary, revision: 4, nameservers: servers, record_limit: 3, records: [record] }

afterEach(() => vi.restoreAllMocks())

function mount(role: PanelRole, respond: (request: Request) => Response | Promise<Response>) {
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    requests.push(request)
    if (new URL(request.url).pathname === '/api/auth/csrf') {
      return Response.json({ csrf_token: 'dns-csrf' })
    }
    return respond(request)
  })
  const app = renderer.createApp(DnsView)
  app.use(createPinia()).provide(panelApiKey, createPanelApi(role, 'https://panel.example.test'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return { root, requests }
}

function submit(root: TestNode) {
  const [form] = root.findAll('form')
  const event = new Event('submit', { cancelable: true })
  const onSubmit = form.props.onSubmit as (event: Event) => void
  onSubmit(event)
  expect(event.defaultPrevented).toBe(true)
}

function fill(node: TestNode, value: string) {
  node.value = value
  node.dispatchEvent(new Event('input'))
}

function input(root: TestNode, label: string) {
  const field = root.findAll('input').find((node) => node.props['aria-label'] === label)
  if (!field) throw new Error(`Missing input ${label}`)
  return field
}

test('a client edits, adds and removes records and saves the loaded revision', async () => {
  let saved = false
  const { root, requests } = mount('client', async (request) => {
    const path = new URL(request.url).pathname
    if (path === '/api/client/dns/zones') {
      return Response.json([{ ...summary, status: saved ? 'pending' : 'published' }])
    }
    expect(path).toBe(`/api/client/dns/zones/${domain}`)
    if (request.method === 'GET') return Response.json(detail)
    expect(request.method).toBe('PUT')
    expect(request.headers.get('X-CSRF-Token')).toBe('dns-csrf')
    const body = await request.json()
    expect(body).toEqual({ revision: 4, records: [
      { ...record, value: '192.0.2.6' },
      { ...record, name: 'www', value: '192.0.2.7' },
    ] })
    saved = true
    return Response.json({ ...detail, revision: 5, status: 'pending', records: body.records })
  })
  await vi.waitFor(() => expect(root.content).toContain(domain))
  root.button(domain).click()
  await vi.waitFor(() => expect(root.content).toContain(servers[0]))
  expect(root.content).not.toContain('Default zone template')

  fill(input(root, 'Record 1 value'), '192.0.2.6')
  root.button('Add record').click()
  await nextTick()
  fill(input(root, 'Record 2 name'), 'www')
  fill(input(root, 'Record 2 value'), '192.0.2.7')
  root.button('Add record').click()
  await nextTick()
  expect(root.button('Add record').props.disabled).toBe(true)
  root.findAll('button').find((button) => button.props['aria-label'] === 'Remove record 3')?.click()
  await nextTick()
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Pending publication'))
  expect(requests.filter(({ method }) => method === 'PUT')).toHaveLength(1)
})

test('an administrator sees verified records and can change the new-zone template', async () => {
  const { root, requests } = mount('admin', async (request) => {
    const path = new URL(request.url).pathname
    if (path === '/api/admin/dns/zones') {
      return Response.json({ items: [{ ...summary, status: 'failed' }], next_after: null })
    }
    if (path === `/api/admin/dns/zones/${domain}`) {
      return Response.json({
        ...detail, status: 'failed', published: { serial: 42, nameservers: servers, records: [record] },
      })
    }
    expect(path).toBe('/api/admin/dns/template')
    if (request.method === 'GET') return Response.json({ ...detail, records: [record] })
    expect(request.method).toBe('PUT')
    expect(request.headers.get('X-CSRF-Token')).toBe('dns-csrf')
    const body = await request.json()
    expect(body).toEqual({ records: [{ ...record, value: '192.0.2.9' }] })
    return Response.json({ ...detail, records: body.records })
  })
  await vi.waitFor(() => expect(root.content).toContain(domain))
  root.button(domain).click()
  await vi.waitFor(() => expect(root.content).toContain('Last verified records'))
  expect(root.content).toContain('42')
  expect(root.findAll('form')).toHaveLength(0)

  root.button('Default zone template').click()
  await vi.waitFor(() => expect(root.content).toContain('Changes apply to newly created zones.'))
  fill(input(root, 'Record 1 value'), '192.0.2.9')
  submit(root)
  await vi.waitFor(() => expect(requests.filter(({ method }) => method === 'PUT')).toHaveLength(1))
})
