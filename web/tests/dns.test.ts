// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { defineComponent, h, nextTick } from 'vue'

import '../src/shared/views/DnsDetails.vue' // Load the lazy view before starting timed renderer assertions.
import DnsView from '../src/shared/views/DnsView.vue'
import { createPanelApi, panelApiKey, type PanelRole } from '../src/shared/api/panel'
import type { components } from '../src/shared/api/schema'
import { terminalLines } from '../src/shared/terminal-lines'
import { provideTerminalJobs } from '../src/shared/terminal-jobs'
import { renderer, TestNode } from './renderer'

const domain = 'shop.customer.test'
const servers = ['ns1.dns.example.net', 'ns2.dns.example.net']
const record = { name: '@', type: 'A', ttl: 300, value: '192.0.2.5' }
const summary = { domain, status: 'published' }
const setup = {
  enabled: true, nameservers: servers, public_ip: '192.0.2.53',
  powerdns: { active: true, ping: true, paths_secure: true, listen_ip: '100.0.0.9' },
  configuration_error: null, pending_job_id: null,
}
const detail = { ...summary, revision: 4, nameservers: servers, record_limit: 3, records: [record] }

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

function mount(role: PanelRole, respond: (request: Request) => Response | Promise<Response>, respondSetup = true) {
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    requests.push(request)
    if (new URL(request.url).pathname === '/api/auth/csrf') {
      return Response.json({ csrf_token: 'dns-csrf' })
    }
    if (new URL(request.url).pathname === '/api/admin/dns/status' && respondSetup) {
      return Response.json(setup)
    }
    return respond(request)
  })
  const api = createPanelApi(role, 'https://panel.example.test')
  const app = renderer.createApp(defineComponent({
    setup() {
      const terminal = provideTerminalJobs(() => null, api.job)
      return () => h('main', [h(DnsView), h('pre', terminal.selected.value
        ? terminalLines(terminal.selected.value).map(({ text }) => text).join('\n') : '')])
    },
  }))
  app.use(createPinia()).provide(panelApiKey, api)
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
        replicas: [{ nameserver: servers[1], serial: 41, status: 'stale', error: 'The joined node reported an authority or generation conflict.' }],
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
  expect(root.content).toContain('41')
  expect(root.content).toContain('Stale')
  expect(root.content).toContain('The joined node reported an authority or generation conflict.')
  expect(root.findAll('form')).toHaveLength(0)

  root.button('Default zone template').click()
  await vi.waitFor(() => expect(root.content).toContain('Changes apply to newly created zones.'))
  fill(input(root, 'Record 1 value'), '192.0.2.9')
  submit(root)
  await vi.waitFor(() => expect(requests.filter(({ method }) => method === 'PUT')).toHaveLength(1))
})

const ds = `${domain}. IN DS 12345 13 2 ${'A'.repeat(64)}`
const unsigned: components['schemas']['DnssecView'] = {
  available: true, enabled: false, disable_at: null, ds: null, ds_available_at: null,
  next_rollover_at: null, failed: false,
}
const signed = { ...unsigned, enabled: true, ds, next_rollover_at: 1_802_000_000 }

test('an administrator queues zone signing and confirms DS removal with the previous TTL', async () => {
  let state = { ...detail, dnssec: unsigned, published: { serial: 1, nameservers: servers, records: [record] } }
  const { root, requests } = mount('admin', async (request) => {
    const path = new URL(request.url).pathname
    if (path === '/api/admin/dns/zones') return Response.json({ items: [summary], next_after: null })
    if (request.method === 'GET') return Response.json(state)
    expect(path).toBe(`/api/admin/dns/zones/${domain}/dnssec`)
    expect(request.headers.get('X-CSRF-Token')).toBe('dns-csrf')
    const body = await request.json()
    if (body.action === 'enable') {
      expect(body).toEqual({ action: 'enable', revision: 4 })
      state = { ...state, revision: 5, dnssec: { ...unsigned, enabled: true } }
    } else {
      expect(body).toEqual({ action: 'disable', revision: 5, previous_ds_ttl: 172800 })
      state = { ...state, revision: 6, dnssec: { ...unsigned, disable_at: 1_803_000_000 } }
    }
    return Response.json(state)
  })
  await vi.waitFor(() => expect(root.content).toContain(domain))
  root.button(domain).click()
  await vi.waitFor(() => expect(root.content).toContain('Enable DNSSEC'))
  root.button('Enable DNSSEC').click()
  await vi.waitFor(() => expect(root.content).toContain('Waiting for verified DNSSEC publication'))
  expect(root.content).not.toContain(ds)

  state = { ...state, dnssec: signed }
  root.button('Refresh').click()
  await vi.waitFor(() => expect(root.content).toContain(ds))
  expect(root.content).toContain('Next signing-key rollover step')

  root.button('Disable DNSSEC').click()
  await nextTick()
  expect(root.content).toContain('verify the parent zone no longer serves it')
  expect(requests.filter(({ method }) => method === 'PUT')).toHaveLength(1)
  fill(root.findAll('input').find(({ props }) => props.type !== 'search')!, '172800')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Signing continues until at least'))
  expect(root.content).not.toContain(ds)
  expect(requests.filter(({ method }) => method === 'PUT')).toHaveLength(2)
})

test('clients can read the verified registrar DS for their zone', async () => {
  const { root } = mount('client', (request) =>
    Response.json(new URL(request.url).pathname.endsWith('/zones') ? [summary] : { ...detail, dnssec: signed }),
  )
  await vi.waitFor(() => expect(root.content).toContain(domain))
  root.button(domain).click()
  await vi.waitFor(() => expect(root.content).toContain(ds))
  expect(root.content).not.toContain('Disable DNSSEC')
})


test('a stalled DNS settings request times out and can be retried', async () => {
  vi.useFakeTimers()
  const { root, requests } = mount('admin', () => requests.length === 1
    ? new Promise<Response>(() => {})
    : Response.json({ ...setup, enabled: false, powerdns: null }), false)

  await vi.advanceTimersByTimeAsync(35_000)
  expect(requests[0].signal.aborted).toBe(true)
  expect(root.content).toContain('The request timed out.')
  expect(root.content).not.toContain('Loading…')

  root.button('Retry').click()
  await vi.advanceTimersByTimeAsync(0)
  expect(root.content).toContain('Enable authoritative DNS')
  expect(root.content).not.toContain('The request timed out.')
  expect(requests).toHaveLength(2)
})

test('DNS setup renders prefilled names, tracks installation, and shows delegation after success', async () => {
  let enabled = false
  const { root, requests } = mount('admin', async (request) => {
    const path = new URL(request.url).pathname
    if (path.endsWith('/dns/status')) {
      return Response.json({ ...setup, enabled, powerdns: enabled ? setup.powerdns : null })
    }
    if (path.endsWith('/dns/zones')) return Response.json({ items: [summary], next_after: null })
    if (path.endsWith('/dns/enable')) {
      expect(request.headers.get('X-CSRF-Token')).toBe('dns-csrf')
      expect(await request.json()).toEqual({ nameservers: ['ns1.dns.example.net', 'dns2.example.net'] })
      return Response.json({ job_id: '42' }, { status: 202 })
    }
    expect(path).toBe('/api/admin/jobs/42')
    enabled = true
    return Response.json({
      id: '42', kind: 'dns.configure', status: 'ok', created_at: '2026-12-17T00:00:00',
      finished_at: '2026-12-17T00:00:00', result: { phases: ['apt_install', 'dns_verify'] },
    })
  }, false)
  await vi.waitFor(() => expect(root.content).toContain('Enable authoritative DNS'))
  expect(input(root, 'Nameserver 1').value).toBe(servers[0])
  expect(requests.some((request) => request.url.endsWith('/dns/zones'))).toBe(false)
  fill(input(root, 'Nameserver 2'), 'dns2.example.net')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('PowerDNS active'))
  expect(root.content).toContain('Installing the PowerDNS distribution packages')
  expect(root.content).toContain('Verifying PowerDNS and DNS replies over loopback')
  expect(root.content).toContain('192.0.2.53')
  expect(root.content).toContain('Listening on 100.0.0.9 (public 192.0.2.53) - forward UDP/TCP 53 on your router')
  expect(root.content).toContain('dig +trace')
  await vi.waitFor(() => expect(root.content).toContain(domain))
})

test('disabling requires confirmation and returns to the DNS setup form', async () => {
  let enabled = true
  const { root, requests } = mount('admin', (request) => {
    const path = new URL(request.url).pathname
    if (path.endsWith('/dns/status')) return Response.json({ ...setup, enabled })
    if (path.endsWith('/dns/zones')) return Response.json({ items: [], next_after: null })
    if (path.endsWith('/dns/disable')) return Response.json({ job_id: '44' }, { status: 202 })
    expect(path).toBe('/api/admin/jobs/44')
    enabled = false
    return Response.json({
      id: '44', kind: 'dns.configure', status: 'ok', created_at: '2026-12-17T00:00:00',
      finished_at: '2026-12-17T00:00:00',
    })
  }, false)
  await vi.waitFor(() => expect(root.content).toContain('PowerDNS active'))
  root.button('Disable DNS').click()
  await vi.waitFor(() => expect(root.content).toContain('Published zones will continue serving.'))
  expect(requests.filter((request) => request.url.endsWith('/dns/disable'))).toHaveLength(0)
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Enable authoritative DNS'))
})
