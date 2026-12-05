// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, beforeEach, expect, onTestFinished, test, vi } from 'vitest'

import AdminMailView from '../src/admin/views/MailView.vue'
import ClientMailView from '../src/panel/views/MailView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { renderer, TestNode } from './renderer'

const domain = {
  site_id: 7,
  domain: 'customer.example.net',
  account_id: 1,
  account: 'customer',
  revision: 1,
  authorized: true,
  can_clear: true,
  state: 'applied',
  mailboxes: [{ local: 'hello', quota_mb: 100, vacation: 'Back on Monday.' }],
  forwarders: [{ local: 'support', destination: 'hello@customer.example.net' }],
  catch_all: 'archive@example.org',
}

beforeEach(() => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test('the client can add mailboxes and forwarders and check quota usage', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/client/mail') {
      return Response.json({ enabled: true, host: 'mail.example.org', domains: [domain] })
    }
    if (path === '/api/client/mail/7/usage/hello') return Response.json({ used_kib: 14 })
    throw new Error(`Unexpected request: ${request.method} ${path}`)
  })
  const app = renderer.createApp(ClientMailView)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi('client', 'https://panel.example.org'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('hello@customer.example.net'))
  expect(root.content).toContain('mail.example.org')
  root.button('Add mailbox').click()
  root.button('Add forwarder').click()
  root.button('Check usage').click()
  await vi.waitFor(() => expect(root.content).toContain('14 KiB used'))
  expect(root.content).toContain('New mailbox')
  expect(root.content).toContain('Catch-all destination')
})

test('saving a mailbox password sends a CSRF-verified update to the selected site', async () => {
  let body: unknown
  const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/client/mail') {
      return Response.json({ enabled: true, host: 'mail.example.org', domains: [domain] })
    }
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'session-csrf' })
    if (path === '/api/client/mail/7' && request.method === 'PUT') {
      expect(request.headers.get('X-CSRF-Token')).toBe('session-csrf')
      body = await request.json()
      return Response.json({ ...domain, revision: 2, state: 'pending' }, { status: 202 })
    }
    throw new Error(`Unexpected request: ${request.method} ${path}`)
  })
  const app = renderer.createApp(ClientMailView)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi('client', 'https://panel.example.org'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('hello@customer.example.net'))
  const password = root.findAll('input').find((node) => node.props.type === 'password')
  expect(password).toBeDefined()
  const update = password?.props['onUpdate:modelValue'] as (value: string) => void
  update('replacement password')
  const [form] = root.findAll('form')
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(body).toEqual({
    revision: 1,
    mailboxes: [{ local: 'hello', quota_mb: 100, vacation: 'Back on Monday.', password: 'replacement password' }],
    forwarders: domain.forwarders,
    catch_all: domain.catch_all,
  }))
  expect(fetch).toHaveBeenCalled()
})

test('administrators can see mailboxes across accounts', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    if (new URL(request.url).pathname === '/api/admin/mail') {
      return Response.json({
        enabled: true, host: 'mail.example.org',
        domains: [domain, { ...domain, site_id: 8, domain: 'second.example.net', account: 'second' }],
      })
    }
    throw new Error(`Unexpected request: ${request.method} ${request.url}`)
  })
  const app = renderer.createApp(AdminMailView)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi('admin', 'https://admin.example.org'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('hello@second.example.net'))
  expect(root.content).toContain('hello@customer.example.net')
  expect(root.content).toContain('100 MiB')
})

test('the client cannot edit a web-only domain before mail authorization', async () => {
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({
    enabled: true, host: 'mail.example.org',
    domains: [{ ...domain, authorized: false, can_clear: false, mailboxes: [] }],
  }))
  const app = renderer.createApp(ClientMailView)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi('client', 'https://panel.example.org'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('An administrator must authorize mail hosting'))
  expect(root.findAll('form')).toHaveLength(0)
})

test('the administrator confirms local routing and permanent message deletion', async () => {
  const actions: unknown[] = []
  let authorized = false
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/admin/mail') {
      return Response.json({ enabled: true, host: 'mail.example.org', domains: [{ ...domain, authorized, can_clear: authorized }] })
    }
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'session-csrf' })
    if (path === '/api/admin/mail/7/authorize' || path === '/api/admin/mail/7/clear') {
      expect(request.method).toBe('POST')
      expect(request.headers.get('X-CSRF-Token')).toBe('session-csrf')
      actions.push(await request.json())
      authorized = path.endsWith('/authorize')
      return Response.json({ ...domain, authorized })
    }
    throw new Error(`Unexpected request: ${request.method} ${path}`)
  })
  const app = renderer.createApp(AdminMailView)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi('admin', 'https://admin.example.org'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => root.button('Authorize mail').click())
  await vi.waitFor(() => expect(root.content).toContain('will route its email locally'))
  expect(actions).toEqual([])
  root.button('Authorize local mail').click()
  await vi.waitFor(() => root.button('Clear mail').click())
  await vi.waitFor(() => expect(root.content).toContain('permanently deletes stored messages'))
  expect(actions).toEqual([{ revision: 1, confirm_local_delivery: true }])
  root.button('Clear mail and delete messages').click()
  await vi.waitFor(() => expect(actions[1]).toEqual({ revision: 1, confirm_delete_messages: true }))
})

test('admin SMTP policy submits a DNS blocklist through the admin endpoint', async () => {
  let body: unknown
  const settings = {
    revision: 1, state: 'applied', applied_enabled: false,
    policy: { enabled: false, require_helo: false, check_sender: false, check_recipient: false, rbls: [], account_rate: null },
  }
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/admin/mail') {
      return Response.json({ enabled: true, host: 'mail.example.org', spam_policy: settings, domains: [] })
    }
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'session-csrf' })
    if (path === '/api/admin/mail/spam-policy' && request.method === 'PUT') {
      expect(request.headers.get('X-CSRF-Token')).toBe('session-csrf')
      body = await request.json()
      return Response.json({ ...settings, revision: 2, state: 'pending' }, { status: 202 })
    }
    throw new Error(`Unexpected request: ${request.method} ${path}`)
  })
  const app = renderer.createApp(AdminMailView)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi('admin', 'https://admin.example.org'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('Spam and SMTP policy'))
  root.button('Add Spamhaus ZEN').click()
  const [form] = root.findAll('form')
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(body).toEqual({
    revision: 1, policy: { ...settings.policy, rbls: ['zen.spamhaus.org'] },
  }))
  await vi.waitFor(() => root.button('Reset SMTP policy').click())
  await vi.waitFor(() => expect(body).toEqual({ revision: 1, policy: {} }))
})

test('client saves mailbox Junk filtering without offering an SMTP allow list', async () => {
  let body: unknown
  const mailbox = {
    ...domain.mailboxes[0],
    spam: { threshold: 8, move_to_junk: true, allow: ['trusted@example.org'], block: ['unwanted@example.org'] },
  }
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/client/mail') {
      return Response.json({ enabled: true, host: 'mail.example.org', domains: [{ ...domain, mailboxes: [mailbox] }] })
    }
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'session-csrf' })
    if (path === '/api/client/mail/7' && request.method === 'PUT') {
      body = await request.json()
      return Response.json({ ...domain, revision: 2, state: 'pending' }, { status: 202 })
    }
    throw new Error(`Unexpected request: ${request.method} ${path}`)
  })
  const app = renderer.createApp(ClientMailView)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi('client', 'https://panel.example.org'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('Spam score threshold'))
  expect(root.content).not.toContain('Allowed SMTP-authenticated senders')
  expect(root.content).toContain('Blocked senders')
  const [form] = root.findAll('form')
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(body).toMatchObject({ mailboxes: [{ spam: { ...mailbox.spam, allow: [] } }] }))
})
