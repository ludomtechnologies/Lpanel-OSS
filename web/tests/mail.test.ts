// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, beforeEach, expect, onTestFinished, test, vi } from 'vitest'

import AdminMailView from '../src/admin/views/MailView.vue'
import ClientMailView from '../src/panel/views/MailView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { i18n, loadLocale } from '../src/shared/i18n'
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
  i18n.global.locale.value = 'en'
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test.each([
  [
    'Burahin ang email',
    'Aalisin din ang pahintulot para sa lokal na paghahatid ng email. Hintaying mailapat ang pagbabago sa email bago burahin ang site.',
  ],
  [
    'Burahin ang email ng account',
    'Aalisin din ang mga setting at pahintulot sa email ng bawat site sa account na ito.',
  ],
])('the Filipino %s confirmation describes the permanent deletion and its scope', async (button, scope) => {
  await loadLocale('fil')
  i18n.global.locale.value = 'fil'
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({
    enabled: true, host: 'mail.example.org', domains: [domain],
  }))
  const app = renderer.createApp(AdminMailView)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi('admin', 'https://admin.example.org'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => root.button(button).click())
  expect(root.content).toContain('Permanenteng buburahin ang mga nakaimbak na mensahe, mga miyembro ng mailing list, at mga post na nakabinbin.')
  expect(root.content).toContain(scope)
})

test('the client can add mailboxes and forwarders and check quota usage', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/client/mail') {
      return Response.json({ enabled: true, host: 'mail.example.org', domains: [domain], submission: { starttls_port: 587, implicit_tls_port: 465 } })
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
  expect(root.content).toContain('mail.example.org, port 587, STARTTLS')
  expect(root.content).toContain('mail.example.org, port 465, SSL/TLS')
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
    lists: [],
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
  expect(root.button('Clear mail and delete messages').props.disabled).toBe(true)
  const verification = root.findAll('dialog')[0]!.findAll('input')[0]!
  verification.value = 'DELETE'
  verification.dispatchEvent(new Event('input'))
  await vi.waitFor(() => expect(root.button('Clear mail and delete messages').props.disabled).toBe(false))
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

test('client adds a Sieve rule and loads delivery tracking for the selected domain', async () => {
  let saved: unknown
  let trackingReads = 0
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/client/mail') return Response.json({ enabled: true, host: 'mail.example.org', domains: [domain] })
    if (path === '/api/client/mail/7/tracking') {
      return Response.json({ events: trackingReads++ === 0 ? [{
        timestamp: 1700000000, queue_id: 'ABCD1234', recipient: 'hello@customer.example.net', status: 'deferred', dsn: '4.4.1',
      }] : [], truncated: false })
    }
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'session-csrf' })
    if (path === '/api/client/mail/7' && request.method === 'PUT') {
      saved = await request.json()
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
  await vi.waitFor(() => root.button('Delivery tracking').click())
  await vi.waitFor(() => expect(root.content).toContain('Deferred (4.4.1)'))
  root.button('Refresh').click()
  await vi.waitFor(() => expect(root.content).toContain('No recent mailbox delivery attempts.'))
  root.button('Add filter').click()
  await vi.waitFor(() => expect(root.content).toContain('Match text'))
  const match = root.findAll('input').find((input) => input.props.maxlength === '128' && !input.props.type)
  const folder = root.findAll('input').find((input) => input.props.maxlength === '48')
  expect(match).toBeDefined()
  expect(folder).toBeDefined()
  ;(match?.props['onUpdate:modelValue'] as (value: string) => void)('Paid invoice')
  ;(folder?.props['onUpdate:modelValue'] as (value: string) => void)('Receipts')
  const [form] = root.findAll('form')
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(saved).toMatchObject({ mailboxes: [{ filters: [{
    header: 'subject', comparison: 'contains', value: 'Paid invoice', action: { kind: 'move', folder: 'Receipts' },
  }] }] }))
})

test('administrator opens queued headers and sends a confirmed single-message delete', async () => {
  const token = 'a'.repeat(64)
  const change: unknown[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const url = new URL(request.url)
    if (url.pathname === '/api/admin/mail') return Response.json({ enabled: true, host: 'mail.example.org', domains: [] })
    if (url.pathname === '/api/admin/mail/queue') {
      return Response.json({ messages: change.length ? [] : [{
        id: 'ABCD1234', token, arrival_time: 1700000000, queue: 'deferred', sender: 'sender@example.org',
        recipients: [{ address: 'hello@customer.example.net', delay_reason: 'Connection refused' }], recipient_count: 1, size_bytes: 1234,
      }], truncated: false, next_cursor: null })
    }
    if (url.pathname === '/api/admin/mail/queue/ABCD1234/headers') {
      expect(url.searchParams.get('token')).toBe(token)
      return Response.json({ headers: 'Subject: <example>', truncated: false })
    }
    if (url.pathname === '/api/auth/csrf') return Response.json({ csrf_token: 'session-csrf' })
    if (url.pathname === '/api/admin/mail/queue/ABCD1234' && request.method === 'POST') {
      expect(request.headers.get('X-CSRF-Token')).toBe('session-csrf')
      change.push(await request.json())
      return new Response(null, { status: 204 })
    }
    throw new Error(`Unexpected request: ${request.method} ${url.pathname}`)
  })
  const app = renderer.createApp(AdminMailView)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi('admin', 'https://admin.example.org'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  root.button('Mail queue').click()
  await vi.waitFor(() => root.button('View headers').click())
  await vi.waitFor(() => expect(root.content).toContain('Subject: <example>'))
  root.button('Delete').click()
  await vi.waitFor(() => expect(root.content).toContain('permanently removes the queued message'))
  expect(change).toEqual([])
  expect(root.button('Delete queued message').props.disabled).toBe(true)
  const verification = root.findAll('dialog').flatMap((dialog) => dialog.findAll('input'))[0]!
  verification.value = 'ABCD1234'
  verification.dispatchEvent(new Event('input'))
  await vi.waitFor(() => expect(root.button('Delete queued message').props.disabled).toBe(false))
  root.button('Delete queued message').click()
  await vi.waitFor(() => expect(change).toEqual([{ token, operation: 'delete' }]))
  await vi.waitFor(() => expect(root.content).toContain('The mail queue is empty.'))
})

test('a client can invite a list member and see permanent refusals after approval', async () => {
  const requests: unknown[] = []
  const listApi = '/api/client/mail/7/lists/news'
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const { pathname } = new URL(request.url)
    if (pathname === '/api/client/mail') {
      return Response.json({ enabled: true, host: 'mail.example.org', domains: [{
        ...domain, lists: ['news'], published_lists: ['news'],
      }] })
    }
    if (pathname === listApi) return Response.json({
      members: [{ address: 'member@example.org', confirmed: true }],
      posts: requests.length < 2 ? [{ queue_id: 'ABCDE1234', subject: 'Community news', state: 'pending' }] : [],
    })
    if (pathname === `${listApi}/posts/ABCDE1234` && request.method === 'GET') {
      return Response.json({ text: 'Review this body.' })
    }
    if (pathname === '/api/auth/csrf') return Response.json({ csrf_token: 'session-csrf' })
    if (request.method === 'POST' && [`${listApi}/members`, `${listApi}/posts/ABCDE1234`].includes(pathname)) {
      expect(request.headers.get('X-CSRF-Token')).toBe('session-csrf')
      requests.push(await request.json())
      return pathname.endsWith('/members')
        ? new Response(null, { status: 204 })
        : Response.json({ refused_members: ['refused@example.org'] })
    }
    throw new Error(`Unexpected request: ${request.method} ${pathname}`)
  })
  const app = renderer.createApp(ClientMailView)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi('client', 'https://panel.example.org'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('news@customer.example.net'))
  const list = root.findAll('select').find((node) => node.content.includes('Select a list'))
  ;(list?.props['onUpdate:modelValue'] as (value: string) => void)('news')
  await vi.waitFor(() => expect(root.content).toContain('member@example.org'))
  const member = root.findAll('input').find((node) => node.props.type === 'email' && node.props.required === '')
  ;(member?.props['onUpdate:modelValue'] as (value: string) => void)('new@example.org')
  const form = root.findAll('form').find((node) => node.content.includes('Send invitation'))
  ;(form?.props.onSubmit as (event: Event) => void)(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(requests).toEqual([{ address: 'new@example.org' }]))
  await vi.waitFor(() => root.button('Review post').click())
  await vi.waitFor(() => expect(root.content).toContain('Review this body.'))
  root.button('Approve and send').click()
  await vi.waitFor(() => expect(requests).toEqual([{ address: 'new@example.org' }, { action: 'approve' }]))
  await vi.waitFor(() => expect(root.content).toContain('No posts awaiting moderation.'))
  expect(root.content).toContain('Postfix permanently refused delivery to refused@example.org.')
})

test('the client mail page links to the dedicated webmail origin when available', async () => {
  const url = 'https://webmail.mail.example.org/'
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({
    enabled: true, host: 'mail.example.org', webmail_url: url, domains: [domain],
  }))
  const app = renderer.createApp(ClientMailView)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi('client', 'https://panel.example.org'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => {
    const link = root.findAll('a').find((node) => node.content === 'Open webmail')
    expect(link?.props).toMatchObject({ href: url, target: '_blank', rel: 'noopener noreferrer' })
  })
})

test('the client can copy mail DNS records, check public DNS and request a rotation', async () => {
  const clipboard = { writeText: vi.fn().mockResolvedValue(undefined) }
  vi.stubGlobal('navigator', { clipboard })
  const name = 'lp0123456789abcdef0123._domainkey.customer.example.net.'
  const value = 'v=DKIM1; k=rsa; p=public'
  const view = {
    dns_mode: 'external', signing: 'active', active_selector: 'lp0123456789abcdef0123',
    pending_selector: null, can_rotate: true, records: [{ name, type: 'TXT', value, ttl: 3600 }],
  }
  const calls: string[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    calls.push(path)
    if (path === '/api/client/mail') {
      return Response.json({ enabled: true, host: 'mail.example.org', domains: [domain] })
    }
    if (path === '/api/client/mail/7/dns') return Response.json(view)
    if (path === '/api/client/mail/7/dns/check') {
      expect(request.method).toBe('POST')
      expect(request.headers.get('X-CSRF-Token')).toBe('session-csrf')
      return Response.json([{ kind: 'DKIM', name, status: 'fail', message: 'Publish the TXT value shown for this selector.' }])
    }
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'session-csrf' })
    if (path === '/api/client/mail/7/dns/rotate') {
      expect(request.method).toBe('POST')
      expect(request.headers.get('X-CSRF-Token')).toBe('session-csrf')
      return Response.json({ ...view, pending_selector: 'lp0123456789abcdef0124', can_rotate: false }, { status: 202 })
    }
    throw new Error(`Unexpected request: ${request.method} ${path}`)
  })
  const app = renderer.createApp(ClientMailView)
  app.use(createPinia())
  app.provide(panelApiKey, createPanelApi('client', 'https://panel.example.org'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => root.button('Mail DNS and deliverability').click())
  await vi.waitFor(() => expect(root.content).toContain('Add these TXT records at your DNS provider.'))
  expect(calls).not.toContain('/api/client/mail/7/dns/check')
  root.button('Copy').click()
  await vi.waitFor(() => expect(clipboard.writeText).toHaveBeenCalledWith(value))
  root.button('Check deliverability').click()
  await vi.waitFor(() => expect(root.content).toContain('Publish the TXT value shown for this selector.'))
  expect(root.content).toContain('Fail')
  root.button('Rotate DKIM key').click()
  await vi.waitFor(() => expect(root.content).toContain('lp0123456789abcdef0124'))
})
