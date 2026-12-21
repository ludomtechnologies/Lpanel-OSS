// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'
import { createMemoryHistory } from 'vue-router'

import Panel from '../src/panel/App.vue'
import ClientLogin from '../src/panel/LoginView.vue'
import { clientPanelRoutes } from '../src/panel/routes'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { createPanelRouter } from '../src/shared/router'
import { useSessionStore } from '../src/shared/session'
import { renderer, TestNode } from './renderer'

const origin = 'https://panel.example.test'
const plan = { slug: 'starter', name: 'Starter', disk_mb: 512, bandwidth_gb: 10, max_sites: 2, max_databases: 1, max_domain_attachments: 3 }
const signupReview = {
  ...plan, currency: 'EUR', price_cents: 1200, period: 'yearly', primary_domain: 'my-site.example.test', confirm_only: false,
}
const account = { id: 7, username: 'alice', status: 'active', plan, site_count: 1, database_count: 0 }
const user = { id: 1, role: 'client', name: 'Alice', email: 'alice@example.test', username: null, email_verified_at: null }
const otherUser = { ...user, id: 2, email: 'other@example.test' }
const clientSession = { user, csrf_token: 'client-token' }

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

async function mountPanel(
  path: string,
  respond: (request: Request) => Response | Promise<Response>,
  readSession: (request: Request) => typeof clientSession | null = () => clientSession,
) {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    requests.push(request)
    switch (new URL(request.url).pathname) {
      case '/api/auth/me': {
        const session = readSession(request)
        return session ? Response.json(session.user) : new Response(null, { status: 401 })
      }
      case '/api/auth/csrf': return Response.json({ csrf_token: readSession(request)?.csrf_token })
      case '/api/client/profile':
        if (request.method === 'GET') {
          const session = readSession(request)
          return session ? Response.json(session) : new Response(null, { status: 401 })
        }
        break
    }
    return respond(request)
  })
  const app = renderer.createApp(Panel)
  const pinia = createPinia()
  const api = createPanelApi('client', origin)
  const router = createPanelRouter(
    createMemoryHistory(), ClientLogin, api, useSessionStore(pinia), clientPanelRoutes,
  )
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push(path)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return { root, requests, router, session: useSessionStore(pinia) }
}

function selectOption(select: TestNode, label: string) {
  for (const option of select.options) option.selected = option.content === label
  select.dispatchEvent(new Event('change'))
}

function submit(form: TestNode) {
  const onSubmit = form.props.onSubmit as (event: Event) => void
  const event = new Event('submit', { cancelable: true })
  onSubmit(event)
  expect(event.defaultPrevented).toBe(true)
}

function fillInput(input: TestNode, value: string) {
  input.value = value
  input.dispatchEvent(new Event('input'))
}

async function searchPalette(root: TestNode, query: string) {
  root.findAll('button').find(({ props }) => props['aria-keyshortcuts'] === 'Meta+K Control+K')!.click()
  await nextTick()
  const dialog = root.findAll('dialog').find(({ props }) => props['aria-label'] === 'Command palette')!
  const [input] = dialog.findAll('input')
  fillInput(input, query)
  await nextTick()
  const options = () => dialog.findAll('button').filter(({ props }) => props.role === 'option')
  const press = (key: string) => {
    const onKeydown = input.props.onKeydown as (event: Event) => void
    onKeydown(Object.assign(new Event('keydown', { cancelable: true }), { key }))
  }
  return { dialog, options, press }
}

test('Sites creates a subdomain under the selected site and saves separate alias and parked domain lists', async () => {
  const site = { id: 9, account_id: 7, domain: 'parent.test', aliases: ['alias.test'], pointers: ['parked.test'], php_version: '8.3', ssl_enabled: true, pending_action: null }
  const { root, requests } = await mountPanel('/sites', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/sites/php-versions': return Response.json({ versions: ['8.3'], default_version: '8.3' })
      case '/api/client/sites': return Response.json(request.method === 'POST' ? site : [site])
      case '/api/client/sites/9/domains': return Response.json(site)
      default: return new Response(null, { status: 404 })
    }
  })
  await vi.waitFor(() => expect(root.content).toContain('parked.test'))
  const form = root.findAll('form').find((node) => node.props.id === 'add-site')!
  selectOption(form.findAll('select')[0]!, 'alice')
  await nextTick()
  selectOption(form.findAll('select')[1]!, 'parent.test')
  await nextTick()
  fillInput(form.findAll('input')[0]!, 'shop')
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Site created.'))
  const create = requests.find((request) => request.method === 'POST' && request.url.endsWith('/api/client/sites'))!
  expect(await create.json()).toEqual({ account_id: 7, parent_site_id: 9, domain: 'shop.parent.test' })

  root.button('Manage domain names').click()
  await nextTick()
  const editor = root.findAll('form').find((node) => node.content.includes('Save domain names'))!
  expect(editor.content).toContain('2 of 3 aliases and parked domains')
  const [aliases, pointers] = editor.findAll('textarea')
  fillInput(aliases!, ' alias.test\nnew-alias.test\n')
  fillInput(pointers!, ' new-parked.test ')
  submit(editor)
  await vi.waitFor(() => expect(root.content).toContain('Domain names updated.'))
  const patch = requests.find((request) => request.method === 'PATCH' && request.url.endsWith('/api/client/sites/9/domains'))!
  expect(await patch.json()).toEqual({ aliases: ['alias.test', 'new-alias.test'], pointers: ['new-parked.test'] })
})

test('a reseller can invite a client using the reseller API and its session CSRF token', async () => {
  const { root } = await mountPanel('/', async (request) => {
    const path = new URL(request.url).pathname
    if (path === '/api/reseller/privileges') return Response.json({ can_manage_clients: true, max_clients: 2 })
    if (path === '/api/reseller/clients' && request.method === 'GET') {
      return Response.json([])
    }
    expect(path).toBe('/api/reseller/clients')
    expect(request.method).toBe('POST')
    expect(request.headers.get('X-CSRF-Token')).toBe('client-token')
    expect(await request.json()).toEqual({ name: 'New client', email: 'new@example.test' })
    return new Response(null, { status: 202 })
  }, () => ({ ...clientSession, user: { ...user, role: 'reseller' } }))

  await vi.waitFor(() => expect(root.content).toContain('0 of 2 client slots used'))
  root.findAll('button').find((button) => button.content.trim() === 'Invite client')?.click()
  await nextTick()
  const [form] = root.findAll('form')
  const [name, email] = form.findAll('input')
  fillInput(name, 'New client')
  fillInput(email, 'new@example.test')
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Client invitation request accepted.'))
  expect(root.content).toContain('0 of 2 client slots used')
  expect(root.content).toContain('No clients yet.')
})

test('a client can create and download a backup and queue a database restore', async () => {
  const archiveId = 'a'.repeat(32)
  const endpoint = '/api/client/backups/7'
  const archive = {
    id: archiveId, job_id: '35', status: 'ok', size_bytes: 4096,
    created_at: '2026-12-01T10:00:00Z', remote_status: 'uploaded',
    databases: [
      { id: '21', name: 'alice_blog', restore_storage_warning: 'XFS project quotas were unavailable' },
      { id: '22', name: 'alice_events', restore_unsupported_reason: 'the dump contains events' },
    ],
  }
  let created = false
  let quotaReason: string | null = null
  const { root, requests } = await mountPanel('/backups', (request) => {
    const path = new URL(request.url).pathname
    if (path === '/api/client/backups') {
      return Response.json([{ id: '7', username: 'alice', available: true, active: true, backups: created ? [archive] : [] }])
    }
    if (path === '/api/client/backups/database-restore-status') {
      return Response.json({ datadir: '/var/lib/mariadb', reason: quotaReason })
    }
    if (path === endpoint && request.method === 'POST') {
      created = true
      return Response.json({ job_id: '35' }, { status: 202 })
    }
    if (path === `${endpoint}/${archiveId}/restore` && request.method === 'POST') {
      return Response.json({ job_id: '36' }, { status: 202 })
    }
    throw new Error(`Unexpected request ${request.method} ${path}`)
  })

  await vi.waitFor(() => expect(root.content).toContain('No backups yet.'))
  expect(root.content).toContain('Available backup dates')
  root.button('Create backup').click()
  await vi.waitFor(() => expect(root.content).toContain('Uploaded'))
  expect(root.content).toContain('Restore was unavailable at backup time because XFS project quotas were unavailable.')
  expect(root.content).toContain('Restore not supported for this database because the dump contains events.')
  expect(root.findAll('a').find(({ content }) => content === 'Download')?.props.href)
    .toBe(`${endpoint}/${archiveId}/download`)

  root.button('Restore').click()
  await nextTick()
  expect(root.content).toContain('Choose what to restore')
  const [form] = root.findAll('form')
  expect(form.findAll('option').find(({ content }) => content === 'alice_events')?.props.disabled).toBe(true)
  selectOption(form.findAll('select')[0], 'alice_blog')
  await nextTick()
  const password = 'test database password'
  fillInput(form.findAll('input')[0], password)
  submit(form)
  async function confirmRestore(label: string, writesBefore: number) {
    await vi.waitFor(() => expect(root.button(label).props.disabled).toBe(true))
    expect(requests.filter(({ method }) => method === 'POST')).toHaveLength(writesBefore)
    expect(root.findAll('dialog')[0]!.content).toContain('from ')
    const verification = root.findAll('dialog')[0]!.findAll('input')[0]!
    fillInput(verification, 'RESTORE')
    await vi.waitFor(() => expect(root.button(label).props.disabled).toBe(false))
    root.button(label).click()
  }
  await confirmRestore('Confirm database restore', 1)
  await vi.waitFor(() => expect(root.content).toContain('Restore queued.'))
  expect(root.findAll('form')).toHaveLength(0)
  const [create, restore] = requests.filter(({ method }) => method === 'POST')
  expect(create.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(restore.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await restore.json()).toEqual({ database_id: '21', password })

  quotaReason = 'an enforced XFS project quota is unavailable on /var/lib/mariadb'
  root.button('Refresh').click()
  await vi.waitFor(() => expect(root.content).toContain(`Database restore is unavailable because ${quotaReason}.`))
  root.button('Restore').click()
  await nextTick()
  const [filesForm] = root.findAll('form')
  expect(filesForm.findAll('option').find(({ content }) => content === 'alice_blog')?.props.disabled).toBe(true)
  submit(filesForm)
  await confirmRestore('Confirm file restore', 2)
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(0))
  const fileRestore = requests.filter(({ method }) => method === 'POST').at(-1)!
  expect(await fileRestore.json()).toEqual({})
})

test.each([
  ['/forgot-password', 'Forgot your password?', 'a password reset link'],
  ['/request-verification', 'Request a verification email', 'a verification link'],
])('a guest can request email from %s using CSRF protection', async (path, label, link) => {
  const { root, requests, router } = await mountPanel('/login', (request) => {
    expect(request.url).toBe(`${origin}/api/auth${path}`)
    return new Response(null, { status: 202 })
  })
  expect(root.findAll('a').find(({ content }) => content === label)?.props.href).toBe(path)
  await router.push(path)
  const [form] = root.findAll('form')
  fillInput(form.findAll('input')[0], 'alice@example.test')
  submit(form)
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain(`If an account is eligible, we’ll send ${link}`))
  expect(requests.map(({ method }) => method)).toEqual(['GET', 'POST'])
  const [, post] = requests
  expect(post.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await post.json()).toEqual({ email: 'alice@example.test' })
})

test('password reset takes the token from the email fragment and confirms the password before submitting', async () => {
  const token = 'd'.repeat(64)
  const password = ' new password with spaces '
  const { root, requests, router } = await mountPanel('/reset-password?token=' + token, (request) => {
    expect(request.url).toBe(`${origin}/api/auth/reset-password`)
    return new Response(null, { status: 204 })
  })
  expect(root.findAll('form')).toHaveLength(0)
  expect(requests).toHaveLength(0)
  await router.replace(`/reset-password#token=${token}`)
  const [form] = root.findAll('form')
  const [first, second] = form.findAll('input')
  fillInput(first, password)
  fillInput(second, password.trim())
  submit(form)
  await nextTick()
  expect(root.content).toContain('Enter the same password in both fields.')
  expect(requests).toHaveLength(0)
  fillInput(second, password)
  submit(form)
  submit(form)
  await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/login'))
  expect(root.content).toContain('Password reset. Sign in with your new password.')
  expect(requests.map(({ method }) => method)).toEqual(['GET', 'POST'])
  const [, post] = requests
  expect(post.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(post.cache).toBe('no-store')
  expect(await post.json()).toEqual({ token, password })
})

test('an expired reset link prompts the client to request a fresh email', async () => {
  const { root } = await mountPanel(`/reset-password#token=${'e'.repeat(64)}`, () => new Response(null, { status: 400 }))
  const [form] = root.findAll('form')
  for (const input of form.findAll('input')) fillInput(input, 'a new password')
  submit(form)
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(0))
  expect(root.content).toContain('This password reset link has expired or already been used.')
  expect(root.findAll('a').find(({ content }) => content === 'Request a password reset email')?.props.href).toBe('/forgot-password')
})

test.each([true, false])('password reset revalidates a cached session when revoked is %s', async (revoked) => {
  let reset = false
  const { root, requests, router, session } = await mountPanel(
    `/reset-password#token=${'e'.repeat(64)}`,
    () => {
      reset = true
      return new Response(null, { status: 204 })
    },
    () => reset && revoked ? null : clientSession,
  )
  session.user = user as NonNullable<typeof session.user>
  await nextTick()
  expect(root.content).toContain('Sign out')
  const [form] = root.findAll('form')
  for (const input of form.findAll('input')) fillInput(input, 'a new password')
  submit(form)
  await vi.waitFor(() => expect(router.currentRoute.value.name).toBe('login'))
  expect(requests.map((request) => new URL(request.url).pathname)).toEqual([
    '/api/auth/csrf', '/api/auth/reset-password', '/api/auth/me',
  ])
  expect(root.content.includes('Sign out')).toBe(!revoked)
})

test('a guest can set a password using the email verification link', async () => {
  const token = 'a'.repeat(64)
  const password = 'mailbox-owner-password'
  const { root, requests, router } = await mountPanel(`/verify-email#token=${token}`, (request) => {
    expect(request.url).toBe(`${origin}/api/auth/verify-email`)
    return new Response(null, { status: 204 })
  })
  expect(requests).toHaveLength(0)
  const [form] = root.findAll('form')
  expect(form.findAll('input')[0].props.autocomplete).toBe('new-password')
  fillInput(form.findAll('input')[0], password)
  await nextTick()
  submit(form)
  submit(form)
  await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/login'))
  expect(requests.map(({ method }) => method)).toEqual(['GET', 'POST'])
  const [, post] = requests
  expect(post.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await post.json()).toEqual({ token, password })
  expect(root.content).toContain('You can now sign in with your new password.')
})

test('a replacement order confirmation sends only the token and clears it from the URL', async () => {
  const token = 'b'.repeat(64)
  const { root, requests, router } = await mountPanel(`/confirm-order#signup=${token}`, (request) => {
    if (request.url === `${origin}/api/auth/signup-details`) {
      return Response.json({ ...signupReview, confirm_only: true })
    }
    expect(request.url).toBe(`${origin}/api/auth/confirm-order`)
    return new Response(null, { status: 204 })
  })
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  const [form] = root.findAll('form')
  expect(form.findAll('input')).toHaveLength(0)
  for (const term of ['my-site.example.test', 'Starter (starter)', 'EUR 12.00 / year', '512 MB', '10 GB']) {
    expect(form.content).toContain(term)
  }
  submit(form)
  await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/confirm-order'))
  expect(root.content).toContain('Your order was confirmed. Check Billing for any invoice to pay.')
  expect(requests.map(({ method }) => method)).toEqual(['GET', 'POST', 'GET', 'POST'])
  const [, details, , post] = requests
  expect(await details.json()).toEqual({ token })
  expect(post.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await post.json()).toEqual({ token })
})

test('an initial signup displays the reviewed terms and asks for a fresh signup after a plan edit', async () => {
  const token = 'c'.repeat(64)
  const password = 'mailbox-owner-password'
  const { root, requests } = await mountPanel(`/verify-email#signup=${token}`, (request) => {
    if (request.url === `${origin}/api/auth/signup-details`) return Response.json(signupReview)
    expect(request.url).toBe(`${origin}/api/auth/verify-email`)
    return Response.json({ detail: 'Plan changed.' }, { status: 409 })
  })
  await vi.waitFor(() => expect(root.content).toContain('EUR 12.00 / year'))
  const [form] = root.findAll('form')
  fillInput(form.findAll('input')[0], password)
  await nextTick()
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Sign up again.'))
  expect(root.findAll('form')).toHaveLength(0)
  const verification = requests.find(({ url }) => url.endsWith('/api/auth/verify-email'))
  expect(verification?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await verification?.json()).toEqual({ token, password, signup: true })
})

test('an expired signup link asks for a new signup without offering confirmation', async () => {
  const token = 'c'.repeat(64)
  const { root, requests } = await mountPanel(`/verify-email#signup=${token}`, (request) => {
    expect(request.url).toBe(`${origin}/api/auth/signup-details`)
    return new Response(null, { status: 400 })
  })
  await vi.waitFor(() => expect(root.content).toContain('This signup link has expired or already been used. Sign up again.'))
  expect(root.findAll('form')).toHaveLength(0)
  expect(requests.map(({ method }) => method)).toEqual(['GET', 'POST'])
})

test('a response for a previously opened verification link leaves the current link available', async () => {
  const first = 'a'.repeat(64)
  const second = 'b'.repeat(64)
  let finishFirst: (response: Response) => void = () => {}
  const oldVerification = new Promise<Response>((resolve) => { finishFirst = resolve })
  const { root, requests, router } = await mountPanel(`/verify-email#token=${first}`, async (request) => {
    const { token } = await request.clone().json()
    return token === first ? oldVerification : new Response(null, { status: 204 })
  })
  const [form] = root.findAll('form')
  fillInput(form.findAll('input')[0], 'first password')
  submit(form)
  const path = `/verify-email#token=${second}`
  await vi.waitFor(() => expect(requests).toHaveLength(2))
  await router.push(path)
  expect(root.findAll('form')[0].findAll('input')[0].value).toBe('')
  finishFirst(new Response(null, { status: 204 }))
  const [currentForm] = root.findAll('form')
  fillInput(currentForm.findAll('input')[0], 'second password')
  submit(currentForm)
  await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/login'))
  const redemptions = requests.filter(({ method }) => method === 'POST')
  expect(redemptions).toHaveLength(2)
  expect(redemptions[0].signal.aborted).toBe(true)
  expect(await redemptions[1].json()).toEqual({ token: second, password: 'second password' })
})

test('an overview upgrade link selects the owned account and posts one order for the chosen plan', async () => {
  const plus = { ...plan, slug: 'plus', name: 'Plus', price_cents: 1500, currency: 'USD', period: 'monthly', plan_revision: 'a'.repeat(64) }
  let pendingOrder: number | null = null
  const { root, requests, router } = await mountPanel('/', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([{ ...account, disk_used_mb: 0 }])
      case '/api/client/upgrade-options': return Response.json({
        accounts: [{
          account_id: account.id, username: account.username, current_plan_name: 'Starter', provisioned_disk_mb: 512,
          plans: [plus], pending_order_id: pendingOrder,
        }],
        replacement: null,
      })
      case '/api/client/orders/upgrade':
        pendingOrder = 86
        return Response.json({ id: pendingOrder }, { status: 201 })
      default: throw new Error(`Unexpected request ${request.method} ${request.url}`)
    }
  })

  await vi.waitFor(() => expect(root.content).toContain('You have used 1 of 2 websites'))
  expect(root.content).toContain('You have used 0 of 512 MiB')
  expect(root.content).toContain('10 GB allowance')
  const link = root.findAll('a').find(({ props }) => props.href === '/upgrade?account=7')
  expect(link).toBeDefined()
  await router.push(String(link?.props.href))

  await vi.waitFor(() => expect(root.content).toContain('Current plan Starter'))
  expect(root.content).toContain('Provisioned disk allowance 512 MB')
  expect(root.content).toContain('Upgrades keep the existing filesystem quota.')
  const [, plans] = root.findAll('form')[0].findAll('select')
  selectOption(plans, 'Plus')
  await nextTick()
  expect(root.content).toContain('USD 15.00 / month')
  const [form] = root.findAll('form')
  submit(form)
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Upgrade order #86 submitted for review.'))

  const orders = requests.filter(({ method }) => method === 'POST')
  expect(orders).toHaveLength(1)
  expect(orders[0].url).toBe(`${origin}/api/client/orders/upgrade`)
  expect(orders[0].headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await orders[0].json()).toEqual({ account_id: 7, plan_slug: 'plus', plan_revision: plus.plan_revision })
  await router.push('/')
  await router.push('/upgrade?account=7')
  await vi.waitFor(() => expect(root.content).toContain('Upgrade order #86 submitted for review.'))
  expect(root.findAll('button').some(({ content }) => content === 'Submit upgrade order')).toBe(false)
})

test('a client without an account can request a replacement for the rejected order', async () => {
  const replacement = { primary_domain: 'old.example.test', rejected_order_id: 15, pending_order_id: null }
  const terms = { ...plan, price_cents: 1200, currency: 'USD', period: 'yearly', plan_revision: 'b'.repeat(64) }
  let plans: (typeof terms)[] = []
  const { root, requests } = await mountPanel('/upgrade', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/upgrade-options': return Response.json({ accounts: [], replacement: { ...replacement, plans } })
      case '/api/client/orders/replacement': return Response.json({ id: 16 }, { status: 201 })
      default: throw new Error(`Unexpected request ${request.method} ${request.url}`)
    }
  })
  await vi.waitFor(() => expect(root.content).toContain('No plans are available for a replacement order.'))
  expect(root.findAll('main')[0].findAll('select')).toHaveLength(0)
  expect(root.findAll('button').some(({ content }) => content === 'Submit replacement order')).toBe(false)

  plans = [terms]
  root.button('Refresh').click()
  await vi.waitFor(() => expect(root.findAll('input')[0]?.value).toBe('old.example.test'))
  fillInput(root.findAll('input')[0], 'replacement.example.test')
  selectOption(root.findAll('form')[0].findAll('select')[0], 'Starter')
  await nextTick()
  expect(root.content).toContain('USD 12.00 / year')
  submit(root.findAll('form')[0])
  await vi.waitFor(() => expect(root.content).toContain('Hosting order #16 submitted for review.'))
  const post = requests.find(({ method }) => method === 'POST')
  expect(post?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await post?.json()).toEqual({
    rejected_order_id: 15, primary_domain: 'replacement.example.test', plan_slug: 'starter', plan_revision: terms.plan_revision,
  })
})

test('an SSL job remains linked and prevents another request after returning from job progress', async () => {
  const jobId = '9007199254740993'
  let status = 'idle'
  const { root, requests, router } = await mountPanel('/ssl', (request) => {
    const path = new URL(request.url).pathname
    if (path === '/api/client/sites') {
      return Response.json([{
        id: 3, account_id: account.id, domain: 'hosted.example.test', aliases: [], pointers: [], php_version: '8.3',
        ssl_enabled: status === 'ok', certificate_expires_at: null, ssl_pending: status === 'queued',
        ssl_job: status === 'idle' ? null : { id: jobId, pending: status === 'queued' },
      }])
    }
    if (path === '/api/client/sites/3/ssl') {
      status = 'queued'
      return Response.json({ job_id: jobId }, { status: 202 })
    }
    if (path === `/api/client/jobs/${jobId}`) return Response.json({ status })
    throw new Error(`Unexpected request ${request.method} ${request.url}`)
  })
  await vi.waitFor(() => expect(root.button('Get free certificate')).toBeDefined())
  root.button('Get free certificate').click()
  const pending = () => {
    expect(root.button('Get free certificate').props.disabled).toBe(true)
    expect(root.findAll('a').find(({ content }) => content === 'Check request details')?.props.href).toBe(`/jobs/${jobId}`)
  }
  await vi.waitFor(pending)
  await router.push(`/jobs/${jobId}`)
  await vi.waitFor(() => expect(root.content).toContain('Queued'))
  await router.push('/ssl')
  await vi.waitFor(pending)
  status = 'ok'
  root.button('Refresh').click()
  await vi.waitFor(() => expect(root.button('Renew certificate').props.disabled).toBe(false))
  expect(root.findAll('a').find(({ content }) => content === 'Check request details')?.props.href).toBe(`/jobs/${jobId}`)
  expect(requests.filter(({ method }) => method === 'POST')).toHaveLength(1)
})

test('admin SSL issuance disables the client action and preserves only the client-visible job link', async () => {
  let adminPending = true
  const { root, requests } = await mountPanel('/ssl', (request) => {
    expect(request.url).toBe(`${origin}/api/client/sites`)
    return Response.json([{
      id: 3, account_id: account.id, domain: 'hosted.example.test', aliases: [], pointers: [], php_version: '8.3',
      ssl_enabled: true, certificate_expires_at: null,
      ssl_issue_pending: adminPending, ssl_job: { id: '42', pending: false },
    }, {
      id: 4, account_id: account.id, domain: 'second.example.test', aliases: [], pointers: [], php_version: '8.3',
      ssl_enabled: false, certificate_expires_at: null, ssl_issue_pending: adminPending, ssl_job: null,
    }])
  })
  await vi.waitFor(() => expect(root.content).toContain('We’re getting your free certificate. Check back in a minute.'))
  expect(root.button('Renew certificate').props.disabled).toBe(true)
  expect(root.button('Get free certificate').props.disabled).toBe(true)
  expect(root.findAll('a').filter(({ content }) => content === 'Check request details').map(({ props }) => props.href)).toEqual(['/jobs/42'])
  root.button('Get free certificate').click()
  expect(requests.every(({ method }) => method === 'GET')).toBe(true)

  adminPending = false
  await vi.waitFor(() => expect(root.button('Renew certificate').props.disabled).toBe(false), { timeout: 4_000 })
  expect(root.button('Get free certificate').props.disabled).toBe(false)
  expect(root.content).not.toContain('We’re getting your free certificate. Check back in a minute.')
})

test('database creation only offers accounts with quota and protects the returned password', async () => {
  const full = { ...account, id: 8, username: 'fullaccount', database_count: 1 }
  const suspended = { ...account, id: 9, username: 'suspendedaccount', status: 'suspended' }
  const { root, requests, router } = await mountPanel('/databases', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account, full, suspended])
      case '/api/client/databases': return request.method === 'POST'
        ? Response.json({ password: 'generated-test-password' }, { status: 201 })
        : Response.json([])
      default: throw new Error(`Unexpected request ${request.method} ${request.url}`)
    }
  })

  await vi.waitFor(() => expect(root.content).toContain('Add a database'))
  const [select] = root.findAll('form')[0].findAll('select')
  expect(select.options.map(({ content }) => content)).toEqual(['Select an account', 'alice'])
  selectOption(select, 'alice')
  for (const input of root.findAll('input')) {
    input.value = 'app'
    input.dispatchEvent(new Event('input'))
  }
  await nextTick()
  submit(root.findAll('form')[0])
  await vi.waitFor(() => expect(root.findAll('input')[0]?.value).toBe('generated-test-password'))
  expect(root.button('Sign out').props.disabled).toBe(true)
  await router.push('/')
  expect(router.currentRoute.value.name).toBe('databases')

  const mutation = requests.find(({ method }) => method === 'POST')
  expect(mutation?.cache).toBe('no-store')
  expect(mutation?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await mutation?.json()).toEqual({ account_id: 7, name: 'alice_app', db_user: 'alice_app' })

  root.button('Done').click()
  await nextTick()
  expect(root.findAll('input').some(({ value }) => value === 'generated-test-password')).toBe(false)
  await router.push('/')
  expect(router.currentRoute.value.name).toBe('home')
})

test('a site PHP change offers the account plan versions and preserves the current runtime label', async () => {
  const site = { id: 3, account_id: account.id, domain: 'example.test', aliases: [], pointers: [], ssl_enabled: false }
  let phpVersion = '8.3'
  const { root, requests } = await mountPanel('/sites', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/sites': return Response.json([{ ...site, php_version: phpVersion }])
      case '/api/client/sites/php-versions':
        expect(new URL(request.url).searchParams.get('account_id')).toBe(String(account.id))
        return Response.json({ versions: ['8.4', '8.5'], default_version: '8.4' })
      case '/api/client/sites/3/php':
        phpVersion = '8.4'
        return Response.json({ ...site, php_version: phpVersion })
      default: throw new Error(`Unexpected request ${request.method} ${request.url}`)
    }
  })
  await vi.waitFor(() => expect(root.button('Change PHP')).toBeDefined())
  root.button('Change PHP').click()
  await nextTick()
  const form = root.findAll('form').find(({ content }) => content.includes('Save PHP version'))!
  expect(form.content).toContain('every site on this account')
  const [selector] = form.findAll('select')
  await vi.waitFor(() => expect(selector.options.map(({ content }) => content.trim())).toEqual(['8.3 (current)', '8.4 (default)', '8.5']))
  expect(selector.options[0].props.disabled).toBe('')
  expect(form.content).toContain('no longer available on this plan')
  selectOption(selector, '8.4 (default)')
  await nextTick()
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Site PHP version updated.'))
  const patch = requests.find(({ method }) => method === 'PATCH')
  expect(patch?.url).toBe(`${origin}/api/client/sites/3/php`)
  expect(patch?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await patch?.json()).toEqual({ php_version: '8.4' })
})

test('sites display pending operations from the API', async () => {
  const site = { id: 3, account_id: account.id, domain: 'example.test', aliases: [], pointers: [], php_version: '8.3' }
  const { root } = await mountPanel('/sites', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/sites': return Response.json([{ ...site, pending_action: 'create' }])
      default: throw new Error(`Unexpected request ${request.method} ${request.url}`)
    }
  })
  await vi.waitFor(() => expect(root.content).toContain('Creation pending'))
})

test('client database password reset preserves adjacent wide IDs and protects the credential', async () => {
  const first = { id: 2 ** 53, id_exact: '9007199254740992', account_id: account.id, account_username: account.username,
    db_user: 'alice_first', name: 'alice_first', pending_action: null }
  const second = { ...first, id_exact: '9007199254740993', db_user: 'alice_second', name: 'alice_second' }
  let reset = false
  const { root, requests, router } = await mountPanel('/databases', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/databases': return Response.json([first, { ...second, pending_action: reset ? null : 'set_password' }])
      case `/api/client/databases/${second.id_exact}/reset-password`:
        reset = true
        return Response.json({ password: 'new-database-password' })
      default: throw new Error(`Unexpected request ${request.method} ${request.url}`)
    }
  })
  const secondReset = () => root.findAll('button').find(({ props }) => props['aria-label'] === `Reset password for ${second.name}`)
  await vi.waitFor(() => expect(secondReset()?.props.disabled).toBe(false))
  expect(root.content).toContain('Password reset pending')
  secondReset()!.click()
  await nextTick()
  root.findAll('dialog')[0].button('Reset password').click()
  await vi.waitFor(() => expect(root.findAll('input')[0]?.value).toBe('new-database-password'))
  expect(root.content).toContain(`Copy the password for ${second.db_user}`)
  const post = requests.find(({ method }) => method === 'POST')
  expect(post?.url).toBe(`${origin}/api/client/databases/${second.id_exact}/reset-password`)
  expect(post?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(post?.cache).toBe('no-store')
  expect(root.button('Sign out').props.disabled).toBe(true)
  await router.push('/')
  expect(router.currentRoute.value.name).toBe('databases')
  root.button('Done').click()
  await nextTick()
  expect(root.findAll('input').some(({ value }) => value === 'new-database-password')).toBe(false)
  expect(root.content).not.toContain('Password reset pending')
})

test('a numeric database ID remains actionable alongside unexpected rows', async () => {
  const database = { id: 42, account_id: account.id, account_username: account.username,
    db_user: 'alice_app', name: 'alice_app', pending_action: null }
  const { root, requests } = await mountPanel('/databases', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/databases': return Response.json([
        { ...database, id: 2 ** 53, name: 'missing exact ID' },
        null,
        { ...database, id: 2 ** 53, id_exact: '9007199254740994', name: 'mismatched exact ID' },
        database,
      ])
      case '/api/client/databases/42/reset-password': return Response.json({ password: 'new-database-password' })
      default: throw new Error(`Unexpected request ${request.method} ${request.url}`)
    }
  })
  const reset = () => root.findAll('button').filter(({ content }) => content === 'Reset password')
  await vi.waitFor(() => expect(reset()).toHaveLength(1))
  expect(root.content).toContain(database.name)
  expect(root.content).not.toContain('exact ID')
  reset()[0]!.click()
  await nextTick()
  root.findAll('dialog')[0].button('Reset password').click()
  await vi.waitFor(() => expect(root.findAll('input')[0]?.value).toBe('new-database-password'))
  expect(requests.find(({ method }) => method === 'POST')?.url)
    .toBe(`${origin}/api/client/databases/42/reset-password`)
})

test('saving the profile uses its session token and updates the displayed name', async () => {
  const saved = { ...user, name: 'Alice updated' }
  const { root, requests } = await mountPanel('/profile', () => Response.json(saved))
  await vi.waitFor(() => expect(root.button('Save profile').props.disabled).toBe(true))
  const [form] = root.findAll('form')
  const [name] = form.findAll('input')
  expect(name.value).toBe('Alice')

  fillInput(name, saved.name)
  await nextTick()
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Profile saved.'))
  expect(root.button('Save profile').props.disabled).toBe(true)

  const [, load, mutation] = requests
  expect(requests).toHaveLength(3)
  expect(load.url).toBe(`${origin}/api/client/profile`)
  expect(load.cache).toBe('no-store')
  expect(mutation.url).toBe(load.url)
  expect(mutation.method).toBe('PATCH')
  expect(mutation.headers.get('X-CSRF-Token')).toBe(clientSession.csrf_token)
  expect(await mutation.json()).toEqual({ name: saved.name })
})

test.each([
  { label: 'name save', formIndex: 0, values: ['Draft name'], method: 'PATCH', replacement: otherUser },
  { label: 'password change', formIndex: 1, values: ['current', 'replacement password', 'replacement password'], method: 'POST', replacement: otherUser },
  { label: 'name save after signing back in', formIndex: 0, values: ['Draft name'], method: 'PATCH', replacement: user },
])('a stale $label is rejected without getting a replacement CSRF token', async ({ formIndex, values, method, replacement }) => {
  let activeSession = clientSession
  const { root, requests } = await mountPanel('/profile', (request) => {
    if (request.headers.get('X-CSRF-Token') !== activeSession.csrf_token) {
      return Response.json({ detail: 'Invalid CSRF token.' }, { status: 403 })
    }
    return request.method === 'PATCH' ? Response.json(activeSession.user) : new Response(null, { status: 204 })
  }, () => activeSession)
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(2))
  const form = root.findAll('form')[formIndex]
  form.findAll('input').forEach((input, index) => fillInput(input, values[index]))
  await nextTick()

  activeSession = { user: replacement, csrf_token: 'replacement-token' }
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Your session changed.'))
  expect(root.findAll('form')).toHaveLength(0)

  expect(requests).toHaveLength(3)
  expect(requests[2].method).toBe(method)
  expect(requests[2].headers.get('X-CSRF-Token')).toBe(clientSession.csrf_token)
})

test('the form stays closed if the account changes while the profile loads', async () => {
  const { root, requests } = await mountPanel('/profile', () => {
    throw new Error('Unexpected mutation')
  }, (request) => new URL(request.url).pathname === '/api/auth/me'
    ? clientSession
    : { user: otherUser, csrf_token: 'replacement-token' })

  await vi.waitFor(() => expect(root.content).toContain('Your session changed.'))
  expect(root.findAll('form')).toHaveLength(0)
  expect(requests).toHaveLength(2)
})

test('password changes require matching confirmation, preserve input, and clear the fields on success', async () => {
  const endpoint = '/api/client/profile/password'
  const { root, requests } = await mountPanel('/profile', (request) => {
    if (request.url === `${origin}${endpoint}` && request.method === 'POST') return new Response(null, { status: 204 })
    throw new Error(`Unexpected request ${request.method} ${request.url}`)
  })
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(2))
  const [, form] = root.findAll('form')
  expect(form.props.method).toBe('post')
  expect(form.findAll('input').map(({ props }) => props.name)).toEqual([undefined, undefined, undefined])
  const [current, replacement, confirmation] = form.findAll('input')
  const newPassword = ' 🔑 password with spaces '
  current.value = ' current password '
  replacement.value = newPassword
  confirmation.value = newPassword.trim()
  for (const input of [current, replacement, confirmation]) input.dispatchEvent(new Event('input'))
  await nextTick()
  submit(form)
  await nextTick()
  expect(root.content).toContain('Enter the same new password in both fields.')
  expect(requests.some(({ method }) => method === 'POST')).toBe(false)

  confirmation.value = newPassword
  confirmation.dispatchEvent(new Event('input'))
  await nextTick()
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Password changed. Your API keys were revoked.'))

  const mutation = requests.find(({ method }) => method === 'POST')
  expect(mutation?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await mutation?.json()).toEqual({ current_password: ' current password ', new_password: newPassword })
  expect(form.findAll('input').map(({ value }) => value)).toEqual(['', '', ''])
})

test('overview shows disk usage and clears the warning on recovery', async () => {
  let databaseQuota = {
    database_bytes: 16 * 2 ** 20,
    database_complete: false,
    file_bytes: null as number | null,
    disk_mb: 512,
    status: 'over_quota',
    checked_at: '2026-11-30T12:00:00Z',
    last_verified_at: '2026-11-30T11:00:00Z',
  }
  const { root, requests } = await mountPanel('/', (request) => {
    const path = new URL(request.url).pathname
    if (path === '/api/client/accounts') {
      const disk_used_mb = databaseQuota.file_bytes == null ? null : (databaseQuota.file_bytes + databaseQuota.database_bytes) / 2 ** 20
      return Response.json([{ ...account, disk_used_mb, database_quota: databaseQuota }])
    }
    expect(path).toBe('/api/client/accounts/7/database-quota/refresh')
    expect(request.method).toBe('POST')
    databaseQuota = { ...databaseQuota, status: 'within_quota', database_complete: true, file_bytes: 500 * 2 ** 20, database_bytes: 2 ** 20 }
    return Response.json(databaseQuota)
  })

  await vi.waitFor(() => expect(root.content).toContain('This account is over its disk quota.'))
  expect(root.content).toContain('16 MiB (partial)')
  expect(root.content).toContain('Last verified')
  expect(root.content).toContain('Disk usage check incomplete.')
  expect(root.content).toContain('512 MiB allowance')
  const check = root.findAll('button').find(button => button.content.includes('Check disk usage'))
  expect(check).toBeDefined()
  const click = check?.props.onClick as () => void
  click()
  await vi.waitFor(() => expect(root.content).toContain('You have used 501 of 512 MiB'))
  expect(root.content).not.toContain('This account is over its disk quota.')
  expect(root.content).not.toContain('Disk usage check incomplete.')
  const post = requests.find(({ method }) => method === 'POST')
  expect(post?.headers.get('X-CSRF-Token')).toBe('client-token')
})

test('installed apps show versions, run managed updates, and open an owner-site login', async () => {
  const assign = vi.fn()
  vi.stubGlobal('location', { assign })
  const site = { id: 12, account_id: account.id, domain: 'my-site.example.test', ssl_enabled: true }
  let version = '5.4.10'
  let laravelVersion = '12.4.0'
  const login = 'https://my-site.example.test/blog/wp-login.php?lpanel_login=1#' + 'a'.repeat(32)
  const { root, requests } = await mountPanel('/apps', async (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/sites': return Response.json([site])
      case '/api/client/sites/12/apps': return Response.json([
        { app: 'joomla', path: '/cms', version },
        { app: 'wordpress', path: '/blog', version: '7.0' },
        { app: 'laravel', path: '/', version: laravelVersion },
      ])
      case '/api/client/sites/12/apps/update':
        return Response.json({ id: (await request.clone().json()).path === '/' ? '201' : '200' }, { status: 202 })
      case '/api/client/jobs/200':
        version = '5.4.11'
        return Response.json({ id: 200, status: 'ok', kind: 'appinstall.update' })
      case '/api/client/jobs/201':
        laravelVersion = '12.4.1'
        return Response.json({ id: 201, status: 'ok', kind: 'appinstall.update' })
      case '/api/client/sites/12/apps/login': return Response.json({ url: login })
    }
    throw new Error(`Unexpected request ${request.url}`)
  })

  await vi.waitFor(() => expect(root.content).toContain('5.4.10'))
  const row = (app: string) => root.findAll('tr').find((entry) => entry.content.startsWith(app))
  expect(row('Laravel')?.content).toContain('12.4.0')
  expect(row('WordPress')?.content).toContain('/blog')
  row('Joomla')?.button('Update').click()
  await vi.waitFor(() => expect(root.content).toContain('5.4.11'))
  expect(root.content).toContain('Completed')
  const update = requests.find((request) => request.url.endsWith('/apps/update'))
  expect(update?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await update?.json()).toEqual({ path: '/cms' })
  row('Laravel')?.button('Update').click()
  await vi.waitFor(() => expect(root.content).toContain('12.4.1'))
  expect(await requests.filter((request) => request.url.endsWith('/apps/update'))[1]?.json()).toEqual({ path: '/' })

  row('WordPress')?.button('Log in as admin').click()
  await vi.waitFor(() => expect(assign).toHaveBeenCalledWith(login))
  const signIn = requests.find((request) => request.url.endsWith('/apps/login'))
  expect(signIn?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(signIn?.cache).toBe('no-store')
  expect(await signIn?.json()).toEqual({ path: '/blog' })
  expect(root.content).not.toContain(login)
})

test.each([true, false])('app login blocks cleartext URLs with site HTTPS set to %s', async (ssl_enabled) => {
  const assign = vi.fn()
  vi.stubGlobal('location', { assign })
  const site = { id: 12, account_id: account.id, domain: 'my-site.example.test', ssl_enabled }
  const { root, requests } = await mountPanel('/apps', async (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/sites': return Response.json([site])
      case '/api/client/sites/12/apps': return Response.json([
        { app: 'joomla', path: '/cms', version: '5.4.10' },
        { app: 'laravel', path: '/', version: '12.4.0' },
      ])
      case '/api/client/sites/12/apps/login': {
        const { path } = await request.json()
        return path === '/cms'
          ? Response.json({ url: 'http://my-site.example.test/cms/administrator/' })
          : Response.json({ url: 'https://my-site.example.test/', note: 'This Laravel app has no /login page.' })
      }
    }
    throw new Error(`Unexpected request ${request.url}`)
  })
  await vi.waitFor(() => expect(root.content).toContain('5.4.10'))
  const joomla = root.findAll('tr').find((entry) => entry.content.startsWith('Joomla'))
  const laravel = root.findAll('tr').find((entry) => entry.content.startsWith('Laravel'))
  const joomlaLogin = joomla?.button('Log in as admin')
  const laravelLogin = laravel?.button('Log in as admin')
  expect(joomlaLogin?.props.disabled).toBe(!ssl_enabled)
  expect(laravelLogin?.props.disabled).toBe(!ssl_enabled)
  joomlaLogin?.click()
  if (ssl_enabled) {
    await vi.waitFor(() => expect(root.content).toContain('Could not open the app login.'))
    laravelLogin?.click()
    await vi.waitFor(() => expect(root.content).toContain('has no /login page'))
    expect(root.findAll('a').find(({ content }) => content === 'Open site')?.props.href).toBe('https://my-site.example.test/')
  } else {
    await nextTick()
    expect(root.content).toContain('Issue SSL first')
    expect(requests.some((request) => request.url.endsWith('/apps/login'))).toBe(false)
  }
  expect(assign).not.toHaveBeenCalled()
})

test('cron jobs save typed PHP jobs and display scheduling status', async () => {
  const jobsPath = '/api/client/accounts/7/cron-jobs'
  const { root, requests } = await mountPanel('/cron-jobs', async (request) => {
    const path = new URL(request.url).pathname
    if (path === '/api/client/accounts') return Response.json([account])
    const metadata = { limit: 1, php_versions: ['8.3'], legacy_jobs: 1, stats: {} }
    if (path === jobsPath && request.method === 'GET') return Response.json({ revision: 0, jobs: [], ...metadata })
    if (path === jobsPath && request.method === 'PUT') {
      const body = await request.clone().json()
      const stats = Object.fromEntries(body.jobs.map((job: { id: string }) => [job.id, { last_run: 1, missed_runs: 3 }]))
      return Response.json({ ...body, revision: 1, ...metadata, legacy_jobs: 0, stats })
    }
    throw new Error(`Unexpected request ${request.url}`)
  })
  const button = (label: string) => root.findAll('button').find((node) => node.content === label)!
  await vi.waitFor(() => expect(button('Add scheduled task')).toBeDefined())
  expect(root.content).toContain('legacy job(s) are disabled')
  button('Add scheduled task').click()
  await nextTick()
  expect(button('Add scheduled task').props.disabled).toBe(true)
  button('Add argument').click()
  await nextTick()
  const form = root.findAll('form')[0]
  const schedule = form.findAll('input').find(({ props }) => props.placeholder === '*/15 * * * *')!
  const [, program, argument] = form.findAll('input').filter(({ props }) => props.type !== 'time')
  fillInput(schedule, '*/5 * * * *')
  fillInput(program, 'jobs/test.php')
  fillInput(argument, 'argument with spaces; literal')
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Scheduled tasks saved.'))
  const put = requests.find((request) => request.method === 'PUT')!
  expect(new URL(put.url).pathname).toBe(jobsPath)
  expect(put.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await put.json()).toEqual({ revision: 0, jobs: [{
    id: expect.stringMatching(/^[a-f0-9]{32}$/),
    schedule: '*/5 * * * *', kind: { type: 'php', php_version: '8.3', script: 'jobs/test.php' },
    args: ['argument with spaces; literal'], mail_output: false,
  }] })
  expect(root.content).toContain('Missed runs: 3')
  button('Remove job 1').click()
  await nextTick()
  submit(form)
  await vi.waitFor(() => expect(requests.filter(({ method }) => method === 'PUT')).toHaveLength(2))
  expect(await requests.filter(({ method }) => method === 'PUT')[1].json()).toEqual({ revision: 1, jobs: [] })
})

test('site overview queues a protected staging copy with exact database IDs', async () => {
  const { root, requests } = await mountPanel('/sites/9', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/sites': return Response.json([{
        id: 9, account_id: 7, domain: 'my-site.example.test', pending_action: null,
        ssl_enabled: true, aliases: [], pointers: [], php_version: '8.3',
      }])
      case '/api/client/databases': return Response.json([
        { id: 2 ** 53, id_exact: '9007199254740993', account_id: 7, name: 'alice_live', pending_action: null },
        { id: 3, account_id: 8, name: 'other_db', pending_action: null },
      ])
      case '/api/client/sites/9/copy': return Response.json({ job_id: '41' }, { status: 202 })
      default: throw new Error(`Unexpected request ${request.url}`)
    }
  })
  await vi.waitFor(() => expect(root.content).toContain('Staging and cloning'))
  root.button('Create staging copy').click()
  await vi.waitFor(() => expect(root.content).toContain('alice_live'))
  expect(root.content).not.toContain('other_db')
  const form = root.findAll('form')[0]
  const [domain, password, database] = form.findAll('input')
  expect(domain.value).toBe('staging.my-site.example.test')
  fillInput(password, 'private test password')
  Object.assign(database, { checked: true }).dispatchEvent(new Event('change'))
  await nextTick()
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Site copy queued.'))
  const post = requests.find(({ method }) => method === 'POST')!
  expect(post.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await post.json()).toEqual({
    mode: 'staging', parts: 'both', staging_domain: 'staging.my-site.example.test',
    staging_password: 'private test password', database_ids: ['9007199254740993'],
  })
  expect(root.findAll('input').some(({ props }) => props.type === 'password')).toBe(false)
})

test('a static staging copy explicitly submits files only', async () => {
  const { root, requests } = await mountPanel('/sites/9', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/sites': return Response.json([{
        id: 9, account_id: 7, domain: 'my-site.example.test', pending_action: null,
        ssl_enabled: true, aliases: [], pointers: [], php_version: '8.3',
      }])
      case '/api/client/databases': return Response.json([])
      case '/api/client/sites/9/copy': return Response.json({ job_id: '41' }, { status: 202 })
      default: throw new Error(`Unexpected request ${request.url}`)
    }
  })
  await vi.waitFor(() => expect(root.content).toContain('Staging and cloning'))
  root.button('Create staging copy').click()
  await nextTick()
  const form = root.findAll('form')[0]
  selectOption(form.findAll('select')[0], 'Files only (static sites)')
  await nextTick()
  expect(root.content).toContain('Use this for sites that serve static files')
  fillInput(form.findAll('input')[1], 'private test password')
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Site copy queued.'))
  const post = requests.find(({ method }) => method === 'POST')!
  expect(await post.json()).toMatchObject({ mode: 'staging', parts: 'files', database_ids: [] })
})

test.each([
  ['files', 'Files only'],
  ['both', 'Files and databases'],
])('staging push offers only the supported %s mode', async (parts, label) => {
  const { root, requests } = await mountPanel('/sites/9', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/sites': return Response.json([
        {
          id: 9, account_id: 7, domain: 'staging.my-site.example.test', pending_action: null,
          ssl_enabled: true, aliases: [], pointers: [], php_version: '8.3',
          staging_for_site_id: 10, staging_push_parts: [parts],
        },
        {
          id: 10, account_id: 7, domain: 'my-site.example.test', pending_action: null,
          ssl_enabled: true, aliases: [], pointers: [], php_version: '8.3',
        },
      ])
      case '/api/client/sites/9/copy': return Response.json({ job_id: '42' }, { status: 202 })
      default: throw new Error(`Unexpected request ${request.url}`)
    }
  })
  await vi.waitFor(() => expect(root.content).toContain('Push staging to live'))
  root.button('Push staging to live').click()
  await nextTick()
  const form = root.findAll('form')[0]
  expect(form.findAll('option').map(option => option.content)).toEqual([label])
  Object.assign(form.findAll('input')[0], { checked: true }).dispatchEvent(new Event('change'))
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Site copy queued.'))
  expect(await requests.find(({ method }) => method === 'POST')!.json()).toEqual({ mode: 'push', parts })
})

test.each([
  { query: 'php version', label: 'PHP version', anchor: 'site-php-version' },
  { query: 'image optimization', label: 'Image optimization', anchor: 'site-image-optimization' },
  { query: 'page cache', label: 'Page cache', anchor: 'site-page-cache' },
])('$label can be opened for a chosen site directly from the overview palette', async ({ query, label, anchor }) => {
  const first = { id: 1, account_id: 7, domain: 'first.example.test', pending_action: null, aliases: [], pointers: [], php_version: '8.4', ssl_enabled: false }
  const second = { ...first, id: 2, domain: 'second.example.test' }
  const sites = [
    first, second,
    { ...first, id: 3, domain: 'creating.example.test', pending_action: 'create' },
    { ...first, id: 4, domain: 'inactive.example.test', account_id: 8 },
    { ...first, id: 5, domain: 'unknown.example.test', account_id: 9 },
    { ...first, id: Number.MAX_SAFE_INTEGER + 1, domain: 'unsupported-id.example.test' },
    { ...first, id: 6, domain: 'cache-pending.example.test', pending_action: 'configure_page_cache' },
  ]
  let delaySearch = false
  let finishSearch!: (response: Response) => void
  const { root, router } = await mountPanel('/', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/sites': return delaySearch ? new Promise<Response>((resolve) => { finishSearch = resolve }) : Response.json(sites)
      case '/api/client/accounts': return Response.json([account, { ...account, id: 8, status: 'suspended' }])
      case '/api/client/sites/php-versions': return Response.json({ versions: ['8.4'], default_version: '8.4' })
      default: return new Response(null, { status: 404 })
    }
  })
  await vi.waitFor(() => expect(root.content).toContain(second.domain))
  delaySearch = true
  const { dialog, options, press } = await searchPalette(root, query)
  expect(dialog.content).toContain('Loading site settings')
  expect(options()).toHaveLength(0)
  delaySearch = false
  finishSearch(Response.json(sites))
  const expectedDomains = anchor === 'site-image-optimization' ? [first.domain, second.domain]
    : [first.domain, second.domain, 'cache-pending.example.test']
  await vi.waitFor(() => expect(options().map(({ content }) => content.trim())).toEqual(expectedDomains.map((domain) => label + domain)))
  expect(options()[0].props['aria-selected']).toBe(true)
  press('ArrowDown')
  await nextTick()
  expect(options()[1].props['aria-selected']).toBe(true)
  press('Enter')
  await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe(`/sites/2/runtime#${anchor}`))
  await vi.waitFor(() => {
    const headings = [...root.findAll('h3'), ...root.findAll('h2').map(({ parent }) => parent)]
    expect(headings.some((node) => node?.props.id === anchor)).toBe(true)
  })
})

test('site search discards previous results when an ownership lookup fails', async () => {
  let denyAccounts = false
  const site = { id: 1, account_id: 7, domain: 'first.example.test', pending_action: null }
  const { root, requests } = await mountPanel('/profile', (request) => {
    const path = new URL(request.url).pathname
    if (path === '/api/client/sites') return Response.json([site])
    if (path === '/api/client/accounts') return denyAccounts ? new Response(null, { status: 403 }) : Response.json([account])
    return new Response(null, { status: 404 })
  })
  expect(requests.some(({ url }) => url.endsWith('/api/client/sites'))).toBe(false)
  const first = await searchPalette(root, 'page cache')
  await vi.waitFor(() => expect(first.options()).toHaveLength(1))
  const dismiss = first.dialog.props.onCancel as (event: Event) => void
  dismiss(new Event('cancel', { cancelable: true }))
  await nextTick()

  denyAccounts = true
  const second = await searchPalette(root, 'page cache')
  await vi.waitFor(() => expect(second.dialog.content).toContain('Site settings are unavailable.'))
  expect(second.options()).toHaveLength(0)
})

test.each([
  { query: 'error logs', label: 'Error logs', endpoint: 'error-logs', route: '/sites/2/error-logs', response: { entries: [], limited: false } },
  { query: 'redirects', label: 'Redirects', endpoint: 'tools', route: '/site-tools?site=2#site-redirects', response: { revision: 0, redirects: [], errors: [], protection: [] } },
])('$query and a domain open the matching site directly from the dashboard', async ({ query, label, endpoint, route, response }) => {
  const site = { id: 2, account_id: 7, domain: 'selected.example.test', pending_action: null, aliases: [], pointers: [], php_version: '8.4', ssl_enabled: false }
  const { root, router, requests } = await mountPanel('/', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/sites': return Response.json([site, { ...site, id: 3, domain: 'unowned.example.test', account_id: 8 }])
      case `/api/client/sites/2/${endpoint}`: return Response.json(response)
      default: return new Response(null, { status: 404 })
    }
  })
  const { dialog, options, press } = await searchPalette(root, `${query} unowned.example.test`)
  await vi.waitFor(() => expect(dialog.content).toContain('No matching pages, settings, or actions.'))
  expect(options()).toHaveLength(0)
  fillInput(dialog.findAll('input')[0], `${query} ${site.domain}`)
  await nextTick()
  expect(options().map(({ content }) => content.trim())).toEqual([label + site.domain])
  press('Enter')
  await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe(route))
  await vi.waitFor(() => expect(requests.some(({ url }) => new URL(url).pathname === `/api/client/sites/2/${endpoint}`)).toBe(true))
  expect(requests.some(({ url }) => /\/api\/client\/sites\/3\//.test(url))).toBe(false)
})

test('new site matches scroll the retained command into view', async () => {
  const sites = [1, 2].map((id) => ({ id, account_id: 7, domain: `site-${id}.example.test`, pending_action: null }))
  let finishSearch!: (response: Response) => void
  const siteResponse = new Promise<Response>((resolve) => { finishSearch = resolve })
  const { root } = await mountPanel('/profile', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/sites': return siteResponse
      default: return new Response(null, { status: 404 })
    }
  })
  const scrollIntoView = vi.fn()
  const getElementById = vi.fn(() => ({ scrollIntoView }))
  vi.stubGlobal('document', { getElementById })
  const { options } = await searchPalette(root, 'error logs')
  expect(options().map(({ content }) => content.trim())).toEqual(['Websites'])
  expect(options()[0].props['aria-selected']).toBe(true)
  getElementById.mockClear()
  scrollIntoView.mockClear()
  finishSearch(Response.json(sites))
  await vi.waitFor(() => expect(options().map(({ content }) => content.trim()))
    .toEqual(['Error logssite-1.example.test', 'Error logssite-2.example.test', 'Websites']))
  expect(options()[2].props['aria-selected']).toBe(true)
  expect(getElementById).toHaveBeenCalledWith('command-option-2')
  expect(scrollIntoView).toHaveBeenCalledWith({ block: 'nearest' })
})

test('the palette hides firewall commands when ModSecurity is disabled', async () => {
  const site = { id: 2, account_id: 7, domain: 'selected.example.test', pending_action: null }
  const { root } = await mountPanel('/profile', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/sites': return Response.json([site])
      case '/api/client/sites/2/waf': return Response.json({ enabled: false })
      default: return new Response(null, { status: 404 })
    }
  })
  const { dialog, options } = await searchPalette(root, 'web firewall')
  await vi.waitFor(() => expect(dialog.content).toContain('No matching pages, settings, or actions.'))
  expect(options()).toHaveLength(0)
  fillInput(dialog.findAll('input')[0], `firewall mode ${site.domain}`)
  await nextTick()
  expect(options()).toHaveLength(0)
})

test('Mail DNS opens an eligible domain when the first domain is ineligible', async () => {
  const eligible = { site_id: 2, domain: 'mail-ready.example.test', authorized: true, state: 'applied', can_clear: true,
    revision: 1, mailboxes: [], forwarders: [], catch_all: null }
  const { root, router, requests } = await mountPanel('/profile', (request) => {
    switch (new URL(request.url).pathname) {
      case '/api/client/mail': return Response.json({ enabled: true, host: 'mail.example.test', domains: [
        { ...eligible, site_id: 1, domain: 'first.example.test', authorized: false }, eligible,
      ] })
      case '/api/client/mail/2/dns': return Response.json({ dns_mode: 'external', signing: 'active', records: [] })
      default: return new Response(null, { status: 404 })
    }
  })
  const { press } = await searchPalette(root, 'mail dns')
  press('Enter')
  await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/mail#mail-dns'))
  await vi.waitFor(() => expect(root.findAll('select')[0].value).toBe('2'))
  await vi.waitFor(() => expect(requests.some(({ url }) => url.endsWith('/api/client/mail/2/dns'))).toBe(true))
  expect(requests.some(({ url }) => url.endsWith('/api/client/mail/1/dns'))).toBe(false)
})

test('the reseller palette does not request client site settings', async () => {
  const { root, requests } = await mountPanel('/', (request) => {
    const path = new URL(request.url).pathname
    if (path === '/api/reseller/privileges') return Response.json({ can_manage_clients: true, max_clients: 2 })
    return Response.json([])
  }, () => ({ ...clientSession, user: { ...user, role: 'reseller' } }))
  const { options } = await searchPalette(root, 'page cache')
  expect(options()).toHaveLength(0)
  expect(requests.some(({ url }) => /\/api\/client\/(sites|accounts)$/.test(url))).toBe(false)
})

test.each([
  { label: 'Firewall mode', start: '/sites/2/ssl', page: 'waf', anchor: 'waf-mode', endpoint: 'waf',
    settings: { enabled: true, settings: { mode: 'off', paranoia_level: 1, exclusions: [] } } },
  { label: 'Redirects', start: '/sites/2', page: 'site-tools', anchor: 'site-redirects', endpoint: 'tools',
    settings: { revision: 0, redirects: [], errors: [], protection: [] } },
])('$label from the palette is scoped to the current site and requires a site when unscoped', async ({ label, start, page, anchor, endpoint, settings }) => {
  const site = { id: 2, account_id: 7, domain: 'selected.example.test', pending_action: null, aliases: [], pointers: [], php_version: '8.4', ssl_enabled: false }
  const first = { ...site, id: 1, domain: 'first.example.test' }
  const { root, requests, router } = await mountPanel(start, (request) => {
    const path = new URL(request.url).pathname
    if (path === '/api/client/accounts') return Response.json([account])
    if (path === '/api/client/sites') return Response.json([first, site])
    if (path.endsWith(`/${endpoint}`)) return Response.json(settings)
    if (path.endsWith('/waf/audit')) return Response.json({ entries: [] })
    return new Response(null, { status: 404 })
  })
  const settingsRequests = () => requests.filter(({ url }) => new URL(url).pathname.endsWith(`/${endpoint}`))
    .map(({ method, url }) => `${method} ${new URL(url).pathname}`)
  const selectSetting = async (context?: string) => {
    root.findAll('button').find(({ props }) => props['aria-keyshortcuts'] === 'Meta+K Control+K')!.click()
    await nextTick()
    const dialog = root.findAll('dialog').find(({ props }) => props['aria-label'] === 'Command palette')!
    const [input] = dialog.findAll('input')
    fillInput(input, label)
    await nextTick()
    if (context) {
      let option: TestNode | undefined
      await vi.waitFor(() => {
        option = dialog.findAll('button').find(({ content }) => content.trim() === label + context)
        expect(option).toBeDefined()
      })
      option!.click()
      return
    }
    await vi.waitFor(() => expect(dialog.findAll('button')[0]?.content).toContain(label))
    const press = input.props.onKeydown as (event: Event) => void
    press(Object.assign(new Event('keydown', { cancelable: true }), { key: 'Enter' }))
  }
  await vi.waitFor(() => expect(root.content).toContain(site.domain))
  await selectSetting()
  await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe(`/${page}?site=2#${anchor}`))
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  expect(root.content).toContain(site.domain)
  expect(root.content).not.toContain(first.domain)
  submit(root.findAll('form')[0])
  await vi.waitFor(() => expect(settingsRequests()).toContain(`PUT /api/client/sites/2/${endpoint}`))
  const firstSiteRead = `GET /api/client/sites/1/${endpoint}`
  const availabilityLookup = endpoint === 'waf' ? [firstSiteRead] : []
  const firstSiteRequests = () => settingsRequests().filter((request) => request.includes('/sites/1/'))
  expect(firstSiteRequests()).toEqual(availabilityLookup)

  for (const query of ['site=99', 'site=1&site=2']) {
    await router.push(`/${page}?${query}#${anchor}`)
    await vi.waitFor(() => expect(root.content).toContain('This site is unavailable for configuration.'))
    expect(root.findAll('form')).toHaveLength(0)
  }
  await router.push('/sites')
  await selectSetting(endpoint === 'waf' ? 'Web firewall' : 'Site tools')
  await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe(`/${page}#${anchor}`))
  await vi.waitFor(() => expect(root.content).toContain('Choose a site'))
  expect(root.findAll('form')).toHaveLength(0)
  expect(firstSiteRequests()).toEqual([...availabilityLookup, ...availabilityLookup])
  const [select] = root.findAll('select')
  select.value = '1'
  const changeSite = select.props.onChange as (event: { target: TestNode }) => void
  changeSite({ target: select })
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  expect(firstSiteRequests()).toEqual([...availabilityLookup, ...availabilityLookup, firstSiteRead])
})

test('site tools submit redirects, error pages and protection and clear the password field', async () => {
  const toolsPath = '/api/client/sites/9/tools'
  const { root, requests } = await mountPanel('/site-tools', async (request) => {
    const path = new URL(request.url).pathname
    if (path === '/api/client/accounts') return Response.json([account])
    if (path === '/api/client/sites') return Response.json([{ id: 9, account_id: 7, domain: 'my-site.example.test', pending_action: null }])
    if (path === toolsPath && request.method === 'GET') return Response.json({ revision: 0, redirects: [], errors: [], protection: [] })
    if (path === toolsPath && request.method === 'PUT') {
      const body = await request.clone().json()
      return Response.json({ ...body, revision: 1, protection: [{ path: '/private', username: 'reader' }] })
    }
    throw new Error(`Unexpected request ${request.url}`)
  })
  const button = (label: string) => root.findAll('button').find((node) => node.content === label)!
  await vi.waitFor(() => expect(button('Add redirect')).toBeDefined())
  for (const label of ['Add redirect', 'Add error page', 'Protect a directory']) button(label).click()
  await nextTick()
  const form = root.findAll('form')[0]
  const [source, target, , page, directory, username, password] = form.findAll('input')
  fillInput(source, '/old')
  fillInput(target, '/new')
  fillInput(page, '/404.html')
  fillInput(directory, '/private')
  fillInput(username, 'reader')
  fillInput(password, 'private test password')
  submit(form)
  await vi.waitFor(() => expect(root.content).toContain('Site tools saved.'))
  const put = requests.find((request) => request.method === 'PUT')!
  expect(new URL(put.url).pathname).toBe(toolsPath)
  expect(put.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await put.json()).toEqual({ revision: 0,
    redirects: [{ path: '/old', target: '/new', mode: 'exact', status: 302 }],
    errors: [{ path: '/404.html', status: 404 }],
    protection: [{ path: '/private', username: 'reader', password: 'private test password' }],
  })
  expect(form.findAll('input').find(({ props }) => props.type === 'password')?.value).toBe('')
})

test.each([
  { action: 'activate', kind: 'plugin', slug: 'sample-plugin' },
  { action: 'disable_native_updates' },
  { action: 'object_cache_enable' },
  { action: 'object_cache_flush' },
  { action: 'object_cache_disable' },
  { action: 'core_auto_updates', mode: 'all' },
  { action: 'auto_updates', kind: 'plugin', slug: 'sample-plugin', enabled: true },
  { action: 'auto_updates', kind: 'theme', slug: 'sample-theme', enabled: false },
] as const)('WordPress manager sends $action for the selected install and refreshes after completion', async (change) => {
  const site = { id: 12, account_id: account.id, domain: 'my-site.example.test', ssl_enabled: true }
  const installation_id = '12'.repeat(16)
  let changed = false
  const { root, requests } = await mountPanel('/apps', async request => {
    const url = new URL(request.url)
    switch (url.pathname) {
      case '/api/client/accounts': return Response.json([account])
      case '/api/client/sites': return Response.json([site])
      case '/api/client/sites/12/apps': return Response.json([
        { app: 'wordpress', path: '/blog', version: '7.0', installation_id },
      ])
      case '/api/client/sites/12/wordpress':
        return Response.json({ id: '210' }, { status: 202 })
      case `/api/client/sites/12/wordpress/${installation_id}`:
        return Response.json({
          ready: true,
          object_cache: change.action === 'object_cache_enable' && !changed ? 'disabled' : 'enabled',
          native_updates: change.action === 'disable_native_updates' && !changed ? 'on' : 'off',
          core_auto_updates: changed && change.action === 'core_auto_updates' ? 'all' : 'minor',
          plugins: [{ name: 'sample-plugin', status: changed ? 'active' : 'inactive', version: '1.0', update_version: '', auto_update: 'off', scheduled: false }],
          themes: [{ name: 'sample-theme', status: 'active', version: '1.0', update_version: '1.1', auto_update: 'off', scheduled: true }],
        })
      case '/api/client/jobs/210':
        changed = true
        return Response.json({ id: 210, status: 'ok', kind: 'wordpress.manage' })
    }
    throw new Error(`Unexpected request ${request.url}`)
  })

  await vi.waitFor(() => expect(root.content).toContain('7.0'))
  root.button('Manage WordPress').click()
  await vi.waitFor(() => expect(root.content).toContain('sample-plugin'))
  expect(root.content).toContain('Update to 1.1')
  if (change.action === 'core_auto_updates') {
    const select = root.findAll('select').find(node => node.content.includes('Minor releases only'))!
    select.value = 'all'
    const onChange = select.props.onChange as (event: { target: TestNode }) => void
    onChange({ target: select })
  } else if (change.action === 'auto_updates') {
    root.button(`${change.enabled ? 'Enable' : 'Disable'} LUDOM PANEL automatic updates`).click()
  } else if (change.action === 'disable_native_updates') {
    root.button('Disable native updates').click()
  } else if (change.action === 'object_cache_enable') {
    root.button('Enable object cache').click()
  } else if (change.action === 'object_cache_flush') {
    root.button('Flush object cache').click()
  } else if (change.action === 'object_cache_disable') {
    root.button('Disable object cache').click()
  } else {
    root.button('Activate').click()
  }
  await vi.waitFor(() => expect(root.content).toContain('Deactivate'))
  const action = requests.find(request => request.method === 'POST' && request.url.endsWith('/wordpress'))
  expect(action?.headers.get('X-CSRF-Token')).toBe('client-token')
  expect(await action?.json()).toEqual({ installation_id, change })
  const inspections = requests.filter(request => request.url.endsWith(`/wordpress/${installation_id}`))
  expect(inspections).toHaveLength(2)
  for (const inspection of inspections) {
    expect(inspection.method).toBe('GET')
    expect(inspection.headers.get('X-CSRF-Token')).toBeNull()
    expect(inspection.body).toBeNull()
  }
  expect(root.content).toContain('Completed')
})
