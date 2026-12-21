// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, beforeEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import Admin from '../src/admin/App.vue'
import LoginView from '../src/admin/LoginView.vue'
import { createAdminApi, type AdminSchema } from '../src/admin/api'
import { adminRoutes } from '../src/admin/routes'
import { boundedRequest, updateProgress } from '../src/admin/update'
import BackupsView from '../src/admin/views/BackupsView.vue'
import DirectoryView from '../src/admin/views/DirectoryView.vue'
import EmailDeliverySettings from '../src/admin/views/EmailDeliverySettings.vue'
import OrdersView from '../src/admin/views/OrdersView.vue'
import PlansView from '../src/admin/views/PlansView.vue'
import ResellersView from '../src/admin/views/ResellersView.vue'
import PhpVersions from '../src/admin/views/PhpVersions.vue'
import QuickAppSettings from '../src/admin/views/QuickAppSettings.vue'
import SitesView from '../src/admin/views/SitesView.vue'
import ToolsView from '../src/admin/views/ToolsView.vue'
import UpdatesView from '../src/admin/views/UpdatesView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { createPanelRouter } from '../src/shared/router'
import { useSessionStore } from '../src/shared/session'
import { useToasts } from '../src/shared/toasts'
import { renderer, TestNode } from './renderer'
import { mountAdminTerminal } from './terminal-fixture'

const origin = 'https://admin.example.test'
const baseline: AdminSchema['UpdateStatus'] = {
  current: '1.0.0', latest: '1.0.1', state: 'available', message: 'Update available',
  channel: 'stable', auto_update: false, checked_at: '2026-12-01T10:00:00Z',
}
const updating = { ...baseline, state: 'updating', message: 'Activating 1.0.1' }
const committed = { ...baseline, state: 'updated', current: '1.0.1', message: 'Updated from 1.0.0' }

beforeEach(() => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test('admin dashboard search opens site logs and value fields, with the DNS template gated by availability', async () => {
  let dnsEnabled = false
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    switch (new URL((input as Request).url).pathname) {
      case '/api/admin/me': return Response.json({ id: 1, role: 'admin' })
      case '/api/admin/sites': return Response.json([
        { id: 1, domain: 'ready.example.test', pending_action: null },
        { id: 2, domain: 'creating.example.test', pending_action: 'create' },
      ])
      case '/api/admin/dns/status': return Response.json({ enabled: dnsEnabled })
      case '/api/admin/sites/1/error-logs': return Response.json({ entries: [{ level: 'error', text: 'Selected site log' }], limited: false })
      case '/api/admin/apps': return Response.json([{ app: 'wordpress', enabled: true, default_version: '7.0' }])
      case '/api/admin/billing': return Response.json({ totals: [], plan_warnings: [], settings: { tax_basis_points: 0, suspend_overdue: false, grace_days: 14 } })
      default: return new Response(null, { status: 404 })
    }
  })
  const api = createPanelApi('admin', origin)
  const pinia = createPinia()
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), adminRoutes)
  const app = renderer.createApp(Admin)
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  async function openPalette() {
    root.findAll('button').find(({ props }) => props['aria-keyshortcuts'] === 'Meta+K Control+K')!.click()
    await nextTick()
    return root.findAll('dialog').find(({ props }) => props['aria-label'] === 'Command palette')!
  }
  async function search(dialog: TestNode, query: string) {
    const [input] = dialog.findAll('input')
    input.value = query
    input.dispatchEvent(new Event('input'))
    await nextTick()
  }
  const options = (dialog: TestNode) => dialog.findAll('button').filter(({ props }) => props.role === 'option')
  const disabled = await openPalette()
  await search(disabled, 'default zone template')
  await vi.waitFor(() => expect(disabled.content).toContain('No matching pages, settings, or actions.'))
  const dismiss = disabled.props.onCancel as (event: Event) => void
  dismiss(new Event('cancel', { cancelable: true }))
  await nextTick()

  dnsEnabled = true
  const enabled = await openPalette()
  await search(enabled, 'default zone template')
  await vi.waitFor(() => expect(options(enabled)[0]?.content).toContain('Default zone template'))
  await search(enabled, 'error logs')
  expect(options(enabled).map(({ content }) => content.trim())).toEqual(['Error logsready.example.test', 'Websites'])
  await search(enabled, 'error logs ready.example.test')
  expect(options(enabled)).toHaveLength(1)
  options(enabled)[0].click()
  await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/sites/1/error-logs'))
  await vi.waitFor(() => expect(root.content).toContain('Selected site log'))

  for (const [query, path, field, type] of [
    ['wordpress default version', '/settings/quick-apps', 'wordpress-default-version', 'text'],
    ['payment grace period', '/billing', 'payment-grace-period', 'number'],
  ]) {
    const dialog = await openPalette()
    await search(dialog, query)
    options(dialog)[0].click()
    await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe(`${path}#${field}`))
    await vi.waitFor(() => expect(root.findAll('input').find(({ props }) => props.id === field)?.props.type).toBe(type))
  }
})

test('Backups shows why database restore is unavailable alongside backup schedules', async () => {
  const reason = 'an enforced XFS project quota is unavailable on /var/lib/mariadb'
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const path = new URL((input as Request).url).pathname
    switch (path) {
      case '/api/admin/backups/schedules': return Response.json([])
      case '/api/admin/backups/target': return Response.json(null)
      case '/api/admin/backups/database-restore-status': return Response.json({ datadir: '/var/lib/mariadb', reason })
      default: throw new Error(`Unexpected request ${path}`)
    }
  })
  const app = renderer.createApp(BackupsView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.content).toContain(`Database restore is unavailable because ${reason}.`))
  expect(root.content).toContain('No hosting accounts are available.')
})

test('Servers lists nodes, shows a new token only until dismissed, and confirms removal', async () => {
  const id = `nd_${'a'.repeat(32)}`
  const server: AdminSchema['NodeView'] = {
    id, name: 'web-01', types: ['app', 'web'], network: 'private',
    address: '10.0.0.5', port: 7443, version: '1.2.3', status: 'online',
    last_seen_at: '2026-12-04T10:00:00Z',
  }
  const token = `LPN1.${'A'.repeat(43)}.${'B'.repeat(43)}`
  const command = 'curl -fsSL https://github.com/ludomtechnologies/Lpanel-OSS/releases/latest/download/install.sh -o install.sh && sudo bash install.sh --role node --panel-url https://panel.example.test'
  const writeText = vi.fn().mockResolvedValue(undefined)
  vi.stubGlobal('navigator', { clipboard: { writeText } })
  let registered = true
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/admin/me':
        return Response.json({ id: 1, role: 'admin' })
      case '/api/admin/license':
        return Response.json({ state: 'active' })
      case '/api/admin/accounts/disk-quota-summary':
        return Response.json({ over_quota_accounts: 0 })
      case '/api/auth/csrf':
        return Response.json({ csrf_token: 'admin-token' })
      case '/api/admin/nodes':
        return Response.json({
          items: registered ? [server] : [],
          documentation_url: 'https://github.com/ludomtechnologies/Lpanel-OSS/blob/main/docs/NODES.md',
        })
      case '/api/admin/nodes/tokens':
        expect(request.method).toBe('POST')
        expect(request.headers.get('X-CSRF-Token')).toBe('admin-token')
        expect(request.cache).toBe('no-store')
        return Response.json({ token, expires_at: '2026-12-04T11:00:00Z', install_command: command })
      case `/api/admin/nodes/${id}`:
        expect(request.method).toBe('DELETE')
        expect(request.headers.get('X-CSRF-Token')).toBe('admin-token')
        registered = false
        return new Response(null, { status: 204 })
      default:
        throw new Error(`Unexpected request ${request.url}`)
    }
  })
  const api = createPanelApi('admin', origin)
  const pinia = createPinia()
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), adminRoutes)
  await router.push('/servers')
  const app = renderer.createApp(Admin)
  app.provide(panelApiKey, api).use(pinia).use(router)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.content).toContain('web-01'))
  for (const value of ['Node.js app, PHP web', '10.0.0.5:7443', '1.2.3', 'Online', 'Last seen']) {
    expect(root.content).toContain(value)
  }
  expect(root.findAll('a').some(({ props }) => props.href === '/servers')).toBe(true)
  expect(root.findAll('a').some(({ props }) => String(props.href).endsWith('/docs/NODES.md'))).toBe(true)

  root.button('Add server').click()
  await vi.waitFor(() => expect(root.findAll('textarea').map((entry) => entry.value)).toEqual([command, token]))
  root.button('Copy command').click()
  root.button('Copy token').click()
  expect(writeText.mock.calls).toEqual([[command], [token]])
  root.button('Done').click()
  await vi.waitFor(() => expect(root.findAll('textarea')).toHaveLength(0))
  expect(fetchMock.mock.calls.filter(([input]) => (input as Request).url.endsWith('/nodes/tokens'))).toHaveLength(1)

  root.button('Remove').click()
  await nextTick()
  expect(root.content).toContain('Remove web-01?')
  root.button('Cancel').click()
  await nextTick()
  expect(registered).toBe(true)
  root.button('Remove').click()
  await nextTick()
  root.button('Remove server').click()
  await vi.waitFor(() => expect(root.content).toContain('No servers have joined yet.'))
  expect(registered).toBe(false)
})

test.each(['verify-email', 'reset-password', 'forgot-password'] as const)('admin /%s uses the auth API with CSRF', async (page) => {
  const token = 'a'.repeat(64)
  const password = 'a replacement password'
  const email = 'admin@example.test'
  const requesting = page === 'forgot-password'
  const resetting = page === 'reset-password'
  const path = requesting ? `/${page}` : `/${page}#token=${token}`
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(new Response(null, { status: requesting ? 202 : 204 }))
  const api = createPanelApi('admin', origin)
  const pinia = createPinia()
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), adminRoutes)
  const app = renderer.createApp(Admin)
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push(path)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  expect(fetchMock).not.toHaveBeenCalled()
  const [form] = root.findAll('form')
  const [input] = form.findAll('input')
  if (requesting || resetting) {
    input.value = requesting ? email : password
    input.dispatchEvent(new Event('input'))
  } else {
    expect(input).toBeUndefined()
  }
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  if (requesting) {
    await vi.waitFor(() => expect(root.content).toContain('If the address belongs to an administrator'))
  } else {
    await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/login'))
    expect(root.findAll('a').some(({ props }) => props.href === '/forgot-password')).toBe(true)
  }
  const [csrf, post] = fetchMock.mock.calls.map(([input]) => input as Request)
  expect(csrf.url).toBe(`${origin}/api/auth/csrf`)
  expect(post.url).toBe(`${origin}/api/auth/${page}`)
  expect(post.headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(post.cache).toBe('no-store')
  expect(await post.json()).toEqual(requesting ? { email } : resetting ? { token, password } : { token })
})

test('the admin reset screen ignores tokens in query parameters and rejects expired links', async () => {
  const token = 'a'.repeat(64)
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ detail: 'Invalid or expired email token.' }, { status: 400 }))
  const api = createPanelApi('admin', origin)
  const pinia = createPinia()
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), adminRoutes)
  await router.push(`/reset-password?token=${token}`)
  const app = renderer.createApp(Admin)
  app.provide(panelApiKey, api).use(pinia).use(router)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  expect(root.content).toContain('Open the link from your email to continue.')
  expect(root.findAll('form')).toHaveLength(0)
  expect(fetchMock).not.toHaveBeenCalled()
  await router.push(`/reset-password#token=${token}`)
  const [form] = root.findAll('form')
  const [input] = form.findAll('input')
  input.value = 'replacement password'
  input.dispatchEvent(new Event('input'))
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.content).toContain('This email link has expired or already been used.'))
  expect(root.findAll('a').some(({ props }) => props.href === '/forgot-password')).toBe(true)
})

test('admin settings guard stale saves and the license view follows the current license state', async () => {
  vi.useFakeTimers()
  const key = 'LPK-01234-56789-ABCDE-FGHJS'
  const masked = 'LPK-•••••-•••••-•••••-FGHJS'
  const portal = 'https://account.example.test/'
  const writeText = vi.fn().mockResolvedValue(undefined)
  vi.stubGlobal('navigator', { clipboard: { writeText } })
  const settings: AdminSchema['AdminSiteSettingsView'] = {
    brand_name: 'Example Hosting', brand_color: '#c63131', logo_url: null, signups_open: false, revision: 0,
    branding_configured: true, has_public_plan: false, smtp_sender: null,
    promo_text: null, hero_headline: 'Web hosting', hero_subheadline: 'Compare hosting plans.',
    featured_plan_slug: null, features: [], faq: [], contact_email: null, terms_url: null, privacy_url: null,
  }
  const license: AdminSchema['LicenseView'] = {
    state: 'grace', plan: 'yearly', expires_at: '2027-01-01T10:00:00Z',
    token_expires_at: '2026-12-08T10:00:00Z',
    checked_at: '2026-12-01T10:00:00Z', message: 'Using the current token.',
    masked_key: masked, account_url: portal,
  }
  let failLicensePoll = false
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/admin/me':
        return Response.json({ id: 1, role: 'admin' })
      case '/api/admin/settings': {
        if (request.method === 'PUT') {
          const update: AdminSchema['SiteSettingsInput'] = await request.clone().json()
          if (update.revision !== settings.revision) {
            return Response.json({ detail: 'Settings changed. Reload them and try again.' }, { status: 409 })
          }
          Object.assign(settings, update, { revision: settings.revision + 1 })
        }
        return Response.json(settings)
      }
      case '/api/admin/license':
        return failLicensePoll
          ? new Response(null, { status: 503 })
          : Response.json(license)
      case '/api/admin/plans':
        return Response.json([])
      case '/api/admin/accounts/disk-quota-summary':
        return Response.json({ over_quota_accounts: 2 })
      case '/api/admin/license/key':
        return Response.json({ key })
      case '/api/auth/csrf':
        return Response.json({ csrf_token: 'admin-token' })
      case '/api/v1/admin/license/replace': {
        expect(request.headers.get('X-CSRF-Token')).toBe('admin-token')
        const body: AdminSchema['LicenseReplacement'] = await request.json()
        expect(body.current_password).toBe('admin-secret')
        if (body.key === 'refused-key') {
          return Response.json({ code: 'unknown_key', message: 'The account portal does not recognize the license key.' }, { status: 404 })
        }
        expect(body.key).toBe('replacement-key')
        Object.assign(license, { state: 'active', masked_key: 'LPK-•••••-•••••-•••••-NEW01' })
        return Response.json(license)
      }
      case '/api/admin/license/check':
        Object.assign(license, { state: 'active', message: 'The license is active.' })
        return Response.json(license)
      default:
        throw new Error(`Unexpected request ${request.url}`)
    }
  })
  const api = createPanelApi('admin', origin)
  const pinia = createPinia()
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), adminRoutes)
  const app = renderer.createApp(Admin)
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/settings')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.content).toContain('License grace.'))
  await vi.waitFor(() => expect(root.content).toContain('2 accounts are over their disk quotas.'))
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  const [form] = root.findAll('form')
  expect(root.content).not.toContain('Unsaved changes')
  const confirm = vi.fn().mockReturnValue(false)
  vi.stubGlobal('confirm', confirm)
  const toggle = form.findAll('input').find((node) => node.props.role === 'switch')
  if (!toggle) throw new Error('Missing signup toggle')
  Object.assign(toggle, { checked: true })
  toggle.dispatchEvent(new Event('change'))
  const language = form.findAll('select').find((node) => node.props.id === 'default-language')
  if (!language) throw new Error('Missing default language picker')
  language.options.forEach((option) => { option.selected = option.value === 'en-GB' })
  language.dispatchEvent(new Event('change'))
  await nextTick()
  expect(root.content).toContain('Unsaved changes')
  await router.push('/settings/landing')
  expect(router.currentRoute.value.fullPath).toBe('/settings/general')
  expect(confirm).toHaveBeenCalledOnce()
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.content).toContain('Settings saved.'))
  const saves = () => fetchMock.mock.calls.map(([input]) => input as Request).filter((request) => request.method === 'PUT')
  const [save] = saves()
  expect(save?.headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await save?.json()).toEqual({ signups_open: true, default_locale: 'en-GB', revision: 0 })

  await router.push('/settings#landing-page')
  expect(router.currentRoute.value.fullPath).toBe('/settings/landing')
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  const [landingForm] = root.findAll('form')
  const promo = landingForm.findAll('input').find((node) => node.props.maxlength === '160')
  if (!promo) throw new Error('Missing promo input')
  promo.value = 'New hosting plans'
  promo.dispatchEvent(new Event('input'))
  await nextTick()
  const landingSubmit = landingForm.props.onSubmit as (event: Event) => void
  landingSubmit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(settings.promo_text).toBe('New hosting plans'))
  const landingSave = saves().at(-1)
  expect(landingSave?.headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await landingSave?.json()).toEqual({ promo_text: 'New hosting plans', revision: 1 })

  await router.push('/settings/general')
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  const [generalForm] = root.findAll('form')
  Object.assign(settings, { signups_open: false, revision: 3 })
  const logo = generalForm.findAll('input').find((node) => node.props.type === 'url')
  if (!logo) throw new Error('Missing logo input')
  logo.value = 'https://assets.example.test/logo.png'
  logo.dispatchEvent(new Event('input'))
  const generalSubmit = generalForm.props.onSubmit as (event: Event) => void
  generalSubmit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.content).toContain('Settings changed.'))
  const stale = fetchMock.mock.calls.map(([input]) => input as Request).filter((request) => request.method === 'PUT').at(-1)
  expect(await stale?.json()).toEqual({ logo_url: 'https://assets.example.test/logo.png', revision: 2 })
  expect(root.button('Save settings').props.disabled).toBe(true)
  expect(settings.signups_open).toBe(false)
  expect(settings.logo_url).toBeNull()
  root.button('Reload settings').click()
  await vi.waitFor(() => {
    const freshToggle = root.findAll('input').find((node) => node.props.role === 'switch')
    expect(freshToggle).toHaveProperty('checked', false)
    expect(root.findAll('fieldset')[0]?.props.disabled).toBe(false)
  })
  expect(root.content).not.toContain('Save settings')

  Object.assign(license, { state: 'restricted', message: 'The license needs attention.' })
  await router.push('/license')
  await vi.waitFor(() => expect(root.content).toContain('License restricted.'))
  expect(root.content).toContain(masked)
  expect(root.content).not.toContain(key)
  expect(root.content).toContain('yearly')
  expect(root.findAll('dt').map(({ content }) => content)).toContain('Subscription ends')
  expect(root.findAll('dt').map(({ content }) => content)).toContain('Offline cutoff (token expiry)')
  expect(root.content).toContain('Last check')
  expect(root.findAll('a').some((link) => link.props.href === portal)).toBe(true)

  failLicensePoll = true
  await vi.advanceTimersByTimeAsync(60_000)
  expect(root.content).toContain('License status refresh failed.')
  expect(root.content).toContain('License restricted.')
  expect(root.content).toContain(masked)
  failLicensePoll = false

  root.button('Copy key').click()
  await vi.waitFor(() => expect(writeText).toHaveBeenCalledWith(key))
  expect(root.content).not.toContain(key)
  const disclosure = fetchMock.mock.calls.map(([input]) => input as Request).find((request) => request.url.endsWith('/license/key'))
  expect(disclosure?.method).toBe('POST')
  expect(disclosure?.cache).toBe('no-store')
  expect(disclosure?.headers.get('X-CSRF-Token')).toBe('admin-token')

  root.button('Check now').click()
  await vi.waitFor(() => expect(root.content).toContain('The license is active.'))
  expect(root.findAll('aside').filter(node => node.content.includes('License grace.'))).toHaveLength(0)
  expect(root.content).not.toContain('License status refresh failed.')

  root.button('Replace key').click()
  await nextTick()
  const replaceForm = root.findAll('dialog')[0]?.findAll('form')[0]
  if (!replaceForm) throw new Error('Missing license replacement form')
  const [newKey, currentPassword] = replaceForm.findAll('input')
  expect([newKey.props.type, currentPassword.props.type]).toEqual(['password', 'password'])
  const replaceSubmit = replaceForm.props.onSubmit as (event: Event) => void
  for (const candidate of ['refused-key', 'replacement-key']) {
    newKey.value = candidate
    currentPassword.value = 'admin-secret'
    newKey.dispatchEvent(new Event('input'))
    currentPassword.dispatchEvent(new Event('input'))
    replaceSubmit(new Event('submit', { cancelable: true }))
    await vi.waitFor(() => expect(root.content).toContain(candidate === 'refused-key'
      ? 'The account portal does not recognize the license key.'
      : 'LPK-•••••-•••••-•••••-NEW01'))
    expect(root.content).not.toContain(candidate)
  }
  expect(root.findAll('dialog')).toHaveLength(0)
})

test('Email delivery confirms adoption, keeps the saved password, and reports the queue result', async () => {
  const relay: AdminSchema['RelayView'] = {
    host: 'smtp.example.test', port: 587, username: 'relay-user',
    password_set: true, enabled: true, unmanaged_relay_detected: true,
  }
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/auth/csrf': return Response.json({ csrf_token: 'admin-token' })
      case '/api/v1/admin/mail/relay':
        if (request.method === 'PUT') {
          expect(request.headers.get('X-CSRF-Token')).toBe('admin-token')
          expect(await request.json()).toMatchObject({ password: null, adopt_existing: true })
          relay.unmanaged_relay_detected = false
        }
        return Response.json(relay)
      case '/api/v1/admin/mail/relay/test':
        expect(await request.json()).toEqual({ to: 'owner@example.test' })
        return Response.json({ queue_id: '6F09760102', status: 'deferred', dsn: '4.7.0 SMTP authentication failed' })
      default: throw new Error(`Unexpected request ${request.url}`)
    }
  })
  const app = renderer.createApp(EmailDeliverySettings)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.content).toContain('Leave empty to keep'))
  expect(root.content).not.toContain('Save relay')
  const adopt = root.findAll('input').find((node) => node.props.type === 'checkbox')
  if (!adopt) throw new Error('Missing adoption confirmation')
  Object.assign(adopt, { checked: true })
  adopt.dispatchEvent(new Event('change'))
  await nextTick()
  expect(root.button('Save relay').props.disabled).toBe(false)
  const [save, test] = root.findAll('form')
  const saveRelay = save.props.onSubmit as (event: Event) => void
  saveRelay(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.content).not.toContain('Replace existing Postfix relay settings'))
  const recipient = test.findAll('input')[0]
  recipient.value = 'owner@example.test'
  recipient.dispatchEvent(new Event('input'))
  const sendTest = test.props.onSubmit as (event: Event) => void
  sendTest(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.content).toContain('Queue ID 6F09760102.'))
  expect(root.content).toContain('4.7.0 SMTP authentication failed')
})

const starter: AdminSchema['AdminPlanView'] = {
  id: 1, reseller_id: null, name: 'Starter', slug: 'starter', sort_order: 0, price_cents: 500, currency: 'USD',
  period: 'monthly', created_at: '2026-12-01T10:00:00Z', description: '', features: [],
  disk_mb: 1024, mail_quota_mb: null, bandwidth_gb: 10, inode_limit: null, dedicated_ips: 0, max_sites: 1, max_databases: 1,
  max_domain_attachments: 10, ssh_enabled: false,
  allow_remote_mysql: false, max_remote_mysql_sources: 5,
  max_db_user_connections: 20, max_cron_jobs: 5, is_public: true, laravel_limits: null, revision: 0,
}

test('the plan editor clears an account resource limit', async () => {
  const plan = { ...starter, resource_limits: { cpu_percent: 75 } }
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/admin/plans': return Response.json([plan])
      case '/api/auth/csrf': return Response.json({ csrf_token: 'admin-token' })
      case '/api/admin/plans/1': return Response.json({ ...plan, resource_limits: null })
      default: throw new Error('Unexpected request')
    }
  })
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: PlansView }] })
  await router.push('/')
  const app = renderer.createApp(PlansView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia()).use(router)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.button('Edit')).toBeDefined())
  root.button('Edit').click()
  await nextTick()
  const [form] = root.findAll('form')
  const cpu = form.findAll('label').find((node) => node.content.includes('CPU (%)'))!.findAll('input')[0]
  expect(Number(cpu.value)).toBe(75)
  cpu.value = ''
  cpu.dispatchEvent(new Event('input'))
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  const patch = () => fetchMock.mock.calls.map(([request]) => request as Request).find(({ method }) => method === 'PATCH')
  await vi.waitFor(() => expect(patch()).toBeDefined())
  expect(await patch()?.json()).toEqual({ revision: plan.revision, resource_limits: null })
})

test('admin accounts request fresh usage for the selected account', async () => {
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/admin/accounts':
        return Response.json([{ id: 12, username: 'alice', owner_user_id: 2, plan_id: 1, status: 'active' }])
      case '/api/admin/accounts/12/resource-usage':
        return Response.json({
          supported: true,
          groups: [{ label: 'Hosting account', cpu_usec: 2_000_000, memory_bytes: 4096, read_bytes: 0, write_bytes: null }],
        })
      default: throw new Error('Unexpected request')
    }
  })
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: DirectoryView }] })
  await router.push('/')
  const app = renderer.createApp(DirectoryView, { section: 'accounts' })
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia()).use(router)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.button('View usage')).toBeDefined())
  root.button('View usage').click()
  await vi.waitFor(() => expect(root.content).toContain('4 KiB'))
  expect(root.content).toContain('Hosting account')
  const request = fetchMock.mock.calls.at(-1)?.[0] as Request
  expect(request.url).toBe(`${origin}/api/admin/accounts/12/resource-usage`)
  expect(request.cache).toBe('no-store')
})

test.each([
  { conflict: false, hasRevision: true, id: 2 },
  { conflict: true, hasRevision: true, id: 2 },
  { conflict: false, hasRevision: false, id: 2 },
  { conflict: false, hasRevision: true, id: '9007199254740993' },
  { conflict: false, hasRevision: false, id: '9007199254740993' },
])('a plan reorder uses one CSRF-protected write (%o)', async ({ conflict, hasRevision, id }) => {
  const plus = { ...starter, id, name: 'Plus', slug: 'plus', sort_order: 1 }
  const saved = [{ ...plus, sort_order: 0 }, { ...starter, sort_order: 1 }]
  const revision = 'a'.repeat(64)
  const headers = hasRevision ? new Headers({ 'X-Plan-Order-Revision': revision }) : new Headers()
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json([starter, plus], { headers }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(conflict
      ? Response.json({ detail: 'The plan order changed.' }, { status: 409 })
      : hasRevision ? Response.json(saved, { headers }) : new Response(null, { status: 204 }))
    .mockResolvedValueOnce(Response.json(conflict ? [starter, plus] : saved, { headers }))
  const pinia = createPinia()
  const app = renderer.createApp(PlansView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(pinia)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  const down = () => root.findAll('button').find((node) => node.props['aria-label'] === 'Move Starter down')
  await vi.waitFor(() => expect(down()?.props.disabled).toBe(false))
  down()?.click()
  await nextTick()
  root.button('Save order').click()

  await vi.waitFor(() => {
    expect(down()?.props.disabled).toBe(!conflict)
    expect(root.content).not.toContain('Plan order has unsaved changes.')
  })
  expect(useToasts(pinia).message).toBe(conflict ? 'The plan order changed.' : 'Plan order saved.')
  const requests = fetchMock.mock.calls.map(([request]) => request as Request)
  expect(requests.map(({ method, url }) => [method, new URL(url).pathname])).toEqual([
    ['GET', '/api/admin/plans'],
    ['GET', '/api/auth/csrf'], ['PUT', hasRevision ? '/api/admin/plans/order' : '/api/admin/plans/reorder'],
    ...(conflict || !hasRevision ? [['GET', '/api/admin/plans']] : []),
  ])
  expect(requests[2].headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await requests[2].json()).toEqual(hasRevision ? { ids: [id, 1], revision } : { ids: [id, 1], expected_ids: [1, id] })
})

test('a stale reseller edit submits its original revision and requires reopening the form', async () => {
  const privileges = {
    can_manage_clients: true, can_manage_plans: true, max_clients: 10, max_plans: 5,
    disk_mb: 512, bandwidth_gb: 16, max_sites: 4, max_databases: 2,
  }
  const opened = {
    id: 2, name: 'Hosting Co', email: 'reseller@example.test', status: 'active',
    email_verified_at: baseline.checked_at, privileges, revision: 5,
  }
  const latest = {
    ...opened, revision: 6, status: 'disabled',
    privileges: { ...privileges, can_manage_clients: false, can_manage_plans: false },
  }
  const detail = 'This reseller changed. Reload before editing.'
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ items: [opened], next_before_id: null }))
    .mockResolvedValueOnce(Response.json({ php_versions: ['8.5', '8.6'] }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ detail }, { status: 409 }))
    .mockResolvedValueOnce(Response.json({ items: [latest], next_before_id: null }))
  const pinia = createPinia()
  const app = renderer.createApp(ResellersView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(pinia)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.content).toContain('Hosting Co'))
  root.button('Edit').click()
  await nextTick()
  const [form] = root.findAll('form')
  const [name] = form.findAll('input')
  name.value = 'Stale rename'
  name.dispatchEvent(new Event('input'))
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))

  await vi.waitFor(() => expect(useToasts(pinia).message).toBe(detail))
  const writes = fetchMock.mock.calls.map(([request]) => request as Request).filter(({ method }) => method === 'PUT')
  expect(writes).toHaveLength(1)
  expect(writes[0].headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await writes[0].json()).toEqual({
    name: 'Stale rename', status: 'active', privileges, revision: 5,
  })
  root.button('Cancel').click()
  await nextTick()
  root.button('Edit').click()
  await nextTick()
  const [status] = root.findAll('select')
  expect(status.options[status.selectedIndex].value).toBe('disabled')
})

test('the Jobs view sends the exact next-page cursor and can return to the first page', async () => {
  const cursor = '9223372036854775804'
  const job = { id: cursor, kind: 'first.page', status: 'ok', created_at: baseline.checked_at, finished_at: null }
  const first = { items: [job], next_before_id: cursor }
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(first))
    .mockResolvedValueOnce(Response.json({ items: [{ ...job, id: '42', kind: 'next.page' }], next_before_id: null }))
    .mockResolvedValueOnce(Response.json(first))
  const router = createRouter({ history: createMemoryHistory(), routes: [
    { path: '/', component: DirectoryView },
    { path: '/jobs/:id', name: 'job', component: { template: '<div />' } },
  ] })
  await router.push('/')
  const app = renderer.createApp(DirectoryView, { section: 'jobs' })
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia()).use(router)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.content).toContain('first.page'))
  root.button('Next').click()
  await vi.waitFor(() => expect(root.content).toContain('next.page'))
  expect(root.button('Next').props.disabled).toBe(true)
  root.button('Previous').click()
  await vi.waitFor(() => expect(root.content).toContain('first.page'))
  expect(fetchMock.mock.calls.map(([input]) => (input as Request).url)).toEqual([
    `${origin}/api/admin/jobs`, `${origin}/api/admin/jobs?before_id=${cursor}`, `${origin}/api/admin/jobs`,
  ])
})

test.each(['description', 'limits', 'disable', 'remote MySQL'] as const)('a stale plan form sends only changed fields for %s and keeps the edit open on conflict', async (change) => {
  const limits = { memory_mb: 512, cpu_percent: 75, tasks_max: 20 }
  const opened = { ...starter, laravel_limits: limits, revision: 3 }
  const description = 'Updated plan description'
  const conflict = 'This plan changed. Cancel this edit and refresh the plan.'
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json([opened]))
    .mockResolvedValueOnce(Response.json({ php_versions: ['8.5', '8.6'] }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ detail: conflict }, { status: 409 }))
  const pinia = createPinia()
  const app = renderer.createApp(PlansView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(pinia)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.button('Edit').props.disabled).toBe(false))
  root.button('Edit').click()
  await nextTick()
  const [form] = root.findAll('form')
  if (change === 'description') {
    const [textarea] = form.findAll('textarea')
    textarea.value = description
    textarea.dispatchEvent(new Event('input'))
  } else if (change === 'disable') {
    const toggle = form.findAll('label').find((node) => node.content.includes('Allow new Laravel installations'))?.findAll('input')[0]
    if (!toggle) throw new Error('Missing Laravel toggle')
    const toggleLaravel = toggle.props.onChange as () => void
    toggleLaravel()
  } else if (change === 'remote MySQL') {
    const toggle = form.findAll('label').find((node) => node.content.includes('Allow remote MySQL access'))?.findAll('input')[0]
    if (!toggle) throw new Error('Missing remote MySQL toggle')
    Object.assign(toggle, { checked: true })
    toggle.dispatchEvent(new Event('change'))
    await nextTick()
    const limit = form.findAll('label').find((node) => node.content.includes('Remote MySQL source rules'))?.findAll('input')[0]
    if (!limit) throw new Error('Missing source limit')
    limit.value = '3'
    limit.dispatchEvent(new Event('input'))
  } else {
    const memory = form.findAll('label').find((node) => node.content.includes('Laravel memory'))?.findAll('input')[0]
    if (!memory) throw new Error('Missing Laravel memory field')
    memory.value = '768'
    memory.dispatchEvent(new Event('input'))
  }
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  const toast = useToasts(pinia)
  await vi.waitFor(() => expect(toast.message).toBe(conflict))
  const patch = fetchMock.mock.calls.map(([request]) => request as Request).find((request) => request.method === 'PATCH')
  expect(patch?.headers.get('X-CSRF-Token')).toBe('admin-token')
  const body = await patch?.json()
  if (change === 'description') {
    expect(body).toEqual({ description, revision: opened.revision })
  } else if (change === 'remote MySQL') {
    expect(body).toEqual({ allow_remote_mysql: true, max_remote_mysql_sources: 3, revision: opened.revision })
  } else {
    expect(body).toEqual({
      laravel_limits: change === 'disable' ? null : { ...limits, memory_mb: 768 },
      revision: opened.revision,
    })
  }
  expect(root.findAll('form')).toHaveLength(1)
})

test('database password reset uses only the one-time response and skips the cache', async () => {
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ password: 'generated-test-password' }))
  const api = createAdminApi(createPanelApi('admin', origin))

  const result = await api.resetDatabasePassword(42, new AbortController().signal)
  expect(result.password).toBe('generated-test-password')
  expect(fetchMock).toHaveBeenCalledTimes(2)
  const reset = fetchMock.mock.calls[1][0] as Request
  expect(reset.url).toBe(`${origin}/api/admin/databases/42/reset-password`)
  expect(reset.cache).toBe('no-store')
  expect(await reset.text()).toBe('')
})

test.each([
  ['approve', 'pending', 'Approve', 'Approve order', 202],
  ['reject', 'pending', 'Reject', 'Reject order', 204],
  ['approve', 'failed', 'Retry provisioning', 'Retry provisioning', 202],
] as const)('the Orders view submits %s of a %s order with the reviewed revision', async (decision, status, action, submitLabel, statusCode) => {
  const order: AdminSchema['OrderView'] = {
    id: 42, user_id: 3, plan_id: 7, primary_domain: 'customer.example.test',
    status, revision: 3, admin_note: ' Reviewed ',
    retry_mode: status === 'failed' ? 'resume' : null,
    provision_error: status === 'failed' ? 'Primary site creation failed.' : null,
    confirmed_at: '2026-12-01T11:00:00Z', created_at: '2026-12-01T10:00:00Z',
    plan_snapshot: {
      id: 7, slug: 'starter', name: 'Starter', price_cents: 0, currency: 'USD', period: 'monthly',
      disk_mb: 500, bandwidth_gb: 4, max_sites: 1, max_databases: 0,
    },
  }
  const approving = decision === 'approve'
  const nextOrder = { ...order, status: approving ? 'approved' : 'rejected', revision: 4 }
  const decisionResponse = approving
    ? Response.json({ job_id: '9223372036854775807' }, { status: statusCode })
    : new Response(null, { status: statusCode })
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ items: [order], next_cursor: null }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(decisionResponse)
    .mockResolvedValueOnce(Response.json({ items: [nextOrder], next_cursor: null }))

  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: OrdersView },
      { path: '/jobs/:id', name: 'job', component: { template: '<div />' } },
    ],
  })
  await router.push('/')
  const app = renderer.createApp(OrdersView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia()).use(router)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.button(action).props.disabled).toBe(false))
  if (order.provision_error) expect(root.content).toContain(order.provision_error)
  root.button(action).click()
  await nextTick()
  const [form] = root.findAll('form')
  expect(form.content).toContain('Starter (Plan ID 7)')
  expect(form.button(submitLabel).props.disabled).toBe(false)
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))

  await vi.waitFor(() => expect(root.content).toContain(nextOrder.status))
  const requests = fetchMock.mock.calls.map(([request]) => request as Request)
  expect(requests.map(({ method, url }) => [method, new URL(url).pathname])).toEqual([
    ['GET', '/api/admin/orders'], ['GET', '/api/auth/csrf'],
    ['POST', `/api/admin/orders/42/${decision}`], ['GET', '/api/admin/orders'],
  ])
  expect(requests[2].headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await requests[2].json()).toEqual({ admin_note: 'Reviewed', revision: order.revision })
  if (approving) {
    expect(root.findAll('a').some((link) => link.props.href === '/jobs/9223372036854775807')).toBe(true)
  }
})

const order: AdminSchema['OrderView'] = {
  id: 4, user_id: 2, plan_id: 1, revision: 1, primary_domain: 'first.example.test',
  status: 'pending', confirmed_at: null, admin_note: null, created_at: '2026-12-01T10:00:00Z',
  plan_snapshot: {
    id: 1, slug: 'starter', name: 'Starter', price_cents: 0, currency: 'USD', period: 'monthly',
    disk_mb: 500, bandwidth_gb: 4, max_sites: 1, max_databases: 0,
  },
}

test('the Orders view pages through orders by their last ID and can return to the first page', async () => {
  const firstPage = () => Response.json([order], { headers: { 'X-Next-Before-Id': '4' } })
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(firstPage())
    .mockResolvedValueOnce(Response.json([{ ...order, id: 3, primary_domain: 'older.example.test' }]))
    .mockResolvedValueOnce(firstPage())
  const app = renderer.createApp(OrdersView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.content).toContain(order.primary_domain))
  expect(root.button('Previous').props.disabled).toBe(true)
  root.button('Reject').click()
  await nextTick()
  expect(root.button('Next').props.disabled).toBe(true)
  root.button('Cancel').click()
  await nextTick()
  root.button('Next').click()
  await vi.waitFor(() => expect(root.content).toContain('older.example.test'))
  expect(root.content).not.toContain(order.primary_domain)
  expect(root.button('Next').props.disabled).toBe(true)
  root.button('Previous').click()
  await vi.waitFor(() => expect(root.content).toContain(order.primary_domain))
  expect(fetchMock.mock.calls.map(([input]) => (input as Request).url)).toEqual([
    `${origin}/api/admin/orders`, `${origin}/api/admin/orders?before_id=4`, `${origin}/api/admin/orders`,
  ])
})

test('a stale order decision refreshes the details and requires a new review', async () => {
  const latest = {
    ...order, revision: 2, plan_id: 3, primary_domain: 'owner.example.test', confirmed_at: order.created_at,
    plan_snapshot: { ...order.plan_snapshot, id: 3, slug: 'pro', name: 'Pro' },
  }
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ items: [order], next_cursor: null }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ detail: 'This order changed. Refresh and review it again.' }, { status: 409 }))
    .mockResolvedValueOnce(Response.json({ items: [latest], next_cursor: null }))

  const app = renderer.createApp(OrdersView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('first.example.test'))

  expect(root.button('Approve').props.disabled).toBe(true)
  root.button('Reject').click()
  await vi.waitFor(() => expect(root.content).toContain('Plan ID 1'))
  const [form] = root.findAll('form')
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))

  await vi.waitFor(() => expect(root.content).toContain('owner.example.test'))
  expect(root.content).toContain('Pro')
  expect(root.findAll('form')).toHaveLength(0)
  expect(root.button('Approve').props.disabled).toBe(false)
  expect(fetchMock).toHaveBeenCalledTimes(4)
  const decision = fetchMock.mock.calls[2][0] as Request
  expect(decision.url).toBe(`${origin}/api/admin/orders/4/reject`)
  expect(await decision.json()).toEqual({ revision: 1, admin_note: null })
})

test.each([
  { resumed: false, error: null },
  { resumed: true, error: null },
  { resumed: false, error: 'phpMyAdmin release signing fingerprint mismatch' },
])('Tools shows the phpMyAdmin job outcome (resumed: $resumed, error: $error)', async ({ resumed, error }) => {
  vi.useFakeTimers()
  const status: AdminSchema['PhpMyAdminStatus'] = {
    installed_version: '5.2.9', latest_version: '5.2.10', update_available: true,
    auto_update: true, checked_at: null, check_failed: false, pending_job_id: resumed ? '42' : null,
  }
  const job: AdminSchema['JobView'] = {
    id: 42, kind: 'tools.phpmyadmin.install', status: 'running', result: null, error: null,
    created_at: '2026-12-01T10:00:00Z', finished_at: null,
  }
  let firstJob = true
  let firstStatus = true
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    switch (new URL((input as Request).url).pathname) {
      case '/api/auth/csrf': return Response.json({ csrf_token: 'admin-token' })
      case '/api/admin/tools/phpmyadmin/update': return Response.json({ job_id: '42' }, { status: 202 })
      case '/api/admin/tools/php-versions': return Response.json(phpCatalog)
      case '/api/admin/tools/ssh': return Response.json({ available: true, enabled: false, recovery_pending: false, pending_job_id: null })
      case '/api/admin/jobs/42': {
        const result = firstJob ? job : { ...job, status: error ? 'failed' : 'ok', error }
        firstJob = false
        return Response.json(result)
      }
      case '/api/admin/tools/phpmyadmin': {
        const result = firstStatus ? status : {
          ...status, installed_version: error ? status.installed_version : '5.2.10',
          update_available: Boolean(error), pending_job_id: null,
        }
        firstStatus = false
        return Response.json(result)
      }
      default: throw new Error('Unexpected request')
    }
  })

  const root = await mountAdminTerminal(ToolsView, '/settings/phpmyadmin')
  await vi.advanceTimersByTimeAsync(0)
  if (!resumed) root.button('Update').click()
  await vi.advanceTimersByTimeAsync(0)
  expect(root.content).toContain('Running')
  expect(root.button('Updating…').props.disabled).toBe(true)

  await vi.advanceTimersByTimeAsync(1_000)
  expect(root.content).toContain(error ?? 'Completed')
  expect(root.findAll('dd')[0].content).toBe(error ? status.installed_version : '5.2.10')
  expect(root.findAll('progress')).toHaveLength(0)
  expect(root.button('Check now').props.disabled).toBe(false)
  const requests = fetchMock.mock.calls.map(([request]) => request as Request)
  const pollRequests = requests.filter((request) => request.url === `${origin}/api/admin/jobs/42`)
  expect(pollRequests.map((request) => request.method)).toEqual(['GET', 'GET'])
  expect(requests.filter((request) => request.method === 'POST')).toHaveLength(resumed ? 0 : 1)
})

test.each([false, true])('a failed order can be edited for retry with the reviewed revision (stale: %s)', async (stale) => {
  const failed: AdminSchema['OrderView'] = {
    ...order, status: 'failed', retry_mode: 'edit', confirmed_at: order.created_at,
  }
  const latest = stale ? { ...failed, revision: 2, primary_domain: 'updated.example.test' } : failed
  const conflict = stale ? 'This order changed. Refresh and review it again.' : 'Domain or alias is already in use.'
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ items: [failed], next_cursor: null }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ detail: conflict }, { status: 409 }))
    .mockResolvedValueOnce(Response.json({ items: [latest], next_cursor: null }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
    .mockResolvedValueOnce(Response.json({ items: [{ ...latest, status: 'rejected', retry_mode: null }], next_cursor: null }))
  const pinia = createPinia()
  const toast = useToasts(pinia)
  const app = renderer.createApp(OrdersView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(pinia)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => root.button('Edit and retry').click())
  await nextTick()
  const [edit] = root.findAll('form')
  const [domain] = edit.findAll('input')
  expect(domain.value).toBe(order.primary_domain)
  domain.value = 'corrected.example.test'
  domain.dispatchEvent(new Event('input'))
  const submitEdit = edit.props.onSubmit as (event: Event) => void
  submitEdit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(toast.message).toBe(conflict))
  const approval = fetchMock.mock.calls[2][0] as Request
  expect(approval.url).toBe(`${origin}/api/admin/orders/4/approve`)
  expect(await approval.json()).toEqual({ revision: 1, admin_note: null, primary_domain: 'corrected.example.test' })

  if (stale) {
    expect(root.findAll('form')).toHaveLength(0)
    expect(root.content).toContain(latest.primary_domain)
  } else {
    expect(root.findAll('form')).toHaveLength(1)
    expect(domain.value).toBe('corrected.example.test')
    root.button('Cancel').click()
  }
  root.button('Reject').click()
  await nextTick()
  const [reject] = root.findAll('form')
  expect(reject.content).toContain('Reject order for')
  expect(reject.findAll('input')).toHaveLength(0)
  const submit = reject.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(toast.message).toBe('Order rejected.'))
  const rejection = fetchMock.mock.calls[5][0] as Request
  expect(rejection.url).toBe(`${origin}/api/admin/orders/4/reject`)
  expect(await rejection.json()).toEqual({ revision: latest.revision, admin_note: null })
})

test('panel update progress matches the manual attempt across a restart', async () => {
  const attemptId = 'a'.repeat(32)
  const manualStatus = { ...committed, attempt_id: attemptId }
  const updates = vi.fn()
    .mockResolvedValueOnce({ current_version: baseline.current, status: updating, manual_status: null })
    .mockRejectedValueOnce(new Error('Panel is restarting'))
    .mockResolvedValueOnce({
      current_version: committed.current, status: committed, manual_status: { ...manualStatus, attempt_id: 'b'.repeat(32) },
    })
    .mockResolvedValue({ current_version: committed.current, status: committed, manual_status: manualStatus })
  const load = updateProgress(updates)
  const signal = new AbortController().signal
  await expect(load(attemptId, signal)).resolves.toMatchObject({ status: 'running', phase: 'activate' })
  await expect(load(attemptId, signal)).rejects.toThrow('Panel is restarting')
  await expect(load(attemptId, signal)).resolves.toMatchObject({ status: 'running' })
  await expect(load(attemptId, signal)).resolves.toMatchObject({ status: 'ok', reload: true })
})

test.each([
  ['rolled_back', 'Update rolled back to LUDOM PANEL 1.0.0.'],
  ['rollback_failed', 'Rollback failed. The restored release could not be verified.'],
  ['up_to_date', 'You are running the latest release.'],
] as const)('the Updates screen displays the %s result and stops watching', async (state, expected) => {
  const attemptId = 'a'.repeat(32)
  const status = { ...baseline, state, message: 'Restored release could not be verified.' }
  const result = { current_version: baseline.current, status, manual_status: { ...status, attempt_id: attemptId } }
  vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ current_version: baseline.current, status: baseline, manual_status: null }))
    .mockResolvedValueOnce(Response.json({ status: 'ok', version: baseline.current }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ started: true, attempt_id: attemptId }, { status: 202 }))
    .mockResolvedValueOnce(Response.json(result))
    .mockResolvedValueOnce(Response.json(result))

  const root = await mountAdminTerminal(UpdatesView, '/updates')
  await vi.waitFor(() => expect(root.button('Update now').props.disabled).toBe(false))

  root.button('Update now').click()
  await nextTick()
  root.findAll('dialog')[0].button('Confirm update').click()

  await vi.waitFor(() => expect(root.content).toContain(expected))
  expect(root.findAll('progress')).toHaveLength(0)
  expect(root.button('Check now').props.disabled).toBe(false)
})

test('the Updates screen unlocks a stale status after the updater stops', async () => {
  vi.useFakeTimers()
  const observed = { current_version: baseline.current, status: updating, manual_status: null, updater_running: true }
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(observed))
    .mockResolvedValueOnce(Response.json({ ...observed, updater_running: false }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ exit_code: 10 }))
    .mockResolvedValueOnce(Response.json({ ...observed, status: baseline, updater_running: false }))
  const root = await mountAdminTerminal(UpdatesView, '/updates')

  await vi.waitFor(() => expect(root.button('Check now').props.disabled).toBe(true))
  await vi.advanceTimersByTimeAsync(2_000)
  expect(root.content).toContain('The updater stopped before reporting a result.')
  expect(root.button('Check now').props.disabled).toBe(false)
  expect(root.button('Update now').props.disabled).toBe(true)
  root.button('Check now').click()
  await vi.waitFor(() => expect(root.button('Update now').props.disabled).toBe(false))
  expect((fetchMock.mock.calls[3][0] as Request).url).toBe(`${origin}/api/admin/updates/check`)
})

test('a stopped manual update without a result leaves Check now and Reconnect available', async () => {
  const attemptId = 'a'.repeat(32)
  const initial = { current_version: baseline.current, status: baseline, manual_status: null, updater_running: false }
  const interrupted = { ...initial, status: updating }
  vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(initial))
    .mockResolvedValueOnce(Response.json({ status: 'ok', version: baseline.current }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ started: true, attempt_id: attemptId }, { status: 202 }))
    .mockResolvedValueOnce(Response.json(interrupted))
    .mockResolvedValueOnce(Response.json(interrupted))
  const root = await mountAdminTerminal(UpdatesView, '/updates')

  await vi.waitFor(() => expect(root.button('Update now').props.disabled).toBe(false))
  root.button('Update now').click()
  await nextTick()
  root.findAll('dialog')[0].button('Confirm update').click()
  await vi.waitFor(() => expect(root.button('Reconnect').props.disabled).toBe(false))
  expect(root.content).toContain('The update result could not be confirmed yet.')
  expect(root.button('Check now').props.disabled).toBe(false)
})

test('update requests load, time out, and cancel without AbortSignal helpers', async () => {
  vi.useFakeTimers()
  vi.stubGlobal('AbortSignal', class {})
  const parent = new AbortController()
  const load = (signal: AbortSignal) => new Promise((_resolve, reject) => {
    signal.addEventListener('abort', () => reject(signal.reason), { once: true })
  })

  await expect(boundedRequest(parent.signal, async () => baseline)).resolves.toEqual(baseline)
  expect(vi.getTimerCount()).toBe(0)

  const timedOut = expect(boundedRequest(parent.signal, load)).rejects.toHaveProperty('name', 'AbortError')
  await vi.advanceTimersByTimeAsync(10_000)
  await timedOut
  expect(parent.signal.aborted).toBe(false)

  const cancelled = expect(boundedRequest(parent.signal, load)).rejects.toHaveProperty('name', 'AbortError')
  parent.abort()
  await cancelled
  await expect(boundedRequest(parent.signal, async (signal) => signal.aborted)).resolves.toBe(true)
  expect(vi.getTimerCount()).toBe(0)
})

test('admin can disable a quick app and set its default version', async () => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/admin/me': return Response.json({ id: 1, role: 'admin' })
      case '/api/admin/apps': return Response.json([
        { app: 'wordpress', enabled: true, default_version: '7.0' },
        { app: 'joomla', enabled: true, default_version: null },
        { app: 'laravel', enabled: true, default_version: '^12.0' },
      ])
      case '/api/admin/apps/wordpress':
        return Response.json({ app: 'wordpress', ...await request.clone().json() })
      case '/api/auth/csrf': return Response.json({ csrf_token: 'admin-token' })
      default: return Response.json({}, { status: 404 })
    }
  })
  const api = createPanelApi('admin', origin)
  const pinia = createPinia()
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), adminRoutes)
  const app = renderer.createApp(Admin)
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/settings#app-settings-title')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.content).toContain('Offer WordPress for new installs'))
  expect(root.content).not.toContain('Save quick app settings')
  const form = root.findAll('form').find((node) => node.content.includes('Offer WordPress for new installs'))
  if (!form) throw new Error('Missing WordPress settings form')
  const [toggle, version] = form.findAll('input')
  Object.assign(toggle, { checked: false })
  toggle.dispatchEvent(new Event('change'))
  version.value = '7.0.1'
  version.dispatchEvent(new Event('input'))
  await nextTick()
  expect(root.content).toContain('Save quick app settings')
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.content).toContain('Quick app settings saved.'))
  const put = fetchMock.mock.calls.map(([input]) => input as Request).find(({ method }) => method === 'PUT')
  expect(put?.headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await put?.json()).toEqual({ enabled: false, default_version: '7.0.1' })
})

const phpCatalog: AdminSchema['PhpVersionsView'] = {
  os: 'Ubuntu (resolute)', default_version: '8.5', third_party_enabled: true, pending_job_id: null,
  third_party_name: 'Ondřej Surý’s PHP PPA',
  versions: [
    { version: '8.3', installed: false, distribution: false, third_party: true },
    { version: '8.4', installed: true, distribution: false, third_party: true },
    { version: '8.5', installed: true, distribution: true, third_party: true },
  ],
}

const phpListFailure = 'Read APT source policy failed because command output exceeded 4 MiB.'
const phpDependencyFailure = 'PHP 8.3 needs libpcre2-8-0 >= 10.47, which APT could not install from the allowed sources.'

test('PHP versions offers the install action for an indexed package', async () => {
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(phpCatalog))
  const root = await mountAdminTerminal(PhpVersions, '/settings/php')

  await vi.waitFor(() => expect(root.content).toContain('Available'))
  expect(root.findAll('button').some(({ props }) => props['aria-label'] === 'Install PHP 8.3')).toBe(true)
})

test('PHP versions reports an empty PPA while keeping the installed version visible', async () => {
  const catalog = { ...phpCatalog, versions: [
    { version: '8.5', installed: true, distribution: true, third_party: false },
  ] }
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(catalog))
  const root = await mountAdminTerminal(PhpVersions, '/settings/php')

  await vi.waitFor(() => expect(root.content).toContain('The local APT indexes list no PHP-FPM packages'))
  expect(root.content).toContain('8.5')
  expect(root.content).toContain('Default')
})

test.each([
  { detail: phpListFailure, message: phpListFailure },
  { detail: undefined, message: 'Could not load PHP versions. Retry or check the LUDOM PANEL agent log for details.' },
])('PHP versions shows "$message" and retries the catalog', async ({ detail, message }) => {
  const path = '/api/admin/tools/php-versions'
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ code: 'command_failed', detail }, { status: 502 }))
    .mockResolvedValueOnce(Response.json(phpCatalog))
  const root = await mountAdminTerminal(PhpVersions, '/settings/php')

  await vi.waitFor(() => expect(root.content).toContain(message))
  root.button('Retry').click()
  await vi.waitFor(() => expect(root.content).toContain('Ubuntu (resolute)'))
  expect(root.content).not.toContain(message)
  expect(fetchMock.mock.calls.map(([input]) => new URL((input as Request).url).pathname)).toEqual([path, path])
})

test('PHP versions replaces a stalled catalog with Retry and ignores a late response', async () => {
  vi.useFakeTimers()
  let resolveFirst: (response: Response) => void = () => {}
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockImplementationOnce(() => new Promise(resolve => { resolveFirst = resolve }))
    .mockResolvedValueOnce(Response.json(phpCatalog))
  const root = await mountAdminTerminal(PhpVersions, '/settings/php')

  await vi.advanceTimersByTimeAsync(34_999)
  expect(root.content).toContain('Loading…')
  const first = fetchMock.mock.calls[0][0] as Request
  expect(first.signal.aborted).toBe(false)

  await vi.advanceTimersByTimeAsync(1)
  expect(first.signal.aborted).toBe(true)
  expect(root.content).not.toContain('Loading…')
  expect(root.content).toContain('The request timed out.')

  root.button('Retry').click()
  await vi.advanceTimersByTimeAsync(0)
  expect(root.content).toContain('Ubuntu (resolute)')
  expect(root.content).not.toContain('The request timed out.')

  resolveFirst(Response.json({ ...phpCatalog, os: 'Late catalog' }))
  await vi.advanceTimersByTimeAsync(0)
  expect(root.content).toContain('Ubuntu (resolute)')
  expect(root.content).not.toContain('Late catalog')
})

test.each([
  { button: 'Enable third-party repository', title: 'Enabling the PHP package repository', change: { action: 'enable_source' } },
  { button: 'Install', title: 'Installing PHP 8.3', change: { action: 'install', version: '8.3' } },
  { button: 'Set default', title: 'Setting default PHP 8.4', change: { action: 'set_default', version: '8.4' } },
  { button: 'Remove', title: 'Removing PHP 8.4', change: { action: 'remove', version: '8.4' } },
] as const)('PHP versions submits the $button action and shows its outcome in the terminal', async ({ button, title, change }) => {
  const catalog = { ...phpCatalog, third_party_enabled: button !== 'Enable third-party repository' }
  const failure = change.action === 'remove' ? 'PHP-FPM is in use by phpMyAdmin.'
    : change.action === 'install' ? phpDependencyFailure : null
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/auth/csrf': return Response.json({ csrf_token: 'admin-token' })
      case '/api/admin/tools/php-versions':
        return request.method === 'POST' ? Response.json({ job_id: '42' }, { status: 202 }) : Response.json(catalog)
      case '/api/admin/jobs/42':
        return Response.json({ id: 42, kind: 'php.manage', status: failure ? 'failed' : 'ok', error: failure })
      default: throw new Error('Unexpected request')
    }
  })
  const root = await mountAdminTerminal(PhpVersions, '/settings/php')

  await vi.waitFor(() => expect(root.content).toContain('Ubuntu (resolute)'))
  expect(root.content).toContain('Distribution')
  expect(root.content).toContain('Third-party repository')
  expect(root.findAll('button').some(({ props }) => props['aria-label'] === 'Remove PHP 8.5')).toBe(false)
  const actionButton = root.findAll('button').find((node) => node.content.trim() === button)
  expect(actionButton).toBeDefined()
  actionButton!.click()
  if (change.action === 'remove') {
    await nextTick()
    expect(root.content).toContain('Remove PHP 8.4')
    const [dialog] = root.findAll('dialog')
    dialog.button('Remove').click()
  }
  await vi.waitFor(() => {
    const terminal = root.findAll('dialog').find(({ props }) => props['aria-label'] === title)
    expect(terminal?.content).toContain(failure ?? 'Completed successfully')
  })
  if (change.action === 'install') {
    expect(root.findAll('p').find(({ props }) => props.role === 'alert')?.content).toContain(phpDependencyFailure)
  }
  const submitted = fetchMock.mock.calls.map(([input]) => input as Request).find(({ method }) => method === 'POST')
  expect(submitted?.headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await submitted?.json()).toEqual({ change })
})

test('the admin site editor offers installed versions and marks the server default', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/admin/system/info': return Response.json({ php_versions: ['8.3', '8.4', '8.5'], php_default: '8.4' })
      case '/api/admin/sites': return Response.json([
        { id: 1, account_id: 2, domain: 'example.test', php_version: '8.3', aliases: [], pointers: [], ssl_enabled: false },
      ])
      default: throw new Error('Unexpected request')
    }
  })
  const app = renderer.createApp(SitesView)
  const router = createRouter({ history: createMemoryHistory(), routes: [...adminRoutes] })
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia()).use(router)
  await router.push('/sites')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.button('Edit')).toBeDefined())
  expect(root.findAll('a').some(({ props }) => props.href === '/sites/1/error-logs')).toBe(true)
  root.button('Edit').click()
  await nextTick()
  expect(root.findAll('select')[0].options.map(({ content }) => content.trim())).toEqual(['8.3', '8.4 (default)', '8.5'])
})

test('Quick apps saves and removes a WordPress extension set', async () => {
  const settings = { app: 'wordpress', enabled: true, default_version: null }
  const writes: unknown[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/admin/apps': return Response.json([settings])
      case '/api/auth/csrf': return Response.json({ csrf_token: 'admin-token' })
      case '/api/admin/apps/wordpress': {
        expect(request.method).toBe('PUT')
        expect(request.headers.get('X-CSRF-Token')).toBe('admin-token')
        const body = await request.json()
        writes.push(body)
        return Response.json(writes.length === 1 ? { ...settings, ...body } : settings)
      }
      default: throw new Error(`Unexpected request ${request.url}`)
    }
  })
  const app = renderer.createApp(QuickAppSettings)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('Add extension set'))
  root.button('Add extension set').click()
  await nextTick()
  const fields = root.findAll('input').slice(2)
  for (const [index, value] of ['store', 'woocommerce, jetpack', 'storefront'].entries()) {
    fields[index].value = value
    fields[index].dispatchEvent(new Event('input'))
  }
  const submit = root.findAll('form')[0].props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(writes).toEqual([{
    enabled: true, default_version: null,
    wordpress_sets: [{ slug: 'store', plugins: ['woocommerce', 'jetpack'], theme: 'storefront' }],
  }]))
  root.button('Remove set').click()
  await nextTick()
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(writes[1]).toEqual({ enabled: true, default_version: null, wordpress_sets: [] }))
})

test('the admin site editor can clear parked domains and retain aliases', async () => {
  let site = { id: 1, account_id: 2, domain: 'example.test', php_version: '8.3', aliases: ['alias.test'], pointers: ['parked.test'], ssl_enabled: true }
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/auth/csrf': return Response.json({ csrf_token: 'admin-token' })
      case '/api/admin/system/info': return Response.json({ php_versions: ['8.3'], php_default: '8.3' })
      case '/api/admin/sites': return Response.json([site])
      case '/api/admin/sites/1/aliases':
        expect(request.method).toBe('PATCH')
        expect(request.headers.get('X-CSRF-Token')).toBe('admin-token')
        expect(await request.json()).toEqual({ aliases: ['alias.test'], pointers: [] })
        site = { ...site, pointers: [] }
        return Response.json(site)
      default: throw new Error('Unexpected request')
    }
  })
  const app = renderer.createApp(SitesView)
  const router = createRouter({ history: createMemoryHistory(), routes: [...adminRoutes] })
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia()).use(router)
  await router.push('/sites')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('parked.test'))
  root.button('Edit').click()
  await nextTick()
  const form = root.findAll('form')[0]
  const [aliases, pointers] = form.findAll('textarea')
  expect(aliases.value).toBe('alias.test')
  expect(pointers.value).toBe('parked.test')
  pointers.value = ''
  pointers.dispatchEvent(new Event('input'))
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit'))
  await vi.waitFor(() => expect(root.content).not.toContain('parked.test'))
  expect(root.content).toContain('alias.test')
  expect(fetchMock.mock.calls.filter(([request]) => (request as Request).method === 'PATCH')).toHaveLength(1)
})

test('PHP install asks about system libraries, supports cancel, and re-asks when the plan changes', async () => {
  const catalog = { ...phpCatalog, third_party_name: 'packages.sury.org' }
  const packageChange = {
    name: 'libpcre2-8-0', architecture: 'amd64',
    current_version: '10.46-1ubuntu0.1', new_version: '10.49-1+debsuryorg26.04.1+1',
  }
  const proposals = [
    { status: 'needs_confirmation', version: '8.3', digest: 'a'.repeat(64), packages: [packageChange] },
    { status: 'needs_confirmation', version: '8.3', digest: 'b'.repeat(64), packages: [packageChange] },
    {
      status: 'needs_confirmation', version: '8.3', digest: 'c'.repeat(64),
      packages: [{ ...packageChange, new_version: '10.49-2' }],
    },
    { applied: true },
  ]
  const submits: { body: unknown; csrf: string | null }[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'admin-token' })
    if (path === '/api/admin/tools/php-versions') {
      if (request.method === 'GET') return Response.json(catalog)
      submits.push({ body: await request.json(), csrf: request.headers.get('X-CSRF-Token') })
      return Response.json({ job_id: String(submits.length) }, { status: 202 })
    }
    const id = Number(path.split('/').at(-1))
    return Response.json({ id, kind: 'php.manage', status: 'ok', result: proposals[id - 1] })
  })
  const root = await mountAdminTerminal(PhpVersions, '/settings/php')
  const clickInstall = () => root.findAll('button').find(({ props }) => props['aria-label'] === 'Install PHP 8.3')!.click()
  const confirmation = () => root.findAll('dialog').find(({ props }) => props['aria-label'] === 'Install PHP 8.3')
  await vi.waitFor(() => expect(root.content).toContain('Active PHP repository · packages.sury.org'))
  clickInstall()
  await vi.waitFor(() => expect(confirmation()?.findAll('table')[0]?.content).toContain('libpcre2-8-0'))
  expect(confirmation()?.findAll('td').map(cell => [cell.content, cell.props.class])).toEqual([
    [packageChange.current_version, 'php-upgrade-version'],
    [packageChange.new_version, 'php-upgrade-version'],
  ])
  expect(confirmation()?.content).toContain('Other programs such as nginx use these packages.')
  confirmation()!.button('Cancel').click()
  await vi.waitFor(() => expect(confirmation()).toBeUndefined())
  expect(submits).toHaveLength(1)

  clickInstall()
  await vi.waitFor(() => expect(confirmation()).toBeDefined())
  confirmation()!.button('Upgrade and install').click()
  await vi.waitFor(() => expect(confirmation()?.findAll('td').map(cell => cell.content)).toEqual([
    packageChange.current_version, '10.49-2',
  ]))
  confirmation()!.button('Upgrade and install').click()
  const install = { action: 'install', version: '8.3' }
  await vi.waitFor(() => expect(submits).toEqual([
    { body: { change: install }, csrf: 'admin-token' },
    { body: { change: install }, csrf: 'admin-token' },
    { body: { change: { ...install, confirmation_digest: proposals[1].digest } }, csrf: 'admin-token' },
    { body: { change: { ...install, confirmation_digest: proposals[2].digest } }, csrf: 'admin-token' },
  ]))
  await vi.waitFor(() => expect(root.content).toContain('Completed successfully'))
})

test('administrator terminal displays live package commands, output and the trim count', async () => {
  let finished = false
  const fetched = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const req = input as Request
    switch (new URL(req.url).pathname) {
      case '/api/admin/tools/php-versions':
        return Response.json(req.method === 'POST' ? { job_id: '14' } : phpCatalog)
      case '/api/auth/csrf': return Response.json({ csrf_token: 'admin-token' })
      case '/api/admin/jobs/14':
        return Response.json({ id: 14, kind: 'php.manage', status: finished ? 'ok' : 'running', created_at: baseline.checked_at })
      case '/api/admin/jobs/14/output':
        return Response.json({ trimmed: 42, lines: [
          { kind: 'phase', text: 'Install PHP-FPM' },
          { kind: 'command', text: 'root@panel:~# apt-get install php8.3-fpm' },
          { kind: 'output', text: finished ? 'Setting up php8.3-fpm' : 'Unpacking php8.3-fpm' },
        ] })
      default: throw new Error('Unexpected request')
    }
  })
  const root = await mountAdminTerminal(PhpVersions, '/settings/php')
  const install = () => root.findAll('button').find(({ props }) => props['aria-label'] === 'Install PHP 8.3')
  await vi.waitFor(() => expect(install()).toBeDefined())
  install()!.click()
  await vi.waitFor(() => expect(root.content).toContain('Unpacking php8.3-fpm'))
  expect(root.content).toContain('root@panel:~# apt-get install php8.3-fpm')
  expect(root.content).toContain('42 older lines trimmed')
  root.button('Pause scrolling').click()
  await vi.waitFor(() => expect(root.button('Resume scrolling')).toBeDefined())
  finished = true
  await vi.waitFor(() => expect(root.content).toContain('Completed successfully'), { timeout: 3000 })
  expect(root.content).toContain('Setting up php8.3-fpm')
  expect(fetched.mock.calls.some(([request]) => (request as Request).url.endsWith('/api/admin/jobs/14/output'))).toBe(true)
})

test('the plan editor saves checked runtime versions and its selected default', async () => {
  const plan = { ...starter, php_allowed_versions: ['8.5', '8.6'], php_default_version: '8.6' }
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const req = input as Request
    switch (new URL(req.url).pathname) {
      case '/api/admin/plans': return Response.json([plan])
      case '/api/admin/system/info': return Response.json({ php_versions: ['8.3', '8.5', '8.6'] })
      case '/api/auth/csrf': return Response.json({ csrf_token: 'admin-token' })
      case `/api/admin/plans/${plan.id}`: return Response.json(plan)
      default: throw new Error('Unexpected request')
    }
  })
  const app = renderer.createApp(PlansView)
  app.provide(panelApiKey, createPanelApi('admin', origin)).use(createPinia())
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.button('Edit')).toBeDefined())
  root.button('Edit').click()
  const php = () => root.findAll('select').find(select => select.options.some(option => option.content === 'PHP 8.6'))
  await vi.waitFor(() => expect(php()).toBeDefined())
  const checkbox = root.findAll('label').find(label => label.content.includes('PHP 8.6') && label.findAll('input').length)!
  const toggle = checkbox.findAll('input')[0].props.onChange as () => void
  toggle()
  await nextTick()
  const select = root.findAll('select').find(item => item.options.some(option => option.content === 'PHP 8.5'))!
  select.options.find(option => option.content === 'PHP 8.5')!.selected = true
  select.dispatchEvent(new Event('change'))
  await nextTick()
  const form = root.findAll('form')[0]
  const submit = form.props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  const patch = () => fetchMock.mock.calls.map(([input]) => input as Request).find(({ method }) => method === 'PATCH')
  await vi.waitFor(() => expect(patch()).toBeDefined())
  const request = patch()
  expect(await request?.json()).toEqual({ revision: plan.revision, php_allowed_versions: ['8.5'], php_default_version: '8.5' })
})
