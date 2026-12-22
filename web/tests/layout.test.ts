// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, beforeEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'
import { createMemoryHistory } from 'vue-router'

import AdminLogin from '../src/admin/LoginView.vue'
import { actions as adminActions, groups as adminGroups } from '../src/admin/navigation'
import { adminRoutes, adminSections } from '../src/admin/routes'
import { legacySettingsAnchors, settingsSections } from '../src/admin/settings-sections'
import Panel from '../src/panel/App.vue'
import ClientLogin from '../src/panel/LoginView.vue'
import { actions as clientActions, groups as clientGroups, resellerGroups } from '../src/panel/navigation'
import { clientPanelRoutes, clientRoutes } from '../src/panel/routes'
import { siteCommands } from '../src/panel/site-settings'
import { siteRoute, siteTabGroups, siteTabs } from '../src/panel/site-tabs'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { panelCommands, searchCommands } from '../src/shared/command-search'
import ConfirmDialog from '../src/shared/components/ConfirmDialog.vue'
import { i18n } from '../src/shared/i18n'
import { createPanelRouter } from '../src/shared/router'
import { useSessionStore } from '../src/shared/session'
import { renderer, TestNode } from './renderer'

beforeEach(() => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test('the command index covers static panel routes and settings sections for each role', () => {
  const admin = createPanelRouter(createMemoryHistory(), AdminLogin, createPanelApi('admin', 'https://admin.example.test'),
    useSessionStore(createPinia()), adminRoutes)
  const adminItems = adminGroups.flatMap(({ items }) => items)
  expect(adminGroups.map(({ label }) => label)).toEqual(['Overview', 'Customers', 'Hosting', 'Security', 'Server', 'System'])
  expect(new Set(adminItems.map(({ name }) => name)).size).toBe(adminItems.length)
  expect(adminItems.map(({ name }) => name)).toEqual(expect.arrayContaining(adminSections.map(({ name }) => name)))
  const client = createPanelRouter(createMemoryHistory(), ClientLogin, createPanelApi('client', 'https://panel.example.test'),
    useSessionStore(createPinia()), clientPanelRoutes)
  const resellerItems = resellerGroups.flatMap(({ items }) => items)
  const clientItems = clientGroups.flatMap(({ items }) => items)
  const adminIndex = panelCommands(admin, 'admin', adminItems, [], adminActions)
  const clientIndex = panelCommands(client, 'client', [...clientItems, ...resellerItems], [], clientActions, ['waf'])
  const resellerIndex = panelCommands(client, 'reseller', [...clientItems, ...resellerItems], [], clientActions)
  expect(new Set(adminIndex.filter(({ action, context }) => !action && !context).map(({ to }) => admin.resolve(to).fullPath)))
    .toEqual(new Set([...adminSections.map(({ path }) => path), ...settingsSections.map(({ id }) => `/settings/${id}`),
      '/backups/cpanel-import', '/customers/new', '/sites/new']))
  expect(new Set(clientIndex.filter(({ action, context }) => !action && !context).map(({ to }) => client.resolve(to).fullPath)))
    .toEqual(new Set([...clientRoutes.map(({ path }) => path), '/sites/uptime', '/sites/new', '/sites/connect-domain',
      '/mail/new', '/help/domain', '/help/email']))
  expect(resellerIndex.map(({ to }) => client.resolve(to).fullPath)).toEqual(['/reseller/clients', '/reseller/plans'])

  const search = (query: string, index = adminIndex, router = admin) => searchCommands(index, query).map(({ to }) => router.resolve(to).fullPath)
  expect(search('php')).toContain('/settings/php')
  expect(search('dns')).toContain('/dns')
  expect(search('2fa')).toContain('/two-factor')
  expect(search('smtp relay host')[0]).toBe('/settings/email#smtp-relay-host')
  expect(search('tax rate')[0]).toBe('/billing#billing-tax-rate')
  expect(search('2fa require admins')).toContain('/two-factor#require-admin-2fa')
  expect(search('ssl', clientIndex, client)).toContain('/ssl')
  expect(search('2fa', clientIndex, client)).toContain('/two-factor')
  expect(search('telegram', clientIndex, client)).toContain('/notifications#notification-telegram-chat')
  expect(search('panel defaults', clientIndex, client)).toEqual([])
  expect(search('require admins', clientIndex, client)).toEqual([])
  expect(search('2fa', resellerIndex, client)).toEqual([])
  expect(search('default zone template')).toEqual([])
  expect(search('default zone template', panelCommands(admin, 'admin', adminItems, [], adminActions, ['dns'])))
    .toEqual(['/dns#default-zone-template'])
  expect(search('wordpress default version')[0]).toBe('/settings/quick-apps#wordpress-default-version')
  expect(search('payment grace period')[0]).toBe('/billing#payment-grace-period')
})

test('the site index covers the tab registry and caps ranked site matches without losing the generic page', () => {
  const router = createPanelRouter(createMemoryHistory(), ClientLogin, createPanelApi('client', 'https://panel.example.test'),
    useSessionStore(createPinia()), clientPanelRoutes)
  const sites = Array.from({ length: 25 }, (_, index) => ({
    id: index + 1, domain: index === 24 ? 'example.test' : `site-${index}-example.test`, pending_action: null,
  }))
  const commands = sites.flatMap((site) => siteCommands(site))
  const index = panelCommands(router, 'client', [], commands, [], ['waf'])
  expect(index.filter(({ context }) => context === 'example.test').map(({ to }) => router.resolve(to).fullPath))
    .toEqual(expect.arrayContaining(siteTabs.map(({ id }) => router.resolve(siteRoute(25, id)).fullPath)))
  expect(searchCommands(index, 'error logs')).toHaveLength(21)
  expect(searchCommands(index, 'error logs').at(-1)?.label).toBe('Websites')
  const [exact] = searchCommands(index, 'error logs example.test')
  expect(router.resolve(exact.to).fullPath).toBe('/sites/25/error-logs')
  const [dns] = searchCommands(index, 'dns records example.test')
  expect(router.resolve(dns.to).fullPath).toBe('/sites/25/domains#dns-title')
  expect(panelCommands(router, 'reseller', [], commands, [], ['waf']).every(({ site }) => !site)).toBe(true)
})

test('settings bookmarks resolve to the same section with their query intact', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ role: 'admin' }))
  const api = createPanelApi('admin', 'https://admin.example.test')
  const router = createPanelRouter(createMemoryHistory(), AdminLogin, api, useSessionStore(createPinia()), adminRoutes)

  await router.push('/settings')
  expect(router.currentRoute.value.fullPath).toBe('/settings/general')
  await router.push('/tools')
  expect(router.currentRoute.value.fullPath).toBe('/settings/phpmyadmin')
  for (const [anchor, section] of Object.entries(legacySettingsAnchors)) {
    const oldPath = ['php', 'ftp', 'modsecurity', 'ssh', 'phpmyadmin'].includes(section) ? '/tools' : '/settings'
    await router.push(`${oldPath}?from=bookmark${anchor}`)
    expect(router.currentRoute.value.fullPath).toBe(`/settings/${section}?from=bookmark`)
  }
}, 15_000)

test('client site tabs are directly addressable, scope actions to the URL site, and recover from a failed load', async () => {
  const pinia = createPinia()
  const requests: string[] = []
  let sitesAvailable = false
  const site = { id: 2, account_id: 5, domain: 'selected.example.test', aliases: [], pointers: [], pending_action: null, ssl_enabled: false, php_version: '8.4' }
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    requests.push(`${request.method} ${path}`)
    if (path === '/api/auth/me') return Response.json({ id: 7, role: 'client' })
    if (path === '/api/client/accounts') return Response.json([{ id: 5, username: 'owner', status: 'active' }])
    if (path === '/api/client/sites') return sitesAvailable
      ? Response.json([{ ...site, id: 1, domain: 'other.example.test' }, site]) : Response.json({}, { status: 503 })
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'csrf' })
    if (request.method === 'POST' && path === '/api/client/sites/2/ssl') {
      expect(request.headers.get('X-CSRF-Token')).toBe('csrf')
      return Response.json({ job_id: '17' })
    }
    throw new Error(`Unexpected request ${request.method} ${path}`)
  })
  const api = createPanelApi('client', 'https://panel.example.test')
  const router = createPanelRouter(createMemoryHistory(), ClientLogin, api, useSessionStore(pinia), clientPanelRoutes)
  for (const tab of siteTabs) {
    const resolved = router.resolve(siteRoute(2, tab.id))
    expect(resolved.path).toBe(tab.id === 'overview' ? '/sites/2' : `/sites/2/${tab.id}`)
    expect(resolved.meta.nav).toBe('sites')
  }
  expect(router.resolve('/sites/uptime').name).toBe('site-uptime')

  const app = renderer.createApp(Panel)
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/sites/2/ssl')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  const search = async (query: string) => {
    if (!root.findAll('dialog').some(({ props }) => props['aria-label'] === 'Command palette')) {
      root.findAll('button').find(({ props }) => props['aria-keyshortcuts'] === 'Meta+K Control+K')!.click()
      await nextTick()
    }
    const dialog = root.findAll('dialog').find(({ props }) => props['aria-label'] === 'Command palette')!
    const [input] = dialog.findAll('input')
    input.value = query
    input.dispatchEvent(new Event('input'))
    await nextTick()
    return dialog.findAll('button').filter(({ props }) => props.role === 'option').map(({ content }) => content.trim())
  }
  await vi.waitFor(() => expect(root.content).toContain('Could not load this site.'))
  expect(await search('current site')).toEqual([])
  sitesAvailable = true
  root.button('Retry').click()
  await vi.waitFor(() => expect(root.content).toContain('selected.example.test'))
  await vi.waitFor(() => expect(root.content).toContain('Get free certificate'))
  expect(await search('php current site')).toContain('PHP and appsselected.example.test')
  expect(await search('selected.example.test error logs')).toContain('Error logsselected.example.test')
  expect(await search('other.example.test error logs current site')).toEqual([])
  const session = useSessionStore(pinia)
  const original = session.user!
  session.user = { ...original, id: 8 }
  expect(await search('current site')).toEqual([])
  session.user = original
  const palette = root.findAll('dialog').find(({ props }) => props['aria-label'] === 'Command palette')!
  const dismiss = palette.props.onCancel as (event: Event) => void
  dismiss(new Event('cancel', { cancelable: true }))
  expect(root.content).not.toContain('other.example.test')
  expect(root.findAll('select')).toHaveLength(0)
  const tabs = root.findAll('nav').find(({ props }) => props['aria-label'] === 'Sections for selected.example.test')
  expect(siteTabGroups.flatMap(({ tabs }) => [...tabs]).sort()).toEqual(siteTabs.map(({ id }) => id).sort())
  expect(tabs?.button('Domains & SSL').props['aria-expanded']).toBe(true)
  for (const label of ['Website', 'Stats', 'Domains & SSL']) {
    tabs?.button(label).click()
    await nextTick()
    const group = siteTabGroups.find((group) => group.label === label)!
    expect(tabs?.findAll('a').filter(({ props }) => props['data-site-tab']).map(({ props }) => props.href))
      .toEqual(group.tabs.map((id) => router.resolve(siteRoute(2, id)).href))
  }
  root.button('Get free certificate').click()
  await vi.waitFor(() => expect(requests).toContain('POST /api/client/sites/2/ssl'))
  expect(requests).not.toContain('POST /api/client/sites/1/ssl')

  await router.push('/sites/99')
  await vi.waitFor(() => expect(root.content).toContain('Site unavailable'))
  expect(root.findAll('a').some(({ content, props }) => content === 'View your sites' && props.href === '/sites')).toBe(true)
  expect(await search('current site')).toEqual([])
})

test('type-to-confirm rejects the wrong value and permits the exact value once', async () => {
  const confirm = vi.fn()
  const close = vi.fn()
  const app = renderer.createApp(ConfirmDialog, { title: 'Delete site', message: 'Remove example.test?', action: 'Delete', danger: true,
    verification: 'example.test', onConfirm: confirm, onClose: close }).use(i18n)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  const form = root.findAll('form')[0]!
  expect(form.content).toContain('Type example.test to confirm')
  const submit = form.props.onSubmit as (event: Event) => void
  const input = form.findAll('input')[0]!
  expect(root.button('Delete').props.disabled).toBe(true)
  input.value = 'EXAMPLE.TEST'
  input.dispatchEvent(new Event('input'))
  await nextTick()
  submit(new Event('submit', { cancelable: true }))
  expect(confirm).not.toHaveBeenCalled()
  input.value = 'example.test'
  input.dispatchEvent(new Event('input'))
  await nextTick()
  submit(new Event('submit', { cancelable: true }))
  expect(confirm).toHaveBeenCalledOnce()
  root.button('Cancel').click()
  expect(close).toHaveBeenCalledOnce()
})
