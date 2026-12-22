// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, beforeEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'
import { createMemoryHistory } from 'vue-router'

import Admin from '../src/admin/App.vue'
import AdminLogin from '../src/admin/LoginView.vue'
import { adminRoutes } from '../src/admin/routes'
import { adminTasks, rootDiskMetric } from '../src/admin/dashboard'
import Panel from '../src/panel/App.vue'
import ClientLogin from '../src/panel/LoginView.vue'
import { clientPanelRoutes } from '../src/panel/routes'
import { clientTasks } from '../src/panel/tasks'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { i18n, loadLocale } from '../src/shared/i18n'
import { createPanelRouter } from '../src/shared/router'
import { useSessionStore } from '../src/shared/session'
import { renderer, TestNode } from './renderer'

const plan = { id: 2, name: 'Starter', max_sites: 3, max_databases: 2, disk_mb: 1024, mail_quota_mb: 512, is_public: true }
const account = { id: 7, username: 'avery', plan_id: 2, status: 'active', site_count: 1, database_count: 0, plan }
const site = { id: 8, account_id: 7, domain: 'avery.example.test', php_version: '8.4', alias: [], aliases: [], pointers: [], pending_action: null, ssl_enabled: true }
const client = { id: 5, status: 'active', role: 'client', name: 'Avery', email: 'avery@example.test' }
const mailDomain = {
  site_id: 8, domain: site.domain, account_id: 7, authorized: true, state: 'applied', revision: 7,
  mailboxes: [{ local: 'support', quota_mb: 100, vacation: null, filters: [{ header: 'subject', comparison: 'contains', value: 'Test', action: { kind: 'keep' } }] }],
  forwarders: [], lists: [], catch_all: null,
}
const domainConnection = '/api/client/sites/8/domain-connection'
const metrics = { 'load.1m': 1, 'cpu.core.0': 25, 'cpu.core.1': 20, 'cpu.total': 22.5, 'memory.percent': 50,
  'memory.used': 1024 ** 3, 'memory.total': 2 * 1024 ** 3 }
const liveMetrics = { ...metrics, [rootDiskMetric]: 48.1, 'network.eth0.rx_bytes_per_s': 2_887_500,
  'network.eth0.tx_bytes_per_s': 1_275_000, 'disk.io.sda.read_bytes_per_s': 7_300_000, 'disk.io.sda.write_bytes_per_s': 1_800_000 }
const samplesPath = '/api/admin/monitoring/servers/panel/samples'
const firstSample = new Date(2026, 11, 15, 20, 14, 30).getTime() / 1000
const readings = {
  step: 15, start: firstSample - 885, end: firstSample + 5, sampled_at: firstSample,
  network: 'eth0', disk: 'sda', interfaces: ['eth0'], disks: ['sda'], cores: 2,
}

beforeEach(() => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
})

afterEach(() => {
  i18n.global.locale.value = 'en'
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

function getData(path: string) {
  const data: Record<string, unknown> = {
    '/api/auth/csrf': { csrf_token: 'same-origin-test' },
    '/api/admin/license': { state: 'active', message: 'Active' },
    '/api/admin/accounts/disk-quota-summary': { over_quota_accounts: 0 },
    '/api/admin/settings': { smtp_sender: null },
    '/api/admin/settings/relay': { enabled: false },
    '/api/v1/admin/mail/relay': { enabled: false },
    '/api/admin/system/dashboard-counts': { orders: 10, pending_orders: 2, failed_jobs: 3 },
    '/api/admin/updates': { status: { state: 'available', auto_update: true } },
    '/api/admin/clients': { items: [{ ...client, id: '9007199254740993' }] },
    '/api/admin/plans': [plan],
    '/api/admin/accounts': [account],
    '/api/admin/sites': [site],
    '/api/admin/databases': [],
    '/api/admin/mail': { domains: [mailDomain], enabled: true, host: 'mail.example.test' },
    '/api/admin/tools/ftp': { enabled: true, login_count: 7, login_limit: 10 },
    '/api/admin/tools/waf': { enabled: true },
    '/api/admin/guard/policy': { scheduled: false },
    '/api/admin/guard/accounts': { items: [{ id: '7' }] },
    '/api/admin/guard/accounts/7/findings': { items: [{ severity: 'high', status: 'detected' }] },
    '/api/admin/firewall': { policy: { enabled: false } },
    '/api/admin/backups/target': null,
    '/api/admin/backups/schedules': [],
    '/api/admin/system/info': { version: 'dev', disk: { available_bytes: 9, total_bytes: 100 }, health: { recovery_errors: [] } },
    '/api/admin/system/services': { services: [] },
    '/api/admin/audit-log': { items: [] },
    '/api/admin/nodes': { items: [] },
    '/api/admin/monitoring/servers': [{ key: 'panel', label: 'Panel server', live: true }],
    [samplesPath]: { ...readings, latest: metrics, buckets: [], interfaces: [], disks: [], network: null, disk: null },
    '/api/client/accounts': [account],
    '/api/client/sites': [site],
    '/api/client/sites/php-versions': { versions: ['8.4'], default_version: '8.4' },
    [domainConnection]: { address: '192.0.2.4', status: 'connected' },
    '/api/client/dns/zones': [],
    '/api/client/apps': [{ app: 'wordpress', default_version: '6.8' }],
    '/api/client/mail': { domains: [mailDomain], enabled: true, host: 'mail.example.test', submission: { starttls_port: 587, implicit_tls_port: 465 } },
    '/api/client/databases': [],
    '/api/client/backups': [{ id: '7', username: 'avery', backups: [{ status: 'ok', size_bytes: 3, id: 'aaa', job_id: '5', created_at: null, databases: [] }] }],
  }
  return Object.hasOwn(data, path) ? Response.json(data[path]) : new Response(null, { status: 404 })
}

async function mount(role: 'client' | 'admin', path: string, override?: (request: Request, path: string) => Response | undefined) {
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    requests.push(request)
    if (path === '/api/auth/me' || path === '/api/admin/me') return Response.json({ ...client, role })
    return override?.(request, path) ?? getData(path)
  })
  const pinia = createPinia()
  const api = createPanelApi(role, 'https://panel.example.test')
  const router = createPanelRouter(createMemoryHistory(), role === 'client' ? ClientLogin : AdminLogin, api,
    useSessionStore(pinia), role === 'client' ? clientPanelRoutes : adminRoutes)
  const app = renderer.createApp(role === 'client' ? Panel : Admin)
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push(path)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return { root, router, requests }
}

function input(node: TestNode, value: string) {
  node.value = value
  node.dispatchEvent(new Event('input'))
}

function labelledPlot(root: TestNode, label: string): TestNode | undefined {
  if (root.props['aria-label'] === label) return root
  for (const child of root.children) {
    const plot = labelledPlot(child, label)
    if (plot) return plot
  }
}

function submit(root: TestNode) {
  const form = root.findAll('form')[0]!
  const handler = form.props.onSubmit as (event: Event) => void
  handler(new Event('submit', { cancelable: true }))
}

test('each client home task opens the requested route in one click', async () => {
  const { root, router } = await mount('client', '/')
  const expected = ['/sites/new', '/sites/new?app=wordpress', '/mail/new', '/backups', '/files',
    '/databases#add-database', '/sites/connect-domain']
  expect(clientTasks).toHaveLength(expected.length)
  for (const [index, task] of clientTasks.entries()) {
    const card = root.findAll('a').find(({ content }) => content.startsWith(task.label) && content.includes(task.help))
    expect(card?.props.href).toBe(expected[index])
    const navigate = card!.props.onClick as (event: MouseEvent) => Promise<unknown>
    await navigate({ button: 0, preventDefault() {} } as MouseEvent)
    expect(router.currentRoute.value.fullPath).toBe(expected[index])
    await router.push('/')
    await nextTick()
  }
  await vi.waitFor(() => expect(root.content).toContain('5 of 5 complete'))
  root.button('Dismiss checklist').click()
  await nextTick()
  expect(root.content).not.toContain('5 of 5 complete')
}, 30_000)

test('website wizard validates the address, reviews defaults, and requests HTTPS after creating the website', async () => {
  const { root, requests } = await mount('client', '/sites/new', (request, path) => {
    if (request.method === 'POST' && path === '/api/client/sites') return Response.json({ ...site, ssl_enabled: false })
    if (request.method === 'POST' && path.endsWith('/ssl')) return Response.json({ job_id: '31' })
  })
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  const field = root.findAll('form')[0].findAll('input')[0]
  input(field, 'https://not-an-address')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('enter a website address'))
  input(field, 'Avery.Example.Test')
  submit(root)
  await nextTick()
  expect(root.content).toContain('Empty website')
  submit(root)
  await nextTick()
  expect(root.content).toContain('Request a free certificate')
  expect(root.content).toContain('avery.example.test')
  expect(requests.every(({ method }) => method === 'GET')).toBe(true)
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Website created at'))
  const writes = requests.filter(({ method }) => method === 'POST')
  expect(writes.map(({ url }) => new URL(url).pathname)).toEqual(['/api/client/sites', '/api/client/sites/8/ssl'])
  expect(await writes[0].json()).toEqual({ account_id: 7, domain: 'avery.example.test' })
  expect(writes.every(({ headers }) => headers.get('X-CSRF-Token') === 'same-origin-test')).toBe(true)
})

test('email wizard checks for duplicates, preserves existing mailbox settings and shows a friendly conflict', async () => {
  let conflict = true
  const { root, requests } = await mount('client', '/mail/new', (request, path) => {
    if (request.method === 'PUT' && path === '/api/client/mail/8') {
      if (conflict) return Response.json({ detail: 'internal error text' }, { status: 409 })
      return Response.json(mailDomain)
    }
  })
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  input(root.findAll('form')[0].findAll('input')[0], 'support')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('already in use'))
  input(root.findAll('form')[0].findAll('input')[0], 'hello')
  submit(root)
  await nextTick()
  expect(root.content).toContain('hello@avery.example.test')
  input(root.findAll('form')[0].findAll('input')[0], 'tiny')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Use at least 12 characters'))
  root.button('Generate password').click()
  await nextTick()
  expect(root.content).toContain('Password strength · Strong')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('This changed while you were working'))
  expect(root.content).not.toContain('internal error text')
  conflict = false
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Copy settings to send'))
  expect(root.content).toContain('port 993, SSL/TLS')
  expect(root.content).toContain('port 995, SSL/TLS')
  expect(root.content).toContain('mail.example.test, port 587, STARTTLS')
  expect(root.content).toContain('mail.example.test, port 465, SSL/TLS')
  const write = requests.filter(({ method }) => method === 'PUT').at(-1)!
  const body = await write.json()
  expect(body.revision).toBe(7)
  expect(body.mailboxes[0]).toEqual(mailDomain.mailboxes[0])
  expect(body.mailboxes[1]).toMatchObject({ local: 'hello', quota_mb: 100 })
  expect(root.content).not.toContain(body.mailboxes[1].password)
})

test('Filipino inbox setup reports that a failed inbox could not be verified', async () => {
  await loadLocale('fil')
  i18n.global.locale.value = 'fil'
  let created = false
  const { root } = await mount('client', '/mail/new', (request, path) => {
    if (request.method === 'PUT' && path === '/api/client/mail/8') {
      created = true
      return Response.json(mailDomain, { status: 202 })
    }
    if (created && path === '/api/client/mail') {
      return Response.json({ enabled: true, host: 'mail.example.test', domains: [{ ...mailDomain, state: 'failed' }] })
    }
  })
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  input(root.findAll('form')[0].findAll('input')[0], 'hello')
  submit(root)
  await nextTick()
  input(root.findAll('form')[0].findAll('input')[0], 'example-test-password')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Hindi namin nakumpirmang handa na ang inbox. Buksan ang Email para suriin ang domain.'))
})

test('Filipino domain setup reports that a failed connection could not be verified', async () => {
  await loadLocale('fil')
  i18n.global.locale.value = 'fil'
  const { root } = await mount('client', '/sites/connect-domain', (_request, path) => {
    if (path === domainConnection) return Response.json({ address: '192.0.2.4', status: 'unavailable' })
  })
  await vi.waitFor(() => expect(root.content).toContain('192.0.2.4'))
  await vi.waitFor(() => expect(root.content).toContain('Hindi namin nakumpirma ang koneksyon. Suriin ang mga DNS record at subukang muli.'))
})

test('domain help shows the assigned record and refreshes the actual connection status', async () => {
  let connected = false
  const { root } = await mount('client', '/sites/connect-domain', (_request, path) => {
    if (path === domainConnection) return Response.json({ address: '192.0.2.4', status: connected ? 'connected' : 'waiting' })
  })
  await vi.waitFor(() => expect(root.content).toContain('Still waiting'))
  expect(root.content).toContain('192.0.2.4')
  connected = true
  root.button('Check again').click()
  await vi.waitFor(() => expect(root.content).toContain('Connected. Your website address points here.'))
})

test('admin dashboard shows attention from live data and the actions go to the right page', async () => {
  const { root, router } = await mount('admin', '/', (_request, path) => {
    if (path === '/api/admin/runtime') return Response.json({
      node_enabled: true, python_enabled: false, redis_enabled: false,
      inventory: { runtimes: [], redis_available: false, node_lts: [22, 24, 26] },
    })
  })
  await vi.waitFor(() => expect(root.content).toContain('Disk 91% full'))
  await vi.waitFor(() => expect(root.content).toContain('Guard found 1 threat to review'))
  expect(root.content).toContain('Normal · 50.0%')
  expect(root.content).toContain('No samples yet for this period')
  expect(root.content).toContain('2 orders waiting for review')
  expect(root.content).toContain('3 tasks failed')
  expect(root.content).not.toContain('latest page')
  const dashboard = root.findAll('main')[0].children.find(({ tag }) => tag === 'div')!.children
    .find(({ tag, props }) => tag === 'section' && String(props.class).includes('owner-dashboard'))!
  expect(dashboard.children.filter(({ tag }) => ['section', 'div'].includes(tag)).map(({ props }) =>
    props['aria-label'] ?? props['aria-labelledby'],
  )).toEqual([
    'Hosting overview', 'Operational status', 'System information and resource history',
    undefined, 'admin-actions', 'Service status and recent activity',
  ])
  const columns = dashboard.children.find(({ props }) => props['aria-label'] === 'System information and resource history')!.children
    .filter(({ tag }) => tag !== '#comment')
  expect(columns[0].findAll('section').map(({ props }) => props['aria-labelledby'])).toEqual(['dashboard-attention', 'dashboard-system'])
  expect(columns[1].props['aria-labelledby']).toBe('dashboard-history')
  const bottom = dashboard.children.find(({ props }) => props['aria-label'] === 'Service status and recent activity')!
  expect(bottom.findAll('section').map(({ props }) => props['aria-labelledby'])).toEqual(['dashboard-services', 'dashboard-recent'])
  const tiles = dashboard.children.filter(({ props }) => ['Hosting overview', 'Operational status'].includes(String(props['aria-label'])))
    .flatMap(({ children }) => children.filter(({ tag }) => tag === 'article'))
  expect(tiles.map((tile) => tile.findAll('a')[0].content)).toEqual([
    'Users', 'Accounts', 'Sites', 'Databases', 'FTP accounts', 'Mailboxes', 'Orders', 'License',
    'Services', 'LUDOM PANEL Guard', 'Firewall', 'Backups', 'Updates',
  ])
  expect(tiles[4].content).toContain('Medium')
  expect(tiles[9].content).toContain('Critical')
  expect(tiles[0].content).toContain('Very good')
  const chartLabels = dashboard.children.flatMap((child) => child.children).find(({ props }) => props['aria-labelledby'] === 'dashboard-history')!
    .children.flatMap((child) => child.findAll('h3')).map(({ content }) => content)
  expect(chartLabels).toEqual(['CPU', 'Memory', 'Traffic', 'Disk I/O'])
  for (const [action, destination] of [
    ['Set up backups', '/backups#remote-backup-destination'], ['Turn on firewall', '/firewall'], ['Review orders', '/orders'],
    ['Install update', '/updates#install-update'], ['View findings', '/guard?account=7'], ['See disk usage', '/disk-usage'],
    ['Set up email', '/settings/email'], ['Review tasks', '/jobs'], ['Manage app runtimes', '/settings/app-runtimes'],
  ]) {
    await vi.waitFor(() => expect(root.findAll('a').find(({ content }) => content === action)?.props.href).toBe(destination))
  }
  expect(root.content).toContain('2 of 8 complete')
  expect(root.findAll('a').find(({ content }) => content === 'Set up app runtimes')?.props.href).toBe('/settings/app-runtimes')
  for (const task of adminTasks) {
    const card = root.findAll('a').find(({ content }) => content.startsWith(task.label) && content.includes(task.help))
    expect(card?.props.href).toBe(router.resolve(task.to).fullPath)
  }
})

test('the all-clear dashboard plots current host samples and reads every series with a pointer or keyboard', async () => {
  const { root, requests } = await mount('admin', '/', (_request, path) => {
    const clear: Record<string, unknown> = {
      '/api/admin/system/dashboard-counts': { orders: 10, pending_orders: 0, failed_jobs: 0 },
      '/api/admin/updates': { status: { state: 'up_to_date', auto_update: true } },
      '/api/admin/backups/target': { type: 'sftp' },
      '/api/admin/firewall': { policy: { enabled: true } },
      '/api/admin/guard/accounts/7/findings': { items: [] },
      '/api/admin/settings': { smtp_sender: 'panel@example.test' },
      [samplesPath]: { ...readings, latest: liveMetrics, buckets: [
        { at: firstSample - 15, values: { ...liveMetrics, 'network.eth0.rx_bytes_per_s': 2_000_000 } },
        { at: firstSample, values: liveMetrics },
      ] },
    }
    if (Object.hasOwn(clear, path)) return Response.json(clear[path])
  })
  await vi.waitFor(() => expect(root.content).toContain('Everything is running smoothly.'))
  expect(root.content).toContain('No alerts')
  expect(root.content).not.toContain('Disk 91% full')
  expect(root.content).toContain('updated 5 s ago')
  expect(root.content).toContain('48.1%Root filesystem used')
  expect(root.content).toContain('chart shows disk I/O')
  expect(root.findAll('svg').filter(({ props }) => String(props['aria-label']).endsWith('over the last 15 minutes'))
    .flatMap((svg) => svg.findAll('polyline'))).toHaveLength(4)
  expect(new URL(requests.find(({ url }) => new URL(url).pathname === samplesPath)!.url).searchParams.get('window')).toBe('live')
  const plot = labelledPlot(root, 'Traffic history, Mbit/s')!
  expect(plot.props.tabindex).toBe('0')
  Object.assign(plot, { getBoundingClientRect: () => ({ left: 0, width: 100 }) })
  const move = plot.props.onPointermove as (event: { clientX: number }) => void
  move({ clientX: 100 })
  await nextTick()
  expect(plot.content).toMatch(/20:14:30.*In 23[.,]1 Mbit\/s.*Out 10[.,]2 Mbit\/s/)
  const keydown = plot.props.onKeydown as (event: { key: string; preventDefault: () => void }) => void
  keydown({ key: 'ArrowLeft', preventDefault: () => undefined })
  await nextTick()
  expect(plot.content).toMatch(/20:14:15.*In 16 Mbit\/s.*Out 10[.,]2 Mbit\/s/)
  expect(root.findAll('span').find(({ props, content }) => props['aria-live'] === 'polite' && content.includes('20:14:15'))).toBeDefined()
  expect(root.content).toMatch(/Read · 7[.,]3 MB\/s.*Write · 1[.,]8 MB\/s/)
})

test('live updates append a bucket in place, pause while hidden, and report stale samples on return', async () => {
  const document = Object.assign(new EventTarget(), { hidden: false })
  vi.stubGlobal('document', document)
  vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] })
  vi.setSystemTime(readings.end * 1000)
  const { root, requests } = await mount('admin', '/', (request, path) => {
    if (path !== samplesPath) return
    const after = new URL(request.url).searchParams.get('after')
    const end = Date.now() / 1000
    const next = firstSample + 15
    const points = [
      { at: firstSample - 15, values: { ...liveMetrics, 'cpu.total': 20 } },
      { at: firstSample, values: liveMetrics },
      ...(end >= next ? [{ at: next, values: { ...liveMetrics, 'cpu.total': 24 } }] : []),
    ].filter(({ at }) => after === null || at >= Number(after))
    return Response.json({ ...readings, end, sampled_at: Math.min(next, Math.floor(end / 15) * 15), latest: liveMetrics, buckets: points })
  })
  const plot = () => labelledPlot(root, 'CPU history, %')
  const lines = () => plot()?.findAll('line').filter(({ props }) => String(props.class).includes('trend-line')) ?? []
  const polls = () => requests.map(({ url }) => new URL(url)).filter(({ pathname }) => pathname === samplesPath)
  await vi.waitFor(() => expect(lines()).toHaveLength(1))
  const original = plot()
  const oldLine = lines()[0]
  await vi.advanceTimersByTimeAsync(15_000)
  expect(polls()).toHaveLength(2)
  expect(polls()[1].searchParams.get('after')).toBe(String(firstSample))
  expect(plot()).toBe(original)
  expect(lines()).toHaveLength(2)
  expect(lines()[0]).toBe(oldLine)
  document.hidden = true
  document.dispatchEvent(new Event('visibilitychange'))
  await vi.advanceTimersByTimeAsync(61_000)
  expect(polls()).toHaveLength(2)
  document.hidden = false
  document.dispatchEvent(new Event('visibilitychange'))
  await vi.waitFor(() => expect(polls()).toHaveLength(3))
  expect(root.content).toContain('Stale readings')
  expect(plot()).toBe(original)
})

test('admin customer wizard uses defaults and retries the website without recreating the hosting account', async () => {
  let conflict = true
  const { root, requests } = await mount('admin', '/customers/new', (request, path) => {
    if (request.method === 'POST' && path === '/api/admin/accounts') return Response.json(account)
    if (request.method === 'POST' && path === '/api/admin/sites') return conflict
      ? Response.json({ detail: 'sensitive detail' }, { status: 409 }) : Response.json({ ...site, domain: 'studio.example.test' })
    if (request.method === 'POST' && path.endsWith('/ssl')) return Response.json({ id: 2 })
  })
  await vi.waitFor(() => expect(root.content).toContain('Avery · avery@example.test'))
  submit(root)
  await nextTick()
  input(root.findAll('form')[0].findAll('input')[0], 'bad')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('enter a website address'))
  input(root.findAll('form')[0].findAll('input')[0], 'studio.example.test')
  submit(root)
  await nextTick()
  expect(root.content).toContain('webavery')
  expect(root.content).toContain('Request a free certificate')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('This website address may already be used.'))
  expect(root.content).not.toContain('sensitive detail')
  conflict = false
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('studio.example.test was created'))
  const writes = requests.filter(({ method }) => method === 'POST')
  expect(writes.map(({ url }) => new URL(url).pathname)).toEqual(['/api/admin/accounts', '/api/admin/sites', '/api/admin/sites', '/api/admin/sites/8/ssl'])
  expect(await writes[0].json()).toEqual({ owner_user_id: '9007199254740993', plan_id: 2, username: 'webavery' })
  expect(await writes[2].json()).toEqual({ account_id: 7, domain: 'studio.example.test' })
})

test('WordPress wizard preselects an existing site and uses the catalog version and signed-in email', async () => {
  const path = '/api/client/sites/8/appinstall'
  const { root, requests } = await mount('client', '/sites/new?app=wordpress', (request, endpoint) => {
    if (endpoint === path && request.method === 'POST') return Response.json({ job_id: '91', password: 'mock-admin-password' })
    if (endpoint === '/api/client/jobs/91') return Response.json({ id: '91', status: 'ok', kind: 'appinstall.run', result: {} })
  })
  await vi.waitFor(() => expect(root.content).toContain('On an existing website'))
  submit(root)
  await nextTick()
  const app = root.findAll('form')[0].findAll('select')[0]
  expect(app.options[app.selectedIndex]?.props.value).toBe('wordpress')
  expect(root.findAll('form')[0].findAll('input')[0].value).toBe('avery@example.test')
  submit(root)
  await nextTick()
  expect(root.content).toContain('avery.example.test')
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Save your website administrator password'))
  const writes = requests.filter(({ method }) => method === 'POST')
  expect(writes.map(({ url }) => new URL(url).pathname)).toEqual([path])
  expect(await writes[0].json()).toEqual({ app: 'wordpress', version: '6.8', path: '/', admin_user: 'admin', admin_email: 'avery@example.test' })
})

test('website wizard explains an unapproved address and makes no certificate or app request', async () => {
  const { root, requests } = await mount('client', '/sites/new', (request) => {
    if (request.method === 'POST') return Response.json({ detail: 'internal policy detail' }, { status: 403 })
  })
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  input(root.findAll('form')[0].findAll('input')[0], 'shop.example.test')
  submit(root)
  await nextTick()
  submit(root)
  await nextTick()
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Ask your hosting provider to approve this website address'))
  expect(root.findAll('dialog')[0].content).toContain('Website creation failed')
  expect(root.findAll('dialog')[0].button('Try again')).toBeDefined()
  expect(root.content).not.toContain('internal policy detail')
  expect(requests.filter(({ method }) => method === 'POST')).toHaveLength(1)
})

test('website creation never sends a follow-up write to a rounded site ID', async () => {
  const { root, requests } = await mount('client', '/sites/new', (request, path) => {
    if (request.method === 'POST' && path === '/api/client/sites') return Response.json({ ...site, id: 9007199254740992 })
  })
  await vi.waitFor(() => expect(root.findAll('form')).toHaveLength(1))
  input(root.findAll('form')[0].findAll('input')[0], 'shop.example.test')
  submit(root)
  await nextTick()
  submit(root)
  await nextTick()
  submit(root)
  await vi.waitFor(() => expect(root.content).toContain('Open Websites to review the new address'))
  expect(root.findAll('dialog')[0].content).toContain('Your website is ready')
  expect(requests.filter(({ method }) => method === 'POST').map(({ url }) => new URL(url).pathname)).toEqual(['/api/client/sites'])
})
