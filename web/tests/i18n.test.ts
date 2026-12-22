// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { ESLint } from 'eslint'
import { afterEach, beforeEach, describe, expect, onTestFinished, test, vi } from 'vitest'
import { effectScope, h, ref } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import { actions as adminActions, groups as adminGroups } from '../src/admin/navigation'
import { adminRoutes } from '../src/admin/routes'
import ClientLogin from '../src/panel/LoginView.vue'
import { restoreSummary } from '../src/panel/restore-flow'
import { CSRF_HEADER, createPanelApi, panelApiKey, type PanelUser } from '../src/shared/api/panel'
import { panelCommands } from '../src/shared/command-search'
import DnsRecords from '../src/shared/components/DnsRecords.vue'
import LanguagePicker from '../src/shared/components/LanguagePicker.vue'
import { formatDate, formatNumber, formatRelativeTime } from '../src/shared/format'
import { followLocale, i18n, loadLocale, t, type Locale } from '../src/shared/i18n'
import { useSessionStore } from '../src/shared/session'
import { useToasts } from '../src/shared/toasts'
import { renderer, TestNode } from './renderer'

const user: PanelUser = {
  id: 12, role: 'client', username: 'customer', email: 'customer@example.test',
  name: 'Customer', email_verified_at: null, locale: null,
}

function chooseLocale(select: TestNode, value: string) {
  select.value = value
  const change = select.props.onChange as (event: { currentTarget: TestNode }) => void
  change({ currentTarget: select })
}

test.each(['src/panel/views/Example.vue', 'src/admin/views/Example.vue', 'src/landing/Example.vue'])(
  'extraction lint flags template and script copy in %s', async (filePath) => {
  const lint = new ESLint()
  const [result] = await lint.lintText(`
    <script setup lang="ts">
    const command = { label: 'Create a report' }
    </script>
    <template>
      <h1>Reports</h1>
      <button aria-label="Open report" @click="command">{{ true ? 'Open' : '' }}</button>
      <p>DNS</p>
      <p>LUDOM PANEL</p>
      <p>{{ $t('reports') }}</p>
    </template>
  `, { filePath })
  expect(result.messages.filter(message => message.ruleId === 'i18n/no-hardcoded-copy')).toHaveLength(4)
  },
)

test('extraction lint checks HTML metadata and permits source catalog placeholders', async () => {
  const [result] = await new ESLint().lintText(`
    <!doctype html>
    <html lang="en">
      <head>
        <title>%i18n:defaultHostingHeadline% | LUDOM PANEL</title>
        <meta name="description" content="Compare our hosting plans">
        <meta name="twitter:title" content="Hosting for small businesses">
        <meta property="og:image:alt" content="A screenshot of the control panel">
        <meta name="twitter:description" content="%i18n:defaultHostingDescription%">
        <meta name="twitter:card" content="summary_large_image">
      </head>
    </html>
  `, { filePath: 'src/landing/index.html' })
  expect(result.messages).toEqual([
    expect.objectContaining({
      ruleId: 'i18n/no-hardcoded-copy', message: expect.stringContaining('Compare our hosting plans'),
    }),
    expect.objectContaining({
      ruleId: 'i18n/no-hardcoded-copy', message: expect.stringContaining('Hosting for small businesses'),
    }),
    expect.objectContaining({
      ruleId: 'i18n/no-hardcoded-copy', message: expect.stringContaining('A screenshot of the control panel'),
    }),
  ])
})

test('extraction lint follows rendered variables and catches native input labels', async () => {
  const [result] = await new ESLint().lintText(`
    <script setup lang="ts">
    import { computed } from 'vue'
    import { t } from '../../shared/i18n'
    const label = 'Restart service'
    const cancel = 'Cancel operation'
    const reset = computed(() => cancel)
    const action = 'delete'
    const translated = t('confirm')
    </script>
    <template>
      <button>{{ label }}</button>
      <input type="submit" value="Save changes">
      <input type="reset" :value="reset">
      <input :type="action === 'delete' ? 'button' : 'radio'" value="Choose a service">
      <input type="button" :value="translated">
      <input type="radio" :value="action">
      <p v-for="action in []" :key="action">{{ action }}</p>
    </template>
  `, { filePath: 'src/admin/views/ExampleView.vue' })
  expect(result.messages).toEqual([
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', message: expect.stringContaining('Restart service') }),
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', message: expect.stringContaining('Cancel operation') }),
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', message: expect.stringContaining('Save changes') }),
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', message: expect.stringContaining('Choose a service') }),
  ])
})

test('extraction lint follows script bindings and selected object properties into the template', async () => {
  const [result] = await new ESLint().lintText(`
    <script setup lang="ts">
    import { computed, reactive, ref } from 'vue'
    import { t } from '../../shared/i18n'
    const heading = 'Server status'
    const messages = reactive({ active: 'Service is running', cancelled: t('cancelled'), id: 'running' })
    const resources = ref({ node: { ready: 'Node is reachable' } })
    const summary = computed(() => resources.value.node)
    </script>
    <template>
      <h1>{{ heading }}</h1>
      <p>{{ messages.active }}</p>
      <p :aria-label="summary?.['ready']">{{ messages.cancelled }}</p>
      <i :class="messages.id" />
      <p v-for="messages in []" :key="messages.id">{{ messages.active }}</p>
    </template>
  `, { filePath: 'src/admin/views/ExampleView.vue' })
  expect(result.messages).toEqual([
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', message: expect.stringContaining('Server status') }),
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', message: expect.stringContaining('Service is running') }),
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', message: expect.stringContaining('Node is reachable') }),
  ])
})

test.each([
  ['src/shared/example.css', (css: string) => css, 2],
  ['src/landing/ExampleView.vue', (css: string) => `<template><div /></template>\n<style scoped>\n${css}</style>`, 4],
  ['src/landing/example.html', (css: string) => `<!doctype html>\n<html><head><style>\n${css}</style></head></html>`, 4],
] as const)('extraction lint checks generated content in %s', async (filePath, wrap, line) => {
  const [result] = await new ESLint().lintText(wrap(String.raw`
    .literal::before { content: 'Restart service'; }
    .escaped::before { CoN\74 ent: '\0052 estart service'; }
    .alternate::before { content: '' / 'Accessible status'; }
    .indirect::before { content: var(--copy); }
    .unknown-attribute::before { content: attr(data-copy); }
    .localized::before { content: attr(data-label) / ''; }
    .decorative::before { content: '!'; }
    .empty::after { content: ''; }
    .other { font-family: 'Restart service'; }
  `), { filePath })
  expect(result.messages).toEqual([
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', line, message: expect.stringContaining('Restart service') }),
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', line: line + 1 }),
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', line: line + 2, message: expect.stringContaining('Accessible status') }),
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', line: line + 3, message: expect.stringContaining('var(--copy)') }),
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', line: line + 4, message: expect.stringContaining('attr(data-copy)') }),
  ])
})

test('extraction lint flags confirmation actions in script objects', async () => {
  const lint = new ESLint()
  const [result] = await lint.lintText(`
    <script setup lang="ts">
    import { useConfirmation } from '../../shared/confirmation'
    import { t } from '../../shared/i18n'
    const { confirmation } = useConfirmation()
    const request = { action: 'delete' }
    confirmation.value = {
      action: request.action === 'delete' ? 'Delete database' : t('resetPassword'),
      run: () => {},
    }
    const remove = { action: 'Remove app' }
    </script>
    <template>
      <ConfirmDialog v-bind="confirmation" />
      <ConfirmDialog v-bind="remove" />
    </template>
  `, { filePath: 'src/panel/views/ExampleView.vue' })
  expect(result.messages).toEqual([
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', message: expect.stringContaining('"Delete database"') }),
    expect.objectContaining({ ruleId: 'i18n/no-hardcoded-copy', message: expect.stringContaining('"Remove app"') }),
  ])
})

afterEach(() => {
  i18n.global.locale.value = 'en'
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('Filipino security and data-loss messages', () => {
  beforeEach(async () => {
    await loadLocale('fil')
    i18n.global.locale.value = 'fil'
  })

  test('the firewall distinguishes blocking and allowing unmatched incoming traffic', () => {
    expect(t('enableFirewall')).toBe('I-enable ang firewall')
    expect(t('defaultPolicy')).toBe('Default na patakaran')
    expect(t('dropIncomingTrafficOutsideTheRulesBelow'))
      .toBe('I-block ang papasok na trapikong hindi saklaw ng mga panuntunan sa ibaba')
    expect(t('acceptIncomingTrafficOutsideTheRulesBelow'))
      .toBe('Payagan ang papasok na trapikong hindi saklaw ng mga panuntunan sa ibaba')
    expect(t('applyFor90Seconds')).toBe('Ilapat nang 90 segundo')
    expect(t('rollBackNow')).toBe('Ibalik agad ang mga dating panuntunan')
    expect(t('thePreviousRulesWillReturnAtValueUnlessYou', { value: '15:30' }))
      .toBe('Babalik ang mga dating panuntunan sa 15:30 kung hindi mo kukumpirmahing panatilihin ang mga pagbabago.')
  })

  test('the client 2FA reset identifies the client and describes all four revocations', () => {
    expect(t('reset2fa')).toBe('I-reset ang 2FA')
    expect(t('resetTwoFactorSignIn')).toBe('I-reset ang 2FA')
    expect(t('resetTwoFactorSignInForName', { name: 'Maria' })).toBe('I-reset ang 2FA ni Maria')
    expect(t('resetTwoFactorSignInForName2', { name: 'Maria' })).toBe('I-reset ang 2FA ni Maria?')
    expect(t('thisRevokesTheClientsSessionsApiKeysRecoveryCodes')).toBe(
      'Matatapos ang lahat ng session ng kliyente at mawawalan ng bisa ang mga API key at recovery code niya. ' +
      'Aalisin din ang lahat ng browser niya sa listahan ng mga pinagkakatiwalaang browser.',
    )
  })

  test('file restore identifies the backup and distinguishes overwritten and retained files', () => {
    expect(t('confirmFileRestore')).toBe('Kumpirmahin ang pag-restore ng mga file')
    expect(restoreSummary('customer', '21 Disyembre 2026')).toBe(
      'Ibalik ang mga file ng customer mula sa backup noong 21 Disyembre 2026. ' +
      'Papalitan ang mga kasalukuyang file na may katapat sa backup. ' +
      'Mananatili ang mga mas bagong file na walang katapat sa backup.',
    )
  })

  test('saving mail settings explicitly confirms permanent deletion of the selected addresses’ data', () => {
    expect(t('removeMailAddresses')).toBe('Alisin ang mga email address')
    expect(t('saveAndDelete')).toBe('I-save at burahin')
    expect(t('savingRemovesTheSelectedAddressesAndPermanently')).toBe(
      'Kapag nag-save ka, aalisin ang mga napiling email address. ' +
      'Permanenteng buburahin ang kanilang mga mensahe sa mailbox, ' +
      'mga listahan ng miyembro ng mailing list, at mga post na nakabinbin.',
    )
  })

  test('FTPS distinguishes enabling and disabling in its actions and progress messages', () => {
    expect(t('disableFtps')).toBe('I-disable ang FTPS')
    expect(t('disablingFtps')).toBe('Dini-disable ang FTPS')
    expect(t('enableFtps')).toBe('I-enable ang FTPS')
    expect(t('enablingFtps')).toBe('Ine-enable ang FTPS')
    expect(t('installAndEnableFtps')).toBe('I-install at i-enable ang FTPS')
    expect(t('restartFtps')).toBe('I-restart ang FTPS')
    expect(t('configuringFtps')).toBe('Kino-configure ang FTPS')
  })
})

test.each(['en', 'fil', 'es'] as const)('DNS record examples keep their wire syntax in %s', async (locale) => {
  await loadLocale(locale)
  i18n.global.locale.value = locale
  const app = renderer.createApp(DnsRecords, {
    records: (['CAA', 'TXT', 'SRV'] as const).map(type => ({ name: '@', type, ttl: 300, value: '' })),
    limit: 10,
    editable: true,
    busy: false,
    buttonLabel: t('saveChanges'),
  })
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  expect(root.findAll('input').map(node => node.props.placeholder).filter(value => value && value !== '@'))
    .toEqual(['0 issue letsencrypt.org', 'v=spf1 mx -all', '10 5 5060 sip.example.net.'])
})

test('admin navigation and settings search use the active locale with an existing router', async () => {
  const router = createRouter({ history: createMemoryHistory(), routes: adminRoutes })
  const commands = () => panelCommands(router, 'admin', adminGroups.flatMap(group => group.items), [], adminActions)
  expect(commands()).toEqual(expect.arrayContaining([
    expect.objectContaining({ label: 'Dashboard' }),
    expect.objectContaining({ label: 'Require admin approval for paid orders' }),
  ]))

  await loadLocale('en-GB')
  const original = i18n.global.getLocaleMessage('en-GB')
  const english = i18n.global.getLocaleMessage('en')!
  // Reuse the precompiled fixture messages to exercise the runtime-only build.
  i18n.global.setLocaleMessage('en-GB', {
    ...original, dashboard: english.overview, requireAdminApprovalForPaidOrders: english.approveOrder,
  })
  onTestFinished(() => i18n.global.setLocaleMessage('en-GB', original))
  i18n.global.locale.value = 'en-GB'
  expect(adminGroups[0].items[0].label).toBe('Overview')
  expect(commands()).toEqual(expect.arrayContaining([
    expect.objectContaining({ label: 'Overview' }),
    expect.objectContaining({ label: 'Approve order', to: expect.objectContaining({ hash: '#paid-order-approval' }) }),
  ]))
})

test('the panel default updates sign-in copy, document language, and date formatting', async () => {
  const document = { documentElement: { lang: 'en' } }
  vi.stubGlobal('document', document)
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const locale = ref<Locale>('en')
  const scope = effectScope()
  scope.run(() => followLocale(() => locale.value))
  onTestFinished(() => scope.stop())
  const routes = [
    { path: '/', name: 'login', component: ClientLogin },
    { path: '/forgot-password', name: 'forgot-password', component: ClientLogin },
    { path: '/request-verification', name: 'request-verification', component: ClientLogin },
  ]
  const router = createRouter({ history: createMemoryHistory(), routes })
  const app = renderer.createApp(ClientLogin)
  app.provide(panelApiKey, createPanelApi('client', 'https://panel.example.test')).use(createPinia()).use(router)
  await router.push('/')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  expect(root.content).toContain('Panel sign-in')

  locale.value = 'en-GB'
  await vi.waitFor(() => expect(root.content).toContain('Sign in to the panel'))
  expect(document.documentElement.lang).toBe('en-GB')
  expect(root.content).toContain('Forgot your password?')
  const date = Date.UTC(2026, 11, 21, 15, 30)
  const options = { dateStyle: 'short', timeZone: 'UTC' } as const
  expect(formatDate(date, options)).toBe(new Intl.DateTimeFormat('en-GB', options).format(date))
  expect(formatNumber(1234)).toBe(new Intl.NumberFormat('en-GB').format(1234))
  expect(formatRelativeTime(date - 60_000, date)).toBe('1 minute ago')
})

test.each([
  ['en', 'Panel sign-in'],
  ['fil', 'Mag-sign in sa panel'],
  ['es', 'Iniciar sesión en el panel'],
] as const)('the language picker persists %s and can return to the panel default', async (locale, signIn) => {
  await loadLocale(locale)
  const pinia = createPinia()
  const session = useSessionStore(pinia)
  const saved: unknown[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/auth/me':
        return Response.json(user, { headers: { [CSRF_HEADER]: 'session-csrf' } })
      case '/api/auth/me/locale': {
        expect(request.method).toBe('PUT')
        expect(request.headers.get(CSRF_HEADER)).toBe('session-csrf')
        const body = await request.json()
        saved.push(body)
        return Response.json({ ...user, ...body })
      }
      default:
        throw new Error(`Unexpected request ${request.url}`)
    }
  })
  const api = createPanelApi('client', 'https://panel.example.test')
  expect(await session.restore(api)).toBe(true)
  const app = renderer.createApp({
    setup() {
      followLocale(() => session.user?.locale ?? 'en-GB')
      return () => h(LanguagePicker)
    },
  })
  app.provide(panelApiKey, api).use(pinia)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(t('panelSignIn')).toBe('Sign in to the panel'))

  const [select] = root.findAll('select')
  chooseLocale(select, locale)
  await vi.waitFor(() => expect(t('panelSignIn')).toBe(signIn))
  expect(session.user?.locale).toBe(locale)
  chooseLocale(select, '')
  await vi.waitFor(() => expect(t('panelSignIn')).toBe('Sign in to the panel'))
  expect(session.user?.locale).toBeNull()
  expect(saved).toEqual([{ locale }, { locale: null }])
})

test('a stale language picker sends only the token of the displayed account', async () => {
  const pinia = createPinia()
  const session = useSessionStore(pinia)
  const first = { user: { ...user }, token: 'first-session' }
  const second = { user: { ...user, id: 13, email: 'other@example.test' }, token: 'second-session' }
  let browserSession = first
  const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/auth/me':
        return Response.json(browserSession.user, { headers: { [CSRF_HEADER]: browserSession.token } })
      case '/api/auth/csrf':
        return Response.json({ csrf_token: browserSession.token })
      case '/api/auth/me/locale': {
        if (request.headers.get(CSRF_HEADER) !== browserSession.token) {
          return new Response(null, { status: 403 })
        }
        Object.assign(browserSession.user, await request.json())
        return Response.json(browserSession.user)
      }
      default:
        throw new Error(`Unexpected request ${request.url}`)
    }
  })
  const api = createPanelApi('client', 'https://panel.example.test')
  expect(await session.restore(api)).toBe(true)
  const app = renderer.createApp(LanguagePicker).provide(panelApiKey, api).use(pinia)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  browserSession = second
  const [select] = root.findAll('select')
  chooseLocale(select, 'en-GB')
  await vi.waitFor(() => expect(useToasts(pinia).message).toBe(t('languageSaveFailed')))

  const requests = fetch.mock.calls.map(([input]) => input as Request)
  expect(requests.map(request => new URL(request.url).pathname)).toEqual([
    '/api/auth/me', '/api/auth/me/locale',
  ])
  expect(requests[1].headers.get(CSRF_HEADER)).toBe(first.token)
  expect(session.user).toEqual(user)
  expect(second.user.locale).toBeNull()
})

test('the language picker requires a session-bound token before sending a write', async () => {
  const pinia = createPinia()
  const session = useSessionStore(pinia)
  const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json(user))
  const api = createPanelApi('client', 'https://panel.example.test')
  expect(await session.restore(api)).toBe(true)
  const app = renderer.createApp(LanguagePicker).provide(panelApiKey, api).use(pinia)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  const [select] = root.findAll('select')
  expect(select.props.disabled).toBe(true)
  chooseLocale(select, 'en')
  expect(select.value).toBe('')
  expect(fetch).toHaveBeenCalledTimes(1)
})
