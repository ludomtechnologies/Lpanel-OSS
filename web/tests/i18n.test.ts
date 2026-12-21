// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { ESLint } from 'eslint'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { effectScope, h, ref } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import ClientLogin from '../src/panel/LoginView.vue'
import { CSRF_HEADER, createPanelApi, panelApiKey, type PanelUser } from '../src/shared/api/panel'
import LanguagePicker from '../src/shared/components/LanguagePicker.vue'
import { formatDate, formatNumber, formatRelativeTime } from '../src/shared/format'
import { followLocale, i18n, t, type Locale } from '../src/shared/i18n'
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

test('extraction lint flags template and script copy and permits translation calls and technical terms', async () => {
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
  `, { filePath: 'src/panel/views/Example.vue' })
  expect(result.messages.filter(message => message.ruleId === 'i18n/no-hardcoded-copy')).toHaveLength(4)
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

test('the language picker persists a user override and can return to the panel default', async () => {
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
  chooseLocale(select, 'en')
  await vi.waitFor(() => expect(t('panelSignIn')).toBe('Panel sign-in'))
  expect(session.user?.locale).toBe('en')
  chooseLocale(select, '')
  await vi.waitFor(() => expect(t('panelSignIn')).toBe('Sign in to the panel'))
  expect(session.user?.locale).toBeNull()
  expect(saved).toEqual([{ locale: 'en' }, { locale: null }])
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
