// @vitest-environment vue-renderer

import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'

import { LayoutDashboard, Settings, Users } from '@lucide/vue'
import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { h, nextTick, shallowRef } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { panelBrandingKey } from '../src/shared/branding'
import AppShell from '../src/shared/components/AppShell.vue'
import { useSessionStore } from '../src/shared/session'
import { renderer, TestNode } from './renderer'

function browser() {
  const prefs = new Map<string, string>()
  const storage = {
    getItem: (key: string) => prefs.get(key) ?? null,
    setItem: (key: string, value: string) => prefs.set(key, value),
  }
  const media = Object.assign(new EventTarget(), { matches: true })
  const events = new EventTarget()
  const document = { title: '', documentElement: { dataset: { theme: undefined as string | undefined } }, querySelector: () => null, getElementById: () => null }
  vi.stubGlobal('localStorage', storage)
  vi.stubGlobal('document', document)
  vi.stubGlobal('location', { origin: 'https://admin.example.test' })
  vi.stubGlobal('matchMedia', (query: string) => query === '(prefers-color-scheme: dark)' ? media : undefined)
  vi.stubGlobal('addEventListener', events.addEventListener.bind(events))
  vi.stubGlobal('removeEventListener', events.removeEventListener.bind(events))
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  return { prefs, media, events, document, storage }
}

const user = {
  id: 21,
  name: 'Sam',
  username: 'sam',
  email: 'sam@example.test',
  role: 'admin' as const,
  email_verified_at: null,
}

async function mount(branding = { brand_name: 'LUDOM PANEL', logo_url: null as string | null }) {
  const pinia = createPinia()
  const session = useSessionStore(pinia)
  session.user = user
  const component = { render: () => h('p', 'Current page') }
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', name: 'home', component, meta: { label: 'Dashboard' } },
      { path: '/clients', name: 'clients', component, meta: { label: 'Clients' } },
      { path: '/clients/new', name: 'new-client', component, meta: { label: 'New client', nav: 'clients' } },
      { path: '/settings', name: 'settings', component, meta: { label: 'Settings' } },
      { path: '/advanced', name: 'advanced', component, meta: { label: 'Advanced' } },
    ],
  })
  const app = renderer.createApp({
    render: () => h(AppShell, {
      title: 'LUDOM PANEL Admin',
      groups: [{
        label: 'Workspace',
        items: [
          { name: 'home', label: 'Dashboard', to: { name: 'home' }, icon: LayoutDashboard },
          { name: 'clients', label: 'Clients', to: { name: 'clients' }, icon: Users },
        ],
      }, {
        label: 'System',
        items: [
          { name: 'settings', label: 'Settings', to: { name: 'settings' }, icon: Settings },
          { name: 'advanced', label: 'Advanced', to: { name: 'advanced' }, icon: Settings },
        ],
      }],
      actions: [{ label: 'Configure SMTP', to: { name: 'settings', hash: '#smtp' }, icon: Settings, action: true }],
    }),
  })
  app.provide(panelApiKey, createPanelApi('admin', 'https://admin.example.test')).use(pinia).use(router)
  app.provide(panelBrandingKey, { data: shallowRef(branding), refresh: vi.fn() })
  await router.push('/')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return { root, router, session }
}

function button(root: TestNode, label: string) {
  const match = root.findAll('button').find(({ props }) => props['aria-label'] === label)
  if (!match) throw new Error(`Missing button: ${label}`)
  return match
}

function keydown(key: string, modifiers?: { ctrlKey?: boolean; metaKey?: boolean }) {
  return Object.assign(new Event('keydown', { cancelable: true }), { key, ...modifiers })
}

afterEach(() => vi.unstubAllGlobals())

test('the configured same-origin logo and brand name take precedence in the panel', async () => {
  const { document } = browser()
  const { root } = await mount({ brand_name: 'Northstar Hosting', logo_url: 'https://admin.example.test/logo.png' })
  await vi.waitFor(() => expect(document.title).toBe('Northstar Hosting · Administration'))
  expect(root.findAll('img')[0]?.props).toMatchObject({
    src: 'https://admin.example.test/logo.png', alt: 'Northstar Hosting',
  })
})

test('theme selection persists and System responds to OS changes', async () => {
  const { prefs, media, document } = browser()
  const { root } = await mount()
  async function setTheme(label: string) {
    button(root, label).click()
    await nextTick()
    expect(button(root, label).props['aria-pressed']).toBe(true)
  }

  expect(document.documentElement.dataset.theme).toBe('dark')
  expect(button(root, 'System').props['aria-pressed']).toBe(true)
  await setTheme('Light')
  expect(prefs.get('lpanel.theme')).toBe('light')
  expect(document.documentElement.dataset.theme).toBe('light')
  media.dispatchEvent(new Event('change'))
  expect(document.documentElement.dataset.theme).toBe('light')

  await setTheme('Dark')
  expect(document.documentElement.dataset.theme).toBe('dark')
  await setTheme('System')
  expect(prefs.get('lpanel.theme')).toBe('system')
  media.matches = false
  media.dispatchEvent(new Event('change'))
  expect(document.documentElement.dataset.theme).toBe('light')
  media.matches = true
  media.dispatchEvent(new Event('change'))
  expect(document.documentElement.dataset.theme).toBe('dark')
  await setTheme('Light')
  const reloaded = await mount()
  expect(button(reloaded.root, 'Light').props['aria-pressed']).toBe(true)
  expect(button(reloaded.root, 'System').props['aria-pressed']).toBe(false)
})

test('the early theme script applies stored and system preferences without waiting for Vue', () => {
  const { prefs, media, document, storage } = browser()
  const source = readFileSync('src/shared/public/theme-init.js', 'utf8')
  const apply = () => runInNewContext(source, { document, localStorage: storage, matchMedia: () => media })

  apply()
  expect(document.documentElement.dataset.theme).toBe('dark')
  prefs.set('lpanel.theme', 'light')
  apply()
  expect(document.documentElement.dataset.theme).toBe('light')
  prefs.set('lpanel.theme', 'unknown')
  media.matches = false
  apply()
  expect(document.documentElement.dataset.theme).toBe('light')
})

test.each([{ ctrlKey: true }, { metaKey: true }])('command palette supports the keyboard shortcut, navigation, and Escape', async (modifier) => {
  const { events } = browser()
  const { root, router } = await mount()
  const shortcut = keydown('k', modifier)
  events.dispatchEvent(shortcut)
  expect(shortcut.defaultPrevented).toBe(true)
  await nextTick()

  const [dialog] = root.findAll('dialog')
  expect(dialog.props['aria-label']).toBe('Command palette')
  const [input] = dialog.findAll('input')
  const press = input.props.onKeydown as (event: Event) => void
  expect(input.props['aria-activedescendant']).toBe('command-option-0')
  press(keydown('ArrowDown'))
  await nextTick()
  expect(input.props['aria-activedescendant']).toBe('command-option-1')
  const selected = dialog.findAll('button').find(({ props }) => props['aria-selected'])
  expect(selected?.content.trim()).toBe('Clients')
  press(keydown('Enter'))
  await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/clients'))
  expect(root.findAll('dialog')).toHaveLength(0)

  root.findAll('button').find(({ props }) => props['aria-keyshortcuts'] === 'Meta+K Control+K')!.click()
  await nextTick()
  const [reopened] = root.findAll('dialog')
  const [search] = reopened.findAll('input')
  search.value = 'smtp'
  search.dispatchEvent(new Event('input'))
  await nextTick()
  const options = reopened.findAll('button').filter(({ props }) => props.role === 'option')
  expect(options).toHaveLength(1)
  expect(options[0].props['aria-selected']).toBe(true)
  expect(options[0].content.trim()).toBe('Configure SMTP')
  const cancel = new Event('cancel', { cancelable: true })
  const dismiss = reopened.props.onCancel as (event: Event) => void
  dismiss(cancel)
  await nextTick()
  expect(root.findAll('dialog')).toHaveLength(0)
  expect(router.currentRoute.value.path).toBe('/clients')
})

test('sidebar collapse is remembered across mounts for each signed-in user', async () => {
  const { prefs } = browser()
  const { root, session } = await mount()
  button(root, 'Collapse sidebar').click()
  await nextTick()
  expect(button(root, 'Expand sidebar').props['aria-expanded']).toBe(false)
  expect(prefs.get('lpanel.sidebar.admin.21')).toBe('collapsed')

  const reloaded = await mount()
  expect(button(reloaded.root, 'Expand sidebar').props['aria-expanded']).toBe(false)
  session.user = { ...user, id: 22 }
  await nextTick()
  expect(button(root, 'Collapse sidebar').props['aria-expanded']).toBe(true)
  session.user = user
  await nextTick()
  expect(button(root, 'Expand sidebar').props['aria-expanded']).toBe(false)
})

test('section groups remember explicit choices and expand when navigating to a page within them', async () => {
  const { prefs } = browser()
  const { root, router } = await mount()
  const group = (name: string, shell = root) => shell.findAll('button').find(({ content }) => content.trim() === name)!
  expect(group('Workspace').props['aria-expanded']).toBe(true)
  expect(group('System').props['aria-expanded']).toBe(true)
  group('System').click()
  await nextTick()
  expect(group('System').props['aria-expanded']).toBe(false)
  expect(JSON.parse(prefs.get('lpanel.navigation.admin.21') ?? '{}')).toEqual({ System: false })
  const reloaded = await mount()
  expect(group('System', reloaded.root).props['aria-expanded']).toBe(false)
  await router.push('/advanced')
  expect(group('System').props['aria-expanded']).toBe(true)
  await router.push('/')
  expect(group('System').props['aria-expanded']).toBe(false)
})

test('the sidebar exposes the selected section as current on related routes', async () => {
  browser()
  const { root, router } = await mount()
  const nav = root.findAll('nav').find(({ props }) => props['aria-label'] === 'Panel')!
  const current = () => nav.findAll('a').filter(({ props }) => props['aria-current'] === 'page')
  expect(current().map(({ props }) => props.href)).toEqual(['/'])
  await router.push('/clients/new')
  await nextTick()
  expect(current().map(({ props }) => props.href)).toEqual(['/clients'])
})
