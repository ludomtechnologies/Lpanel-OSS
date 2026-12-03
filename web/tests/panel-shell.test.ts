// @vitest-environment vue-renderer

import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'

import { LayoutDashboard, Settings, Users } from '@lucide/vue'
import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { h, nextTick } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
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
  const document = { documentElement: { dataset: { theme: undefined as string | undefined } }, querySelector: () => null, getElementById: () => null }
  vi.stubGlobal('localStorage', storage)
  vi.stubGlobal('document', document)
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

async function mount() {
  const pinia = createPinia()
  const session = useSessionStore(pinia)
  session.user = user
  const component = { render: () => h('p', 'Current page') }
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', name: 'home', component, meta: { label: 'Dashboard' } },
      { path: '/clients', name: 'clients', component, meta: { label: 'Clients' } },
      { path: '/settings', name: 'settings', component, meta: { label: 'Settings' } },
    ],
  })
  const app = renderer.createApp({
    render: () => h(AppShell, {
      title: 'Lpanel Admin',
      groups: [{
        label: 'Workspace',
        items: [
          { label: 'Dashboard', to: { name: 'home' }, icon: LayoutDashboard },
          { label: 'Clients', to: { name: 'clients' }, icon: Users },
        ],
      }],
      actions: [{ label: 'Configure SMTP', to: { name: 'settings', hash: '#smtp' }, icon: Settings, action: true }],
    }),
  })
  app.provide(panelApiKey, createPanelApi('admin', 'https://admin.example.test')).use(pinia).use(router)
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

test('theme selection persists and System responds to OS changes', async () => {
  const { prefs, media, document } = browser()
  const { root } = await mount()
  const [select] = root.findAll('select')

  async function setTheme(value: string) {
    for (const option of select.options) option.selected = option.props.value === value
    select.dispatchEvent(new Event('change'))
    await nextTick()
  }

  expect(document.documentElement.dataset.theme).toBe('dark')
  await setTheme('light')
  expect(prefs.get('lpanel.theme')).toBe('light')
  expect(document.documentElement.dataset.theme).toBe('light')
  media.dispatchEvent(new Event('change'))
  expect(document.documentElement.dataset.theme).toBe('light')

  await setTheme('dark')
  expect(document.documentElement.dataset.theme).toBe('dark')
  await setTheme('system')
  expect(prefs.get('lpanel.theme')).toBe('system')
  media.matches = false
  media.dispatchEvent(new Event('change'))
  expect(document.documentElement.dataset.theme).toBe('light')
  media.matches = true
  media.dispatchEvent(new Event('change'))
  expect(document.documentElement.dataset.theme).toBe('dark')
  await setTheme('light')
  const reloaded = await mount()
  const [reloadedSelect] = reloaded.root.findAll('select')
  expect(reloadedSelect.options[reloadedSelect.selectedIndex]?.props.value).toBe('light')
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

  button(root, 'Search commands').click()
  await nextTick()
  const [reopened] = root.findAll('dialog')
  const [search] = reopened.findAll('input')
  search.value = 'smtp'
  search.dispatchEvent(new Event('input'))
  await nextTick()
  expect(reopened.findAll('button')).toHaveLength(1)
  expect(reopened.findAll('button')[0].props['aria-selected']).toBe(true)
  expect(reopened.findAll('button')[0].content.trim()).toBe('Configure SMTP')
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
