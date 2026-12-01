// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { createRenderer, h, nextTick } from 'vue'
import { createMemoryHistory, isNavigationFailure, NavigationFailureType } from 'vue-router'

import LoginView from '../src/admin/LoginView.vue'
import DatabasesView from '../src/admin/views/DatabasesView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import PanelShell from '../src/shared/components/PanelShell.vue'
import { createPanelRouter } from '../src/shared/router'
import { useSessionStore } from '../src/shared/session'

// Mount the real form and router with Vue's custom renderer in the Node test environment.
class TestNode extends EventTarget {
  parent: TestNode | null = null
  children: TestNode[] = []
  props: Record<string, unknown> = {}
  text = ''
  value = ''
  _value: unknown
  selected = false

  constructor(readonly tag: string) { super() }

  get options() { return this.findAll('option') }
  get content(): string { return this.text + this.children.map((child) => child.content).join('') }

  findAll(tag: string): TestNode[] {
    if (this.tag === tag) return [this]
    return this.children.flatMap((child) => child.findAll(tag))
  }

  detach() {
    if (!this.parent) return
    this.parent.children.splice(this.parent.children.indexOf(this), 1)
    this.parent = null
  }

  button(label: string) {
    const button = this.findAll('button').find((node) => node.content === label)
    if (!button) throw new Error(`Missing button: ${label}`)
    return button
  }

  click() {
    (this.props.onClick as () => void)()
  }
}

const renderer = createRenderer<TestNode, TestNode>({
  createElement: (tag) => new TestNode(tag),
  createText: (text) => Object.assign(new TestNode('#text'), { text }),
  createComment: () => new TestNode('#comment'),
  setText: (node, text) => { node.text = text },
  setElementText: (node, text) => { node.text = text },
  patchProp(node, key, _previous, value) {
    node.props[key] = value
    if (key === 'value') {
      node._value = value
      node.value = String(value ?? '')
    }
  },
  parentNode: (node) => node.parent,
  nextSibling: (node) => node.parent?.children[node.parent.children.indexOf(node) + 1] ?? null,
  insert(node, parent, anchor) {
    node.detach()
    parent.children.splice(anchor ? parent.children.indexOf(anchor) : parent.children.length, 0, node)
    node.parent = parent
  },
  remove: (node) => node.detach(),
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test.each([
  ['creation', '/api/admin/databases'],
  ['reset', '/api/admin/databases/42/reset-password'],
])('database password %s blocks navigation and sign-out until acknowledged', async (action, endpoint) => {
  const windowEvents = new EventTarget()
  vi.stubGlobal('window', windowEvents)
  vi.stubGlobal('confirm', () => true)
  const unload = () => {
    const event = new Event('beforeunload', { cancelable: true })
    Object.defineProperty(event, 'returnValue', { writable: true })
    return windowEvents.dispatchEvent(event)
  }
  let finishRequest!: (response: Response) => void
  const response = new Promise<Response>((resolve) => { finishRequest = resolve })
  let finishRestore!: (response: Response) => void
  const restore = new Promise<Response>((resolve) => { finishRestore = resolve })
  const user = { role: 'admin' }
  const requests: Request[] = []
  let holdRestore = false
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    requests.push(request)
    const path = new URL(request.url).pathname
    if (path === '/api/admin/me') return holdRestore ? restore : Response.json(user)
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'admin-token' })
    if (path === endpoint && request.method === 'POST') return response
    if (path === '/api/admin/accounts') return Response.json([{ id: 1, username: 'alice' }])
    if (path === '/api/admin/databases') {
      return Response.json([{ id: 42, account_id: 1, db_user: 'alice_app', name: 'alice_app' }])
    }
    throw new Error(`Unexpected request: ${request.method} ${path}`)
  })

  const app = renderer.createApp({ render: () => h(PanelShell, { title: 'Lpanel Admin' }) })
  const pinia = createPinia()
  const api = createPanelApi('admin', 'https://admin.example.test')
  const router = createPanelRouter(createMemoryHistory(), LoginView, api, useSessionStore(pinia), [
    { path: '/', name: 'home', component: { render: () => h('h2', 'Dashboard') } },
    { path: '/databases', name: 'databases', component: DatabasesView },
  ])
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push('/databases')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('alice_app'))
  expect(unload()).toBe(true)

  let navigation: ReturnType<typeof router.push> | undefined
  if (action === 'creation') {
    root.button('New database').click()
    await nextTick()
    const [select] = root.findAll('select')
    select.options[1].selected = true
    select.dispatchEvent(new Event('change'))
    for (const input of root.findAll('input')) {
      input.value = 'app'
      input.dispatchEvent(new Event('input'))
    }
    await nextTick()
    const [form] = root.findAll('form')
    const submit = form.props.onSubmit as (event: Event) => void
    submit(new Event('submit', { cancelable: true }))
  } else {
    // Start navigation first and let it wait for the session check.
    holdRestore = true
    navigation = router.push('/')
    await vi.waitFor(() => expect(requests.filter(({ url }) => url.endsWith('/api/admin/me'))).toHaveLength(2))
    root.button('Reset password').click()
  }

  const mutation = () => requests.find(({ method, url }) => method === 'POST' && url.endsWith(endpoint))
  await vi.waitFor(() => expect(mutation()).toBeDefined())
  holdRestore = false
  finishRestore(Response.json(user))
  expect(isNavigationFailure(await (navigation ?? router.push('/')), NavigationFailureType.aborted)).toBe(true)
  expect(router.currentRoute.value.name).toBe('databases')
  expect(mutation()?.signal.aborted).toBe(false)
  expect(unload()).toBe(false)
  expect(root.button('Sign out').props.disabled).toBe(true)
  root.button('Sign out').click()
  await nextTick()
  expect(requests.some(({ url }) => url.endsWith('/api/auth/logout'))).toBe(false)

  finishRequest(Response.json({ password: 'generated-test-password' }))
  await vi.waitFor(() => expect(root.findAll('input')[0]?.value).toBe('generated-test-password'))
  expect(isNavigationFailure(await router.push('/'), NavigationFailureType.aborted)).toBe(true)
  expect(unload()).toBe(false)
  expect(root.button('Sign out').props.disabled).toBe(true)

  root.button('Done').click()
  await nextTick()
  expect(root.findAll('input')).toHaveLength(0)
  expect(unload()).toBe(true)
  expect(root.button('Sign out').props.disabled).toBe(false)
  await router.push('/')
  expect(router.currentRoute.value.name).toBe('home')
})
