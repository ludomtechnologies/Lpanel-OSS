// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import AppRuntimes from '../src/admin/views/AppRuntimes.vue'
import SiteRuntime from '../src/panel/views/SiteRuntime.vue'
import { createPanelApi, panelApiKey, type PanelRole } from '../src/shared/api/panel'
import { provideTerminalJobs } from '../src/shared/terminal-jobs'
import { terminalLines } from '../src/shared/terminal-lines'
import { renderer, TestNode } from './renderer'

const runtime = { kind: 'node', version: '24.3.0' }
const appId = 'a'.repeat(32)
const job = { id: 42, status: 'running', error: null, created_at: '2026-12-16T12:00:00', finished_at: null }
const base = '/api/client/sites/1/runtime'

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

async function mount(role: PanelRole, view: typeof AppRuntimes | typeof SiteRuntime) {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const api = createPanelApi(role, 'https://panel.example.test')
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/', component: view }] })
  const component = defineComponent({
    setup() {
      const terminal = provideTerminalJobs(() => 'runtime-fixture', api.job)
      return () => h('main', [h(view, { siteId: 1, active: true }), h('pre',
        terminal.selected.value ? terminalLines(terminal.selected.value).map(({ text }) => text).join('\n') : '')])
    },
  })
  const app = renderer.createApp(component)
  app.use(createPinia()).use(router).provide(panelApiKey, api)
  await router.push('/')
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return root
}

function submit(form: TestNode) {
  (form.props.onSubmit as (event: Event) => void)(new Event('submit', { cancelable: true }))
}

test('admin enables Node.js and follows Redis package progress', async () => {
  let enabled = false
  const writes: unknown[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'fixture' })
    if (request.method === 'PUT') {
      const body = await request.json()
      writes.push(body)
      enabled = body.node_enabled
      return Response.json(body)
    }
    if (path.endsWith('/packages')) {
      writes.push(await request.json())
      return Response.json({ job_id: '42' }, { status: 202 })
    }
    if (path === '/api/admin/jobs/42') {
      return Response.json({ ...job, kind: 'runtime.install', result: { phases: ['network_install', 'arbitrary text'] } })
    }
    return Response.json({
      node_enabled: enabled, python_enabled: false, redis_enabled: false,
      inventory: { runtimes: [], redis_available: false, node_lts: [22, 24, 26] },
    })
  })
  const root = await mount('admin', AppRuntimes)
  await vi.waitFor(() => expect(root.content).toContain('Allow Node.js apps'))
  const toggle = root.findAll('input').find(({ props, parent }) => props.role === 'switch' && parent?.parent?.content.includes('Allow Node.js apps'))
  expect(toggle).toBeDefined()
  Object.assign(toggle!, { checked: true })
  toggle!.dispatchEvent(new Event('change'))
  await vi.waitFor(() => expect(root.content).toContain('Unsaved changes'))
  expect(writes).toEqual([])
  root.button('Save changes').click()
  await vi.waitFor(() => expect(root.content).toContain('Install a version to let clients create Node.js apps'))
  root.button('Install port-mode networking').click()
  await vi.waitFor(() => expect(root.content).toContain('Installing the distribution slirp4netns package'))
  expect(root.content).not.toContain('arbitrary text')
  expect(writes).toEqual([{ node_enabled: true, python_enabled: false }, { action: 'network_install' }])
})

test('client wizard offers Node templates and tracks app build output', async () => {
  const writes: unknown[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'fixture' })
    if (path === '/api/client/runtimes') return Response.json({ runtimes: [runtime], redis_available: true })
    if (path.endsWith('/jobs') && request.method === 'POST') {
      writes.push(await request.json())
      return Response.json({ job_id: '42' }, { status: 202 })
    }
    if (path === '/api/client/jobs/42') {
      return Response.json({ ...job, kind: 'runtime.build', result: { phase: 'build', lines: ['Compiling project'] } })
    }
    if (path === base) return Response.json({ apps: [
      { ...runtime, id: appId, path: '/', root: 'apps/store', listening_mode: 'port', status: 'stopped' },
    ], node_enabled: true, python_enabled: false, redis_enabled: false, redis: null })
    throw new Error(path)
  })
  const root = await mount('client', SiteRuntime)
  await vi.waitFor(() => expect(root.button('New app')).toBeDefined())
  expect(root.content).not.toContain('Enable Redis')
  root.button('New app').click()
  await vi.waitFor(() => expect(root.content).toContain('Existing upload'))
  expect(root.content).toContain('Next.js')
  expect(root.content).toContain('Nuxt')
  submit(root.findAll('form')[0])
  await vi.waitFor(() => expect(root.content).toContain('Port (recommended)'))
  expect(root.content).toContain('Create and start a starter project')
  root.button('Back').click()
  await vi.waitFor(() => expect(root.content).toContain('Choose a template'))
  root.button('Cancel').click()
  root.button('store').click()
  await vi.waitFor(() => expect(root.button('Install dependencies')).toBeDefined())
  root.button('Build').click()
  await vi.waitFor(() => expect(root.content).toContain('Compiling project'))
  expect(writes).toEqual([{ operation: 'build' }])
})

test('a plan that disallows Node.js hides the new app and build controls', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const path = new URL((input as Request).url).pathname
    if (path === '/api/client/runtimes') return Response.json({ runtimes: [runtime], redis_available: false })
    return Response.json({ node_enabled: false, python_enabled: false, redis_enabled: false, redis: null, apps: [
      { ...runtime, id: appId, path: '/', root: 'apps/store', listening_mode: 'port', status: 'running' },
    ] })
  })
  const root = await mount('client', SiteRuntime)
  await vi.waitFor(() => expect(root.button('store')).toBeDefined())
  expect(root.findAll('button').map(({ content }) => content)).not.toContain('New app')
  root.button('store').click()
  await vi.waitFor(() => expect(root.button('Stop')).toBeDefined())
  expect(root.findAll('button').map(({ content }) => content)).not.toContain('Build')
})
