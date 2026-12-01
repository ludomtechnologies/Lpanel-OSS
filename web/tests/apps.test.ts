import { createPinia } from 'pinia'
import { afterEach, expect, test, vi } from 'vitest'
import { createSSRApp } from 'vue'
import { renderToString } from 'vue/server-renderer'
import { createMemoryHistory } from 'vue-router'

import Admin from '../src/admin/App.vue'
import AdminLogin from '../src/admin/LoginView.vue'
import { adminRoutes } from '../src/admin/routes'
import Landing from '../src/landing/App.vue'
import Panel from '../src/panel/App.vue'
import ClientLogin from '../src/panel/LoginView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { createPanelRouter, loginDestination } from '../src/shared/router'
import { useSessionStore } from '../src/shared/session'

afterEach(() => vi.restoreAllMocks())

const panels = [
  { role: 'admin', root: Admin, login: AdminLogin, title: 'Administrator sign-in' },
  { role: 'client', root: Panel, login: ClientLogin, title: 'Client sign-in' },
] as const

test.each(panels)('$role protects deep links and renders its own login', async ({ role, root, login, title }) => {
  const origin = `https://${role}.example.test`
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({}, { status: 401 }))
  const app = createSSRApp(root)
  const pinia = createPinia()
  const api = createPanelApi(role, origin)
  app.provide(panelApiKey, api)
  app.use(pinia)
  const router = createPanelRouter(createMemoryHistory(), login, api, useSessionStore(pinia), role === 'admin' ? adminRoutes : undefined)
  app.use(router)

  await router.push('/jobs/42')
  const request = fetchMock.mock.calls[0][0] as Request
  expect(request.url).toBe(`${origin}/api/${role}/me`)
  expect(fetchMock).toHaveBeenCalledTimes(1)
  expect(router.currentRoute.value.name).toBe('login')
  expect(router.currentRoute.value.query.next).toBe('/jobs/42')
  expect(await renderToString(app)).toContain(title)
  expect(loginDestination(router, '/jobs/42')).toMatchObject({ name: 'job', params: { id: '42' } })
  expect(loginDestination(router, '//untrusted.example.test/jobs/42')).toEqual({ name: 'home' })
  expect(loginDestination(router, '/\\untrusted.example.test/jobs/42')).toEqual({ name: 'home' })
})

test('the route guard requires the expected role from the server', async () => {
  const user = { id: 1, name: 'Alex', username: null, email: 'alex@example.test', email_verified_at: null }
  vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ ...user, role: 'client' }))
    .mockResolvedValueOnce(Response.json({ ...user, role: 'admin' }))

  const api = createPanelApi('admin', 'https://admin.example.test')
  const session = useSessionStore(createPinia())
  const router = createPanelRouter(createMemoryHistory(), AdminLogin, api, session, adminRoutes)
  await router.push('/')
  expect(router.currentRoute.value.name).toBe('login')
  expect(session.user).toBeNull()

  await router.push('/')
  expect(router.currentRoute.value.name).toBe('home')
  expect(session.user?.role).toBe('admin')
})

test('every admin section resolves through the guarded history router', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ role: 'admin' }))
  const app = createSSRApp(Admin)
  const pinia = createPinia()
  const api = createPanelApi('admin', 'https://admin.example.test')
  app.provide(panelApiKey, api)
  app.use(pinia)
  const router = createPanelRouter(createMemoryHistory(), AdminLogin, api, useSessionStore(pinia), adminRoutes)
  app.use(router)

  for (const { path, name, meta } of adminRoutes) {
    await router.push(path)
    expect(router.currentRoute.value.name).toBe(name)
    expect(await renderToString(app)).toContain(`<h2>${meta.label}</h2>`)
  }
})

test('landing renders its own heading', async () => {
  expect(await renderToString(createSSRApp(Landing))).toContain('<h1>Lpanel Hosting</h1>')
})
