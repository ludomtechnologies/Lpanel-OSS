import { createPinia } from 'pinia'
import { afterEach, expect, test, vi } from 'vitest'
import { createSSRApp } from 'vue'
import { renderToString } from 'vue/server-renderer'
import { createMemoryHistory } from 'vue-router'

import Admin from '../src/admin/App.vue'
import AdminLogin from '../src/admin/LoginView.vue'
import { adminRoutes, adminSections } from '../src/admin/routes'
import Panel from '../src/panel/App.vue'
import ClientLogin from '../src/panel/LoginView.vue'
import { clientPanelRoutes, clientRoutes } from '../src/panel/routes'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { createPanelRouter, loginDestination } from '../src/shared/router'
import { useSessionStore } from '../src/shared/session'

afterEach(() => vi.restoreAllMocks())

const panels = [
  { role: 'admin', root: Admin, login: AdminLogin, title: 'Administrator sign-in', routes: adminRoutes, sections: adminSections },
  { role: 'client', root: Panel, login: ClientLogin, title: 'Panel sign-in', routes: clientPanelRoutes, sections: clientRoutes },
] as const

test.each(panels)('$role protects deep links and renders its own login', async ({ role, root, login, title, routes }) => {
  const origin = `https://${role}.example.test`
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({}, { status: 401 }))
  const app = createSSRApp(root)
  const pinia = createPinia()
  const api = createPanelApi(role, origin)
  app.provide(panelApiKey, api)
  app.use(pinia)
  const router = createPanelRouter(createMemoryHistory(), login, api, useSessionStore(pinia), routes)
  app.use(router)

  await router.push('/jobs/42')
  const request = fetchMock.mock.calls[0][0] as Request
  expect(request.url).toBe(`${origin}/api/${role === 'admin' ? 'admin' : 'auth'}/me`)
  expect(fetchMock).toHaveBeenCalledTimes(1)
  expect(router.currentRoute.value.name).toBe('login')
  expect(router.currentRoute.value.query.next).toBe('/jobs/42')
  const html = await renderToString(app)
  expect(html).toContain(title)
  expect(html).toMatch(/<form\b[^>]*\bmethod="post"/)
  const loginFields = html.match(/<input\b[^>]*>/g) ?? []
  expect(loginFields).toHaveLength(2)
  expect(loginFields.every((field) => !/\sname=/.test(field))).toBe(true)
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

test('the client panel routes reseller sessions to their workspace and hides it from client sessions', async () => {
  let role = 'reseller'
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ id: 7, role, name: 'Partner' }))
  const app = createSSRApp(Panel)
  const pinia = createPinia()
  const api = createPanelApi('client', 'https://panel.example.test')
  const session = useSessionStore(pinia)
  const router = createPanelRouter(createMemoryHistory(), ClientLogin, api, session, clientPanelRoutes)
  app.provide(panelApiKey, api).use(pinia).use(router)

  await router.push('/sites')
  expect(router.currentRoute.value.name).toBe('reseller-clients')
  await router.push('/reseller/plans')
  expect(router.currentRoute.value.name).toBe('reseller-plans')
  const resellerHtml = await renderToString(app)
  expect(resellerHtml).toContain('Reseller panel')
  expect(resellerHtml).toContain('href="/reseller/clients"')
  expect(resellerHtml).not.toContain('href="/sites"')

  role = 'client'
  await router.push('/reseller/clients')
  expect(router.currentRoute.value.name).toBe('home')
  expect(session.user?.role).toBe('client')
  expect(await renderToString(app)).not.toContain('href="/reseller/plans"')
})

test.each(panels)('every $role section resolves through the guarded history router', async ({ role, root, login, routes, sections }) => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ role }))
  const app = createSSRApp(root)
  const pinia = createPinia()
  const api = createPanelApi(role, `https://${role}.example.test`)
  app.provide(panelApiKey, api)
  app.use(pinia)
  const router = createPanelRouter(createMemoryHistory(), login, api, useSessionStore(pinia), routes)
  app.use(router)

  for (const { path, name, meta } of sections) {
    await router.push(path)
    expect(router.currentRoute.value.name).toBe(name)
    const html = await renderToString(app)
    expect([...html.matchAll(/<h2[^>]*>(.*?)<\/h2>/g)].map((match) => match[1])).toContain(meta.label)
  }
}, 30000)
