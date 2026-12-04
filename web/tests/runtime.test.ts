import { afterEach, expect, test, vi } from 'vitest'

import { createAdminApi } from '../src/admin/api'
import { createClientApi } from '../src/panel/api'
import { createPanelApi } from '../src/shared/api/panel'

afterEach(() => vi.restoreAllMocks())

const site = '/api/client/sites/17/runtime'
const appId = 'a'.repeat(32)
const redis = { socket: '/run/lpanel-cache-alice/redis.sock', username: 'cache', password: 'test credential', memory_mb: 128 }
const appBody = { kind: 'node', version: '22.5.1', name: 'demo', path: '/api', args: ['server.js'], env: { APP_MODE: 'test' } } as const
const appView = { id: appId, kind: appBody.kind, version: appBody.version, root: 'apps/demo', path: appBody.path, status: 'running' }

test('the client manages apps, logs and Redis for the selected site', async () => {
  const requests: Request[] = []
  const replies = [
    { runtimes: [{ kind: 'node', version: '22.5.1' }], redis_available: true },
    { apps: [], redis_enabled: true, redis: null },
    appView, appView, appView, appView, appView, { text: 'started' }, redis, null,
  ]
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    if (new URL(request.url).pathname === '/api/auth/csrf') return Response.json({ csrf_token: 'csrf' })
    requests.push(request)
    const reply = replies.shift()
    return reply === null ? new Response(null, { status: 204 }) : Response.json(reply)
  })
  const api = createClientApi(createPanelApi('client', 'https://panel.example.test'))
  const { signal } = new AbortController()
  expect(await api.runtimeInventory(signal)).toMatchObject({ redis_available: true })
  expect(await api.siteRuntime(17, signal)).toMatchObject({ apps: [], redis: null })
  expect(await api.createRuntimeApp(17, { ...appBody, args: [...appBody.args] }, signal)).toEqual(appView)
  for (const operation of ['start', 'stop', 'restart', 'delete'] as const) {
    await api.controlRuntimeApp(17, appId, { operation }, signal)
  }
  expect(await api.runtimeLogs(17, appId, signal)).toEqual({ text: 'started' })
  expect(await api.enableSiteRedis(17, signal)).toEqual(redis)
  await api.disableSiteRedis(17, signal)
  expect(requests.map(({ url, method }) => [method, new URL(url).pathname])).toEqual([
    ['GET', '/api/client/runtimes'], ['GET', site], ['POST', `${site}/apps`],
    ...Array.from({ length: 4 }, () => ['POST', `${site}/apps/${appId}`]),
    ['GET', `${site}/apps/${appId}/logs`], ['POST', `${site}/redis`], ['DELETE', `${site}/redis`],
  ])
  expect(await requests[2].json()).toEqual(appBody)
  for (const request of requests.filter(({ method }) => method !== 'GET')) {
    expect(request.headers.get('X-CSRF-Token')).toBe('csrf')
  }
  expect(requests[1].cache).toBe('no-store')
  expect(requests[7].cache).toBe('no-store')
  expect(requests[8].cache).toBe('no-store')
})

test('the administrator toggles Redis on the admin host', async () => {
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    if (request.url.endsWith('/api/auth/csrf')) return Response.json({ csrf_token: 'admin-csrf' })
    requests.push(request)
    return Response.json({ enabled: request.method === 'PUT', available: true })
  })
  const api = createAdminApi(createPanelApi('admin', 'https://admin.example.test'))
  const { signal } = new AbortController()
  expect(await api.redisSettings(signal)).toEqual({ enabled: false, available: true })
  expect(await api.saveRedisSettings(true, signal)).toEqual({ enabled: true, available: true })
  expect(requests.map(({ url }) => url)).toEqual(Array(2).fill('https://admin.example.test/api/admin/runtime/redis'))
  expect(requests[1].headers.get('X-CSRF-Token')).toBe('admin-csrf')
  expect(await requests[1].json()).toEqual({ enabled: true })
})
