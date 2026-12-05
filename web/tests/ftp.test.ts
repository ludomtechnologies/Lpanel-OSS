import { afterEach, expect, test, vi } from 'vitest'

import { createAdminApi } from '../src/admin/api'
import { createClientApi } from '../src/panel/api'
import { clientRoutes } from '../src/panel/routes'
import { createPanelApi } from '../src/shared/api/panel'

afterEach(() => vi.restoreAllMocks())

test('the FTP accounts page targets the selected hosting account and sends CSRF for mutations', async () => {
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    if (request.url.endsWith('/api/auth/csrf')) return Response.json({ csrf_token: 'client-csrf' })
    requests.push(request)
    return request.method === 'DELETE' ? new Response(null, { status: 204 }) : Response.json({})
  })
  const api = createClientApi(createPanelApi('client', 'https://panel.example.test'))
  const { signal } = new AbortController()
  const body = { site_id: 4, password: 'valid-test-password', quota_mb: 25, quota_files: 100, sessions: 2 }
  await api.ftpLogins(2, signal)
  await api.createFtpLogin(2, { ...body, name: 'publish' }, signal)
  await api.updateFtpLogin(2, 'publish', body, signal)
  await api.deleteFtpLogin(2, 'publish', signal)

  const path = '/api/client/accounts/2/ftp'
  expect(requests.map(({ method, url }) => [method, new URL(url).pathname])).toEqual([
    ['GET', path], ['POST', path], ['PUT', `${path}/publish`], ['DELETE', `${path}/publish`],
  ])
  expect(await requests[2].json()).toEqual(body)
  expect(requests.slice(1).every((request) => request.headers.get('X-CSRF-Token') === 'client-csrf')).toBe(true)
  expect(clientRoutes.find(({ name }) => name === 'ftp')?.path).toBe('/ftp')
})

test('the admin tools API queues enable and disable requests on the admin host', async () => {
  const requests: Request[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    if (request.url.endsWith('/api/auth/csrf')) return Response.json({ csrf_token: 'admin-csrf' })
    requests.push(request)
    return Response.json(request.method === 'PUT' ? { job_id: '123' } : { enabled: false })
  })
  const api = createAdminApi(createPanelApi('admin', 'https://admin.example.test'))
  const { signal } = new AbortController()
  expect(await api.ftpSettings(signal)).toMatchObject({ enabled: false })
  expect(await api.setFtpEnabled(true, signal)).toEqual({ job_id: '123' })
  await api.setFtpEnabled(false, signal)

  expect(requests.map(({ url }) => url)).toEqual(Array(3).fill('https://admin.example.test/api/admin/tools/ftp'))
  expect(requests[1].headers.get('X-CSRF-Token')).toBe('admin-csrf')
  expect(await requests[1].json()).toEqual({ enabled: true })
  expect(await requests[2].json()).toEqual({ enabled: false })
})
