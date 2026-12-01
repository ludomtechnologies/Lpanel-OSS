import { afterEach, expect, test, vi } from 'vitest'

import { createPanelApi } from '../src/shared/api/panel'
import { validJobId, validateLogin } from '../src/shared/validation'

afterEach(() => vi.restoreAllMocks())

test('login and logout each fetch a CSRF token and send it on the same origin', async () => {
  const origin = 'https://panel.example.test'
  const credentials = { identifier: 'client@example.test', password: ' password with spaces ' }
  const user = { role: 'client', id: 1, name: 'Alex', username: null, email: credentials.identifier, email_verified_at: null }
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ csrf_token: 'before-login' }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'login-rotated-token', user }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'before-logout' }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
  const api = createPanelApi('client', origin)

  await expect(api.login(credentials)).resolves.toEqual(user)
  await api.logout()

  const requests = fetchMock.mock.calls.map(([request]) => request as Request)
  expect(requests.map(({ url, method }) => [url, method])).toEqual([
    [`${origin}/api/auth/csrf`, 'GET'],
    [`${origin}/api/auth/login`, 'POST'],
    [`${origin}/api/auth/csrf`, 'GET'],
    [`${origin}/api/auth/logout`, 'POST'],
  ])
  expect(requests.every((request) => request.credentials === 'same-origin' && request.mode === 'same-origin' && request.redirect === 'error')).toBe(true)
  expect(requests[1].headers.get('X-CSRF-Token')).toBe('before-login')
  expect(await requests[1].json()).toEqual(credentials)
  expect(requests[3].headers.get('X-CSRF-Token')).toBe('before-logout')
})

test('a CSRF fetch failure prevents the login request', async () => {
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({}, { status: 403 }))
  const api = createPanelApi('admin', 'https://admin.example.test')

  await expect(api.login({ identifier: 'admin', password: 'secret' })).rejects.toMatchObject({ status: 403 })
  expect(fetchMock).toHaveBeenCalledTimes(1)
})

test.each(['admin', 'client'] as const)('%s uses its own job endpoint', async (role) => {
  const origin = `https://${role}.example.test`
  const id = '9223372036854775807'
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({ status: 'running' }))
  const api = createPanelApi(role, origin)

  await expect(api.job(id, new AbortController().signal)).resolves.toMatchObject({ status: 'running' })
  const request = fetchMock.mock.calls[0][0] as Request
  expect(request.url).toBe(`${origin}/api/${role}/jobs/${id}`)
})

test('job IDs use the API integer range', () => {
  expect(validJobId('1')).toBe(true)
  expect(validJobId('9223372036854775807')).toBe(true)
  expect(validJobId('9223372036854775808')).toBe(false)
  expect(validJobId('0')).toBe(false)
  expect(validJobId('../1')).toBe(false)
})

test('login validation preserves password whitespace and counts Unicode characters', () => {
  expect(validateLogin({ identifier: ' ', password: '' })).toHaveProperty('identifier')
  expect(validateLogin({ identifier: 'admin', password: ' ' })).toEqual({})
  expect(validateLogin({ identifier: 'admin', password: '🔑'.repeat(1024) })).toEqual({})
  expect(validateLogin({ identifier: 'admin', password: '🔑'.repeat(1025) })).toHaveProperty('password')
})
