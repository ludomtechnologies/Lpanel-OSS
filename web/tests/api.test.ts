import { afterEach, expect, test, vi } from 'vitest'

import { createAdminApi, type AdminSchema } from '../src/admin/api'
import { waitForUpdate } from '../src/admin/update'
import { createPanelApi } from '../src/shared/api/panel'
import { validJobId, validateLogin } from '../src/shared/validation'

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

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

const attemptId = 'a'.repeat(32)
const oldVersion = '1.5.0-beta.1'
const newVersion = '1.5.0-beta.2'
const updated: AdminSchema['ManualUpdateStatus'] = {
  attempt_id: attemptId,
  state: 'updated',
  message: `updated from ${oldVersion}`,
  current: newVersion,
  latest: newVersion,
  channel: 'beta',
  auto_update: true,
  checked_at: '2026-12-01T12:00:00Z',
}

test('applying an update gets CSRF and waits for a matching committed result across an API restart', async () => {
  vi.useFakeTimers()
  const origin = 'https://admin.example.test'
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({
      started: true, unit: 'lpanel-update-manual.service', attempt_id: attemptId,
    }, { status: 202 }))
    .mockResolvedValueOnce(new Response(null, { status: 502 }))
    .mockResolvedValueOnce(Response.json({
      current_version: newVersion, status: updated, manual_status: { ...updated, attempt_id: 'b'.repeat(32) },
    }))
    .mockResolvedValueOnce(Response.json({
      current_version: '1.5.0-beta.3', status: updated, manual_status: updated,
    }))
  const api = createAdminApi(createPanelApi('admin', origin))
  const controller = new AbortController()

  const result = await api.applyUpdate(controller.signal)
  expect(result).toMatchObject({ started: true, attempt_id: attemptId })
  const completed = waitForUpdate(api.updates, result.attempt_id, controller.signal)
  await vi.runAllTimersAsync()
  await expect(completed).resolves.toMatchObject({ current_version: '1.5.0-beta.3', manual_status: updated })

  const requests = fetchMock.mock.calls.map(([request]) => request as Request)
  expect(requests.map(({ url, method }) => [url, method])).toEqual([
    [`${origin}/api/auth/csrf`, 'GET'],
    [`${origin}/api/admin/updates/apply`, 'POST'],
    ...Array.from({ length: 3 }, () => [`${origin}/api/admin/updates`, 'GET']),
  ])
  expect(requests[1].headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(requests.slice(2).every(({ cache }) => cache === 'no-store')).toBe(true)
  expect(vi.getTimerCount()).toBe(0)
})

test.each([
  ['rolled_back', 'The update was rolled back.'],
  ['rollback_failed', 'Rollback could not be verified and needs attention.'],
] as const)('polling reports %s after seeing a provisional version', async (state, message) => {
  vi.useFakeTimers()
  const updating = { ...updated, state: 'updating', current: oldVersion }
  const failed = { ...updated, state, current: oldVersion, message }
  const loadUpdates = vi.fn()
    .mockResolvedValueOnce({ current_version: newVersion, status: updating, manual_status: null })
    .mockResolvedValueOnce({ current_version: oldVersion, status: failed, manual_status: failed })
  const completed = waitForUpdate(loadUpdates, attemptId, new AbortController().signal)

  await vi.runAllTimersAsync()
  await expect(completed).resolves.toMatchObject({ current_version: oldVersion, manual_status: failed })
  expect(loadUpdates).toHaveBeenCalledTimes(2)
})

test('a matching up-to-date result completes even when the version stays the same', async () => {
  vi.useFakeTimers()
  const upToDate = { ...updated, state: 'up_to_date', current: oldVersion, latest: oldVersion }
  const loadUpdates = vi.fn().mockResolvedValue({
    current_version: oldVersion, status: upToDate, manual_status: upToDate,
  })
  const completed = waitForUpdate(loadUpdates, attemptId, new AbortController().signal)

  await expect(completed).resolves.toMatchObject({ manual_status: upToDate })
  expect(loadUpdates).toHaveBeenCalledTimes(1)
  expect(vi.getTimerCount()).toBe(0)
})

test('polling times out when a matching terminal result is missing', async () => {
  vi.useFakeTimers()
  const loadUpdates = vi.fn().mockResolvedValue({
    current_version: newVersion, status: updated, manual_status: null,
  })
  const completed = waitForUpdate(loadUpdates, attemptId, new AbortController().signal)

  await vi.advanceTimersByTimeAsync(10 * 60_000)
  await expect(completed).resolves.toBeNull()
  expect(vi.getTimerCount()).toBe(0)
})

test('leaving the admin page stops polling even with a pending status request', async () => {
  vi.useFakeTimers()
  const controller = new AbortController()
  const loadUpdates = vi.fn<(signal: AbortSignal) => Promise<never>>(() => new Promise(() => {}))
  const completed = waitForUpdate(loadUpdates, attemptId, controller.signal)
  controller.abort()

  await expect(completed).resolves.toBeNull()
  expect(loadUpdates.mock.calls[0][0].aborted).toBe(true)
  expect(vi.getTimerCount()).toBe(0)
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
