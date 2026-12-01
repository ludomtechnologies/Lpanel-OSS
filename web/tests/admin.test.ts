import { afterEach, expect, test, vi } from 'vitest'

import { createAdminApi, type AdminSchema } from '../src/admin/api'
import { boundedRequest, waitForUpdate } from '../src/admin/update'
import { createPanelApi } from '../src/shared/api/panel'

const origin = 'https://admin.example.test'
const baseline: AdminSchema['UpdateStatus'] = {
  current: '1.0.0', latest: '1.0.1', state: 'available', message: 'Update available',
  channel: 'stable', auto_update: false, checked_at: '2026-12-01T10:00:00Z',
}
const updating = { ...baseline, state: 'updating', message: 'Activating 1.0.1' }
const committed = { ...baseline, state: 'updated', current: '1.0.1', message: 'Updated from 1.0.0' }

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test('a reordered plan list is saved in a single CSRF-protected request', async () => {
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
  const api = createAdminApi(createPanelApi('admin', origin))

  await api.reorderPlans([3, 1, 2])

  const [csrf, save] = fetchMock.mock.calls.map(([request]) => request as Request)
  expect(csrf.url).toBe(`${origin}/api/auth/csrf`)
  expect(save.url).toBe(`${origin}/api/admin/plans/order`)
  expect(save.method).toBe('PUT')
  expect(save.headers.get('X-CSRF-Token')).toBe('admin-token')
  expect(await save.json()).toEqual({ ids: [3, 1, 2] })
})

test('database password reset uses only the one-time response and skips the cache', async () => {
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ csrf_token: 'admin-token' }))
    .mockResolvedValueOnce(Response.json({ password: 'generated-test-password' }))
  const api = createAdminApi(createPanelApi('admin', origin))

  const result = await api.resetDatabasePassword(42, new AbortController().signal)
  expect(result.password).toBe('generated-test-password')
  expect(fetchMock).toHaveBeenCalledTimes(2)
  const reset = fetchMock.mock.calls[1][0] as Request
  expect(reset.url).toBe(`${origin}/api/admin/databases/42/reset-password`)
  expect(reset.cache).toBe('no-store')
  expect(await reset.text()).toBe('')
})

test('update polling waits for activation to commit even after the new release serves health checks', async () => {
  vi.useFakeTimers()
  const health = vi.fn()
    .mockResolvedValueOnce({ status: 'ok', version: '1.0.0' })
    .mockRejectedValueOnce(new Error('Panel is restarting'))
    .mockResolvedValue({ status: 'ok', version: '1.0.1' })
  const updates = vi.fn().mockResolvedValue(updating)
  const progress = vi.fn()
  const finished = vi.fn()
  const done = waitForUpdate({ health, updates }, baseline.current, baseline, new AbortController().signal, progress)
  void done.then(finished)

  await vi.advanceTimersByTimeAsync(4_000)
  expect(health).toHaveBeenCalledTimes(3)
  expect(finished).not.toHaveBeenCalled()
  expect(progress).toHaveBeenCalledWith(updating.message)
  expect(progress).toHaveBeenCalledWith('Waiting for the panel to reconnect…')

  updates.mockResolvedValue(committed)
  await vi.advanceTimersByTimeAsync(2_000)
  await expect(done).resolves.toEqual({ state: 'updated', version: '1.0.1' })
})

test('update polling reports rollback after seeing the provisional new release', async () => {
  vi.useFakeTimers()
  const health = vi.fn().mockResolvedValueOnce({ status: 'ok', version: '1.0.1' })
    .mockResolvedValue({ status: 'ok', version: '1.0.0' })
  const updates = vi.fn().mockResolvedValueOnce(updating)
    .mockResolvedValue({ ...baseline, state: 'failed', message: 'Activation rolled back' })
  const done = waitForUpdate({ health, updates }, baseline.current, baseline, new AbortController().signal, vi.fn())

  await vi.advanceTimersByTimeAsync(2_000)
  await expect(done).resolves.toEqual({ state: 'finished', message: 'Activation rolled back' })
})

test.each([
  ['missing updater status', null, '1.0.1'],
  ['a different healthy release', committed, '1.0.2'],
  ['a commit for the already running release', { ...committed, current: '1.0.0', latest: '1.0.0' }, '1.0.0'],
  ['a status that refers to two releases', { ...committed, latest: '1.0.2' }, '1.0.1'],
] as const)('update polling keeps waiting with %s', async (_reason, status, version) => {
  vi.useFakeTimers()
  const health = vi.fn().mockResolvedValueOnce({ status: 'ok', version })
    .mockResolvedValue({ status: 'ok', version: '1.0.1' })
  const updates = status ? vi.fn().mockResolvedValueOnce(status) : vi.fn().mockRejectedValueOnce(new Error('Unavailable'))
  updates.mockResolvedValue(committed)
  const finished = vi.fn()
  const done = waitForUpdate({ health, updates }, baseline.current, baseline, new AbortController().signal, vi.fn())
  void done.then(finished)

  await vi.advanceTimersByTimeAsync(0)
  expect(finished).not.toHaveBeenCalled()
  await vi.advanceTimersByTimeAsync(2_000)
  await expect(done).resolves.toEqual({ state: 'updated', version: '1.0.1' })
})

test('update polling accepts the committed release selected by the updater after the status check', async () => {
  const health = vi.fn().mockResolvedValue({ status: 'ok', version: '1.0.2' })
  const updates = vi.fn().mockResolvedValue({ ...committed, current: '1.0.2', latest: '1.0.2' })
  const done = waitForUpdate({ health, updates }, baseline.current, baseline, new AbortController().signal, vi.fn())

  await expect(done).resolves.toEqual({ state: 'updated', version: '1.0.2' })
})

test('update requests load, time out, and cancel without AbortSignal helpers', async () => {
  vi.useFakeTimers()
  vi.stubGlobal('AbortSignal', class {})
  const parent = new AbortController()
  const load = (signal: AbortSignal) => new Promise((_resolve, reject) => {
    signal.addEventListener('abort', () => reject(signal.reason), { once: true })
  })

  await expect(boundedRequest(parent.signal, async () => baseline)).resolves.toEqual(baseline)
  expect(vi.getTimerCount()).toBe(0)

  const timedOut = expect(boundedRequest(parent.signal, load)).rejects.toHaveProperty('name', 'AbortError')
  await vi.advanceTimersByTimeAsync(10_000)
  await timedOut
  expect(parent.signal.aborted).toBe(false)

  const cancelled = expect(boundedRequest(parent.signal, load)).rejects.toHaveProperty('name', 'AbortError')
  parent.abort()
  await cancelled
  await expect(boundedRequest(parent.signal, async (signal) => signal.aborted)).resolves.toBe(true)
  expect(vi.getTimerCount()).toBe(0)
})
