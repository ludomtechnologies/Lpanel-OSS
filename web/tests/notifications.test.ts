// @vitest-environment vue-renderer

import { afterEach, expect, onTestFinished, test, vi } from 'vitest'

import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import NotificationSettings from '../src/shared/views/NotificationSettings.vue'
import { renderer, TestNode } from './renderer'

afterEach(() => vi.restoreAllMocks())

async function mount(role: 'admin' | 'client') {
  const requests: { pathname: string; method: string; body?: unknown }[] = []
  const preferences = {
    email: null, email_default: true, email_address: 'owner@example.test',
    telegram_configured: true, webhook_configured: true,
    events: [
      { kind: 'backup_failed', label: 'Backup failed', default: true, override: null },
      ...(role === 'admin' ? [{ kind: 'service_down', label: 'Service down', default: true, override: null }] : []),
    ],
  }
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const { pathname, searchParams } = new URL(request.url)
    const body: unknown = request.method === 'PUT' ? await request.json() : undefined
    requests.push({ pathname, method: request.method, body })
    if (pathname === '/api/auth/csrf') return Response.json({ csrf_token: 'token' })
    if (pathname.endsWith('/defaults')) return Response.json({ email: true, events: {} })
    if (pathname.endsWith('/deliveries')) return Response.json({
      items: [{
        id: '2', channel: 'webhook', status: 'queued', attempts: 1, kind: 'backup_failed',
        message: searchParams.has('before') ? 'Older backup' : 'Could not create the backup.',
        last_error: 'The destination returned HTTP 503.',
        created_at: '2026-12-18T01:00:00Z', retry_at: '2026-12-18T01:01:00Z',
      }],
      next_before: searchParams.has('before') ? null : '2',
    })
    return Response.json(preferences)
  })
  const app = renderer.createApp(NotificationSettings)
  app.provide(panelApiKey, createPanelApi(role, 'https://panel.example.test'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.content).toContain('owner@example.test'))
  return { root, requests }
}

function submit(form: TestNode) {
  const handler = form.props.onSubmit as (event: Event) => void
  handler(new Event('submit', { cancelable: true }))
}

test('client saves personal settings and opens older delivery entries', async () => {
  const { root, requests } = await mount('client')
  expect(root.content).toContain('My preferences')
  expect(root.content).not.toContain('Panel defaults')
  expect(root.content).not.toContain('Service down')
  expect(root.content).toContain('Retry after')
  expect(root.content).toContain('HTTP 503')
  expect(root.content).toContain('cancels pending webhook deliveries')
  expect(root.content).toContain('X-Lpanel-Signature')

  const removeWebhook = root.findAll('label').find((label) => label.content.includes('Remove webhook credentials'))
  const checkbox = removeWebhook?.findAll('input')[0]
  if (!checkbox) throw new Error('Missing webhook removal control.')
  Object.assign(checkbox, { checked: true })
  checkbox.dispatchEvent(new Event('change'))
  submit(root.findAll('form')[0])
  await vi.waitFor(() => expect(root.content).toContain('Preferences saved.'))
  expect(requests.find(({ method }) => method === 'PUT')).toEqual({
    pathname: '/api/client/notifications', method: 'PUT',
    body: { email: null, events: {}, webhook: null },
  })
  root.button('Older deliveries').click()
  await vi.waitFor(() => expect(root.content).toContain('Older backup'))
})

test('admin can save defaults independently from personal settings', async () => {
  const { root, requests } = await mount('admin')
  expect(root.content).toContain('Panel defaults')
  expect(root.content).toContain('Service down')
  submit(root.findAll('form')[1])
  await vi.waitFor(() => expect(root.content).toContain('Defaults saved.'))
  expect(requests.find(({ method }) => method === 'PUT')).toEqual({
    pathname: '/api/admin/notifications/defaults', method: 'PUT',
    body: { email: true, events: { backup_failed: true, service_down: true } },
  })
})
