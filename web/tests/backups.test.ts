// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, beforeEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'

import BackupsView from '../src/admin/views/BackupsView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { renderer, TestNode } from './renderer'

beforeEach(() => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test.each(['ftp', 'ftps', 'drive'] as const)('saves a %s backup target and clears its secrets', async (kind) => {
  const location = kind === 'drive'
    ? { kind, client_id: 'panel.apps.googleusercontent.com', folder_id: 'backup-folder' }
    : { kind, prefix: '/archives', host: 'backup.example.test', port: 21, username: 'backups' }
  const credentials = kind === 'drive'
    ? { client_secret: 'oauth-secret', refresh_token: 'refresh-token' }
    : { password: 'transfer-password' }
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    switch (new URL(request.url).pathname) {
      case '/api/admin/backups/schedules':
        return Response.json([])
      case '/api/auth/csrf':
        return Response.json({ csrf_token: 'admin-token' })
      case '/api/admin/backups/target':
        if (request.method === 'GET') return Response.json(null)
        expect(request.method).toBe('PUT')
        expect(request.headers.get('X-CSRF-Token')).toBe('admin-token')
        expect(await request.json()).toEqual({ ...location, ...credentials })
        return Response.json(location)
      default:
        throw new Error(`Unexpected request ${request.url}`)
    }
  })
  const api = createPanelApi('admin', 'https://admin.example.test')
  const app = renderer.createApp(BackupsView).use(createPinia()).provide(panelApiKey, api)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.findAll('select')).toHaveLength(1))
  const [selector] = root.findAll('select')
  selector.selectedIndex = selector.options.findIndex((option) => option.props.value === kind)
  selector.options[selector.selectedIndex].selected = true
  selector.dispatchEvent(new Event('change'))
  await nextTick()

  function field(label: string) {
    const input = root.findAll('label').find((item) => item.content.trim().startsWith(label))?.findAll('input')[0]
    if (!input) throw new Error(`Missing field ${label}`)
    return input
  }

  function enter(label: string, value: string) {
    const input = field(label)
    input.value = value
    input.dispatchEvent(new Event('input'))
  }

  if (kind === 'drive') {
    expect(root.content).toContain('Set up Google Drive access')
    expect(root.content).toContain('In production before obtaining the refresh token')
    expect(root.content).toContain('Testing expire after seven days')
    enter('OAuth client ID', 'panel.apps.googleusercontent.com')
    enter('OAuth client secret', 'oauth-secret')
    enter('OAuth refresh token', 'refresh-token')
    enter('Drive folder ID', 'backup-folder')
  } else {
    expect(Number(field('Port').value)).toBe(21)
    expect(root.content.includes('FTP sends the password')).toBe(kind === 'ftp')
    enter('Destination directory', '/archives')
    enter('Host', 'backup.example.test')
    enter('Username', 'backups')
    enter('Password', 'transfer-password')
  }
  const submit = root.findAll('form')[0].props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.content).toContain(kind === 'drive' ? 'Google Drive is configured.' : 'Uploading to backup.example.test'))
  expect(root.findAll('input').filter(({ props }) => props.type === 'password').every(({ value }) => value === '')).toBe(true)
  expect(fetchMock.mock.calls.filter(([input]) => (input as Request).method === 'PUT')).toHaveLength(1)
})

test('reports Drive authorization failure and saves a replacement token without a secret', async () => {
  vi.useFakeTimers()
  let authorizationFailed = false
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/admin/backups/schedules') return Response.json([])
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'admin-token' })
    if (path === '/api/admin/backups/target') {
      if (request.method === 'PUT') {
        expect(await request.json()).toEqual({
          kind: 'drive', client_id: 'panel.apps.googleusercontent.com',
          folder_id: 'backup-folder', refresh_token: 'replacement-token',
        })
        authorizationFailed = false
      }
      return Response.json({
        kind: 'drive', client_id: 'panel.apps.googleusercontent.com',
        folder_id: 'backup-folder', authorization_failed: authorizationFailed,
      })
    }
    throw new Error(`Unexpected request ${path}`)
  })
  const api = createPanelApi('admin', 'https://admin.example.test')
  const app = renderer.createApp(BackupsView).use(createPinia()).provide(panelApiKey, api)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.content).toContain('Google Drive is configured.'))
  const token = root.findAll('label').find((item) => item.content.includes('OAuth refresh token'))?.findAll('input')[0]
  if (!token) throw new Error('Missing refresh token field')
  token.value = 'replacement-token'
  token.dispatchEvent(new Event('input'))

  authorizationFailed = true
  await vi.advanceTimersByTimeAsync(30_000)
  expect(root.content).toContain('Google Drive authorization failed. Authorize Drive access again')
  expect(root.content).not.toContain('Google Drive is configured.')
  expect(token.value).toBe('replacement-token')
  expect(root.content).toContain('Leave blank to keep the saved secret for this OAuth client.')

  const submit = root.findAll('form')[0].props.onSubmit as (event: Event) => void
  submit(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.content).toContain('Google Drive is configured.'))
  expect(token.value).toBe('')
})
