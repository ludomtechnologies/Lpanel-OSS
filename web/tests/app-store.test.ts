// @vitest-environment vue-renderer

import { afterEach, expect, onTestFinished, test, vi } from 'vitest'

import AppStore from '../src/admin/views/AppStore.vue'
import { i18n, loadLocale } from '../src/shared/i18n'
import { mountAdminTerminal } from './terminal-fixture'

const image = `docker.io/library/ghost@sha256:${'a'.repeat(64)}`
const entry = { app: 'ghost', name: 'Ghost', version: '6.85.0', image, backup: false, logs_available: false }
const deployment = { domain: 'blog.example.test', image, running: true, active: true, expires_at: 2_000_000_000, setup_required: true, volume_mib: 1536 }

afterEach(() => {
  i18n.global.locale.value = 'en'
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test.each([
  ['install', 'Install', 'installNamedApp'],
  ['stop', 'Stop', 'stopNamedApp'],
  ['start', 'Start', 'startNamedApp'],
  ['update', 'Update', 'updateNamedApp'],
  ['backup', 'Back up', 'backUpApp'],
  ['publish', 'Make public', 'makeNamedAppPublic'],
  ['remove', 'Remove', 'removeNamedApp'],
] as const)('localizes the terminal title for %s', async (action, button, titleKey) => {
  await loadLocale('en-GB')
  const original = i18n.global.getLocaleMessage('en-GB')
  const english = i18n.global.getLocaleMessage('en')!
  i18n.global.setLocaleMessage('en-GB', { ...original, [titleKey]: english.nameSetupCredentials })
  onTestFinished(() => i18n.global.setLocaleMessage('en-GB', original))
  i18n.global.locale.value = 'en-GB'

  const installed = action === 'install' ? null : {
    ...deployment, active: action !== 'start', image: action === 'update' ? 'older-image' : image,
  }
  const state = { enabled: true, entries: [{ ...entry, installed }] }
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json(state))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'store-token' }))
    .mockResolvedValueOnce(Response.json({ job_id: '48' }, { status: 202 }))
    .mockResolvedValueOnce(Response.json({ id: '48', kind: 'app_store.change', status: 'ok', result: null }))
    .mockResolvedValueOnce(Response.json(state))
  const root = await mountAdminTerminal(AppStore, '/app-store')
  await vi.waitFor(() => expect(root.content).toContain(button))

  if (action === 'install') {
    const input = root.findAll('input').find(node => node.props['aria-label'] === 'Domain for Ghost')!
    input.value = 'blog.example.test'
    input.dispatchEvent(new Event('input'))
    const form = root.findAll('form').find(node => node.content.includes(button))!
    ;(form.props.onSubmit as (event: Event) => void)(new Event('submit', { cancelable: true }))
  } else {
    root.button(button).click()
    if (action === 'publish' || action === 'remove') {
      await vi.waitFor(() => expect(root.content).toContain('Ghost setup credentials'))
      const confirmForm = root.findAll('form').find(node => node.content.includes(button))!
      ;(confirmForm.props.onSubmit as (event: Event) => void)(new Event('submit', { cancelable: true }))
    }
  }

  await vi.waitFor(() => {
    const heading = root.findAll('h2').find(node => node.parent?.props.class === 'terminal-titlebar')
    expect(heading?.content).toBe('Ghost setup credentials')
  })
  expect(await (fetchMock.mock.calls[2][0] as Request).json()).toMatchObject({ action, app: 'ghost' })
})

test('enables the optional component and tracks the job', async () => {
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ enabled: false, entries: [{ ...entry, installed: null }] }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'store-token' }))
    .mockResolvedValueOnce(Response.json({ job_id: '45' }, { status: 202 }))
    .mockResolvedValueOnce(Response.json({ id: '45', kind: 'app_store.change', status: 'ok', result: null }))
    .mockResolvedValueOnce(Response.json({ enabled: true, entries: [{ ...entry, installed: null }] }))
  const root = await mountAdminTerminal(AppStore, '/app-store')
  await vi.waitFor(() => expect(root.content).toContain('Enable app store'))
  root.button('Enable app store').click()
  await vi.waitFor(() => expect(root.content).toContain('Install'))
  const request = fetchMock.mock.calls[2][0] as Request
  expect(request.headers.get('X-CSRF-Token')).toBe('store-token')
  expect(await request.json()).toEqual({ action: 'enable' })
})

test('installs on the selected domain and displays setup credentials and literal logs', async () => {
  vi.stubGlobal('location', new URL('https://admin.example.test:8443'))
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ enabled: true, entries: [{ ...entry, installed: null }] }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'store-token' }))
    .mockResolvedValueOnce(Response.json({ job_id: '46' }, { status: 202 }))
    .mockResolvedValueOnce(Response.json({ id: '46', kind: 'app_store.change', status: 'ok', result: null }))
    .mockResolvedValueOnce(Response.json({ enabled: true, entries: [{ ...entry, installed: deployment }] }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'setup-token' }))
    .mockResolvedValueOnce(Response.json({ username: 'setup', password: 'fixture-password' }))
    .mockResolvedValueOnce(Response.json({ text: '<b>literal log</b>' }))
  const root = await mountAdminTerminal(AppStore, '/app-store')
  await vi.waitFor(() => expect(root.content).toContain('Install'))
  const input = root.findAll('input').find((node) => node.props['aria-label'] === 'Domain for Ghost')!
  input.value = 'blog.example.test'
  input.dispatchEvent(new Event('input'))
  const volume = root.findAll('input').find((node) => node.props.type === 'number')!
  volume.value = '1536'
  volume.dispatchEvent(new Event('input'))
  const form = root.findAll('form').find((node) => node.content.includes('Install'))!
  ;(form.props.onSubmit as (event: Event) => void)(new Event('submit', { cancelable: true }))
  await vi.waitFor(() => expect(root.content).toContain('Setup protected'))
  const request = fetchMock.mock.calls[2][0] as Request
  expect(await request.json()).toEqual({ action: 'install', app: 'ghost', domain: 'blog.example.test', volume_mib: 1536 })
  expect(root.findAll('a').some((link) => link.props.href === 'https://blog.example.test')).toBe(true)
  root.button('Setup credentials').click()
  await vi.waitFor(() => expect(root.content).toContain('fixture-password'))
  const setupRequest = fetchMock.mock.calls[6][0] as Request
  expect(new URL(setupRequest.url).pathname).toBe('/api/admin/app-store/ghost/setup')
  expect(setupRequest.headers.get('X-CSRF-Token')).toBe('setup-token')
  root.button('Hide credentials').click()
  root.button('Logs').click()
  await vi.waitFor(() => expect(root.content).toContain('<b>literal log</b>'))
  expect(root.content).not.toContain('fixture-password')
})

test('can stop an unavailable deployment and tracks the stop', async () => {
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ enabled: true, entries: [{ ...entry, installed: { ...deployment, active: false } }] }))
    .mockResolvedValueOnce(Response.json({ csrf_token: 'store-token' }))
    .mockResolvedValueOnce(Response.json({ job_id: '47' }, { status: 202 }))
    .mockResolvedValueOnce(Response.json({ id: '47', kind: 'app_store.change', status: 'ok', result: null }))
    .mockResolvedValueOnce(Response.json({ enabled: true, entries: [{ ...entry, installed: { ...deployment, running: false, active: false } }] }))
  const root = await mountAdminTerminal(AppStore, '/app-store')
  await vi.waitFor(() => expect(root.content).toContain('Unavailable'))
  root.button('Stop').click()
  await vi.waitFor(() => expect(root.content).toContain('Stopped'))
  expect(await (fetchMock.mock.calls[2][0] as Request).json()).toEqual({ action: 'stop', app: 'ghost' })
})

test('shows logs for a failed first install', async () => {
  const fetchMock = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ enabled: true, entries: [{ ...entry, logs_available: true, installed: null }] }))
    .mockResolvedValueOnce(Response.json({ text: 'App did not start' }))
  const root = await mountAdminTerminal(AppStore, '/app-store')
  await vi.waitFor(() => expect(root.content).toContain('Logs'))
  root.button('Logs').click()
  await vi.waitFor(() => expect(root.content).toContain('App did not start'))
  expect(new URL((fetchMock.mock.calls[1][0] as Request).url).pathname).toBe('/api/admin/app-store/ghost/logs')
})
