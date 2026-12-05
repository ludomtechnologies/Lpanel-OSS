// @vitest-environment vue-renderer

import { afterEach, expect, onTestFinished, test, vi } from 'vitest'

import { createPanelApi, panelApiKey, type PanelRole } from '../src/shared/api/panel'
import DiskUsageView from '../src/shared/views/DiskUsageView.vue'
import LoginLogsView from '../src/shared/views/LoginLogsView.vue'
import { renderer, TestNode } from './renderer'

afterEach(() => vi.restoreAllMocks())

function mount(view: typeof DiskUsageView | typeof LoginLogsView, role: PanelRole) {
  const app = renderer.createApp(view)
  app.provide(panelApiKey, createPanelApi(role, `https://${role}.example.test`))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return root
}

test.each(['client', 'admin'] as const)('%s disk usage loads the selected account', async (role) => {
  const base = `/api/${role}/disk-usage/accounts`
  const other = '9007199254740993'
  const requests: string[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = new URL((input as Request).url)
    requests.push(url.pathname)
    if (url.pathname === base) return Response.json([{ id: '1', username: 'alice' }, { id: other, username: 'bob' }])
    const scan = {
      total: { bytes: 8192, inodes: 7 },
      measured_at: '2026-12-04T21:42:00Z',
      complete: false,
    }
    if (url.pathname === `${base}/1`) {
      return Response.json(role === 'client' ? {
        ...scan,
        directories_truncated: true,
        directories: [
          { name: 'web', parent: null, usage: { bytes: 4096, inodes: 3 } },
          { name: 'public_html', parent: 0, usage: { bytes: 2048, inodes: 2 } },
        ],
      } : scan)
    }
    if (url.pathname === `${base}/${other}`) return Response.json({ ...scan, total: { bytes: 16384, inodes: 8 } })
    throw new Error(`Unexpected request ${url.pathname}`)
  })
  const root = mount(DiskUsageView, role)
  await vi.waitFor(() => expect(root.content).toContain('8 KiB'))
  expect(root.content).toContain('Partial measurement.')
  if (role === 'client') {
    expect(root.content).toContain('directory listing reached its display limit')
    root.button('web').click()
    await vi.waitFor(() => expect(root.content).toContain('public_html'))
    root.button('Home directory').click()
    await vi.waitFor(() => expect(root.content).not.toContain('public_html'))
    expect(requests).toEqual([base, `${base}/1`])
  } else {
    expect(root.findAll('table')).toHaveLength(0)
  }
  const account = root.findAll('select')[0]!
  account.options.forEach((option) => { option.selected = option.value === other })
  account.dispatchEvent(new Event('change'))
  await vi.waitFor(() => expect(root.content).toContain('16 KiB'))
  expect(requests.at(-1)).toBe(`${base}/${other}`)
})

test.each(['client', 'admin'] as const)('%s login logs display outcomes and page by cursor', async (role) => {
  const base = `/api/${role}/login-logs`
  const cursors: (string | null)[] = []
  const cursor = '9007199254740993'
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = new URL((input as Request).url)
    expect(url.pathname).toBe(base)
    const before = url.searchParams.get('before_id')
    cursors.push(before)
    return Response.json(before ? {
      items: [{ id: '5', principal: 'mailbox@example.test', source: 'mail', occurred_at: '2026-12-04T20:00:00Z', ip: null, success: true, two_factor_used: null }],
      next_before_id: null,
    } : {
      items: [{ id: cursor, principal: 'alice', source: 'panel', occurred_at: '2026-12-04T23:00:00Z', ip: '2001:db8::25', success: false, two_factor_used: false }],
      next_before_id: cursor,
    })
  })
  const root = mount(LoginLogsView, role)
  await vi.waitFor(() => expect(root.content).toContain('2001:db8::25'))
  expect(root.content).toContain('Failed')
  expect(root.content).toContain('Not used')
  root.button('Next').click()
  await vi.waitFor(() => expect(root.content).toContain('mailbox@example.test'))
  expect(root.content).toContain('Succeeded')
  expect(root.content).toContain('Unknown')
  root.button('Previous').click()
  await vi.waitFor(() => expect(root.content).toContain('2001:db8::25'))
  expect(cursors).toEqual([null, cursor, null])
})

test('admin login logs show aggregate counts, time range and throttle scope', async () => {
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(Response.json({
    items: [{
      id: '1', principal: null, source: 'panel', occurred_at: '2026-12-04T23:00:30Z',
      ip: '2001:db8::/64', success: false, two_factor_used: false,
      first_seen_at: '2026-12-04T23:00:00Z', attempt_count: 8, throttle_scope: 'pair',
    }],
    next_before_id: null,
  }))
  const root = mount(LoginLogsView, 'admin')
  await vi.waitFor(() => expect(root.content).toContain('8 attempts'))
  expect(root.content).toContain('2001:db8::/64')
  expect(root.content).toContain('First seen')
  expect(root.content).toContain('Last seen')
  expect(root.content).toContain('IP and sign-in name throttled')
})
