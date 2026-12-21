// @vitest-environment vue-renderer

import { createPinia } from 'pinia'
import { afterEach, expect, onTestFinished, test, vi } from 'vitest'

import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import SiteImages from '../src/panel/components/SiteImages.vue'
import { renderer, TestNode } from './renderer'

afterEach(() => vi.restoreAllMocks())

test('site image settings show estimates and continue the bounded batch', async () => {
  const writes: unknown[] = []
  const endpoint = '/api/client/sites/42/images'
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const request = input as Request
    const path = new URL(request.url).pathname
    if (path === '/api/auth/csrf') return Response.json({ csrf_token: 'images-token' })
    if (request.method === 'GET' && path === endpoint) return Response.json({ available: true, webp_enabled: false })
    if (path.startsWith('/api/client/jobs/')) {
      return Response.json({
        id: 40 + writes.length, kind: 'site.images', status: 'ok',
        result: { dry_run: true, examined: 3, optimized: 2, saved_bytes: 2048, partial: true, next_offset: 3 },
      })
    }
    expect(path).toBe(endpoint)
    expect(request.headers.get('X-CSRF-Token')).toBe('images-token')
    writes.push(await request.json())
    return Response.json({ job_id: String(40 + writes.length) }, { status: 202 })
  })
  const panel = renderer.createApp(SiteImages, { siteId: 42, active: true })
  panel.provide(panelApiKey, createPanelApi('client', 'https://panel.example.test')).use(createPinia())
  const root = new TestNode('root')
  panel.mount(root)
  onTestFinished(() => panel.unmount())

  await vi.waitFor(() => expect(root.content).toContain('Estimate savings'))
  root.button('Estimate savings').click()
  await vi.waitFor(() => expect(root.content).toContain('2 KiB'))
  expect(root.content).toContain('Results cover part of the site.')
  root.button('Continue image scan').click()
  await vi.waitFor(() => expect(writes).toEqual([
    { dry_run: true, webp: false, offset: 0 },
    { dry_run: true, webp: false, offset: 3 },
  ]))
})
