// @vitest-environment vue-renderer

import { afterEach, expect, onTestFinished, test, vi } from 'vitest'

import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import TrafficView from '../src/shared/views/TrafficView.vue'
import { renderer, TestNode } from './renderer'

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test.each(['admin', 'client'] as const)('%s selects sites and months and sees traffic totals and rankings', async (role) => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const count = { hits: 12, pages: 8, visits: 6, bytes: 2048 }
  const path = `/api/${role}/traffic/sites`
  const id = '9007199254740993'
  const requested: URL[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = new URL((input as Request).url)
    requested.push(url)
    if (url.pathname === path) {
      return Response.json({ items: [
        { id, domain: 'first.example.test' },
        { id: '3', domain: 'second.example.test' },
      ], next_before_id: null })
    }
    return Response.json({
      month: url.searchParams.get('month'), collected_at: 1796202000, totals: count, unique_visitors: 4,
      visits_approximate: false, days: { '1': count }, top_pages: [{ label: '/<example>', count: 7 }],
      referrers: [{ label: 'https://search.example.test', count: 3 }], user_agents: [{ label: 'Browser', count: 6 }],
      countries: url.pathname.endsWith(id) ? [{ label: 'US', count: 9 }] : null, statuses: { '200': 12 },
    })
  })
  const app = renderer.createApp(TrafficView)
  app.provide(panelApiKey, createPanelApi(role, 'https://panel.example.test'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())

  await vi.waitFor(() => expect(root.content).toContain('Countries'))
  expect(requested.at(-1)?.pathname).toBe(`${path}/${id}`)
  expect(root.content).toContain('Estimated unique visitors')
  expect(root.content).toContain('2 KiB')
  expect(root.content).toContain('/<example>')
  expect(root.content).toContain('HTTP status codes')

  const [siteSelect, monthSelect, metricSelect] = root.findAll('select')
  const choose = (select: TestNode, value: string) => {
    for (const option of select.options) option.selected = option.value === value
    select.dispatchEvent(new Event('change'))
  }
  choose(metricSelect, 'visits')
  await vi.waitFor(() => expect(root.findAll('figure')[0]?.props['aria-label']).toContain('Daily visits'))

  const month = monthSelect.options[1].value
  choose(monthSelect, month)
  await vi.waitFor(() => expect(requested.at(-1)?.searchParams.get('month')).toBe(month))
  choose(siteSelect, '3')
  await vi.waitFor(() => expect(requested.at(-1)?.pathname).toBe(`${path}/3`))
  await vi.waitFor(() => expect(root.content).not.toContain('Countries'))
})
