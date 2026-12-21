// @vitest-environment vue-renderer

import { afterEach, expect, onTestFinished, test, vi } from 'vitest'

import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import SiteErrorLogs from '../src/shared/views/SiteErrorLogs.vue'
import { renderer, TestNode } from './renderer'

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

test.each(['admin', 'client'] as const)('%s can select, filter and download a site log', async (role) => {
  vi.stubGlobal('Document', class {})
  vi.stubGlobal('ShadowRoot', class {})
  const requests: URL[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    requests.push(new URL((input as Request).url))
    return Response.json({
      entries: [{ level: 'warn', text: '<script>inert</script>' }],
      limited: true,
    })
  })

  const siteId = '9007199254740993'
  const app = renderer.createApp(SiteErrorLogs, { siteId })
  app.provide(panelApiKey, createPanelApi(role, 'https://panel.example.test'))
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  const path = `/api/${role}/sites/${siteId}/error-logs`
  await vi.waitFor(() => expect(root.content).toContain('<script>inert</script>'))
  expect(root.findAll('script')).toHaveLength(0)
  expect(requests[0].pathname).toBe(path)

  const [source, size, level] = root.findAll('select')
  const choose = (select: TestNode, value: string) => {
    for (const option of select.options) option.selected = option.value === value
    select.dispatchEvent(new Event('change'))
  }
  choose(source, 'php')
  choose(size, '128')
  choose(level, 'warn')
  const search = root.findAll('input')[0]
  search.value = 'inert'
  search.dispatchEvent(new Event('input'))
  root.findAll('form')[0].dispatchEvent(new Event('submit', { cancelable: true }))

  await vi.waitFor(() => {
    expect(requests.at(-1)?.searchParams.get('level')).toBe('warn')
    expect(requests.at(-1)?.searchParams.get('search')).toBe('inert')
  })
  expect(root.findAll('a')[0].props.href).toBe(`${path}/download?source=php&kib=128`)
})
