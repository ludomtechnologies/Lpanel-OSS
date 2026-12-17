// @vitest-environment vue-renderer

import { afterEach, expect, onTestFinished, test, vi } from 'vitest'
import { nextTick } from 'vue'
import { createPinia } from 'pinia'

import { sendTerminalInput, terminalSize, terminalUrl } from '../src/panel/terminal'
import TerminalView from '../src/panel/views/TerminalView.vue'
import { createPanelApi, panelApiKey } from '../src/shared/api/panel'
import { renderer, TestNode } from './renderer'

vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    loadAddon = vi.fn()
    open = vi.fn()
    parser = { registerOscHandler: vi.fn() }
    onData = vi.fn()
    onBinary = vi.fn()
    onResize = vi.fn()
    blur = vi.fn()
    dispose = vi.fn()
  },
}))
vi.mock('@xterm/addon-fit', () => ({ FitAddon: class {} }))

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  vi.useRealTimers()
})

test('terminal connects to a same-origin WSS endpoint without credentials in the URL', () => {
  expect(terminalUrl('https://panel.example.test', '123')).toBe('wss://panel.example.test/api/client/terminal/123')
  expect(() => terminalUrl('http://panel.example.test', '123')).toThrow('requires HTTPS')
})

test('terminal sends bounded binary input and stops when the socket backs up', () => {
  vi.stubGlobal('WebSocket', { OPEN: 1 })
  try {
    const data = new Uint8Array(16 * 1024 + 1).fill(255)
    const socket = { bufferedAmount: 0, readyState: 1, send: vi.fn(), close: vi.fn() }
    sendTerminalInput(socket as unknown as WebSocket, data)
    expect(socket.send.mock.calls.map(([frame]) => frame.length)).toEqual([16 * 1024 + 1, 2])
    expect(socket.send.mock.calls[1][0]).toEqual(new Uint8Array([0, 255]))
    socket.bufferedAmount = 256 * 1024
    sendTerminalInput(socket as unknown as WebSocket, data)
    expect(socket.send).toHaveBeenCalledTimes(2)
    expect(socket.close).toHaveBeenCalledWith(4001, expect.any(String))
  } finally {
    vi.unstubAllGlobals()
  }
})

test('terminal resize frames encode bounded column and row counts', () => {
  expect(Array.from(terminalSize(80, 24))).toEqual([1, 0, 80, 0, 24])
  expect(Array.from(terminalSize(900, 0))).toEqual([1, 2, 0, 0, 1])
})

test('the browser displays the rate-limit reason and waits for another click', async () => {
  const origin = 'https://panel.example.test'
  vi.stubGlobal('window', { location: { origin } })
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
  const socket = { onclose: vi.fn<(event: { code: number; reason: string }) => void>() }
  const connect = vi.fn(function () { return socket })
  vi.stubGlobal('WebSocket', connect)
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    if ((input as Request).url.endsWith('/api/client/ssh/1/php')) return Response.json({ versions: ['8.5', '8.6'], selected_version: '8.6', effective_version: '8.6' })
    if ((input as Request).url.endsWith('/api/auth/csrf')) return Response.json({ csrf_token: 'csrf' })
    return Response.json({ accounts: [{ id: '1', username: 'alice', enabled: true, available: true }] })
  })
  const root = new TestNode('root')
  const app = renderer.createApp(TerminalView)
  app.provide(panelApiKey, createPanelApi('client', origin)).use(createPinia()).mount(root)
  onTestFinished(() => app.unmount())
  await vi.waitFor(() => expect(root.button('Connect').props.disabled).toBe(false))
  root.button('Connect').click()
  await vi.waitFor(() => expect(connect).toHaveBeenCalledTimes(1))

  vi.useFakeTimers()
  const reason = 'Too many terminal opens. Wait before trying again.'
  socket.onclose({ code: 4429, reason })
  await nextTick()
  expect(root.findAll('p').find((node) => node.props.role === 'status')?.content).toBe(reason)
  expect(root.button('Connect').props.disabled).toBe(false)
  await vi.advanceTimersByTimeAsync(60_000)
  expect(connect).toHaveBeenCalledTimes(1)
})
