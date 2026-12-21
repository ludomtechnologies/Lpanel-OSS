import { t } from '../shared/i18n'

export const terminalProtocol = 'lpanel-terminal-v1'
const chunk = 16 * 1024
const maxBuffered = 256 * 1024

export function terminalUrl(origin: string, account: string) {
  const url = new URL(`/api/client/terminal/${encodeURIComponent(account)}`, origin)
  if (url.protocol !== 'https:') throw new Error(t('theWebTerminalRequiresHttps'))
  url.protocol = 'wss:'
  return url.href
}

export function sendTerminalInput(socket: WebSocket, bytes: Uint8Array) {
  for (let offset = 0; offset < bytes.length; offset += chunk) {
    if (socket.readyState !== WebSocket.OPEN) return
    if (socket.bufferedAmount >= maxBuffered) {
      socket.close(4001, t('terminalInputBufferIsFull'))
      return
    }
    const data = bytes.subarray(offset, offset + chunk)
    const frame = new Uint8Array(data.length + 1)
    frame.set(data, 1)
    socket.send(frame)
  }
}

export function terminalSize(cols: number, rows: number) {
  const frame = new Uint8Array([1, 0, 0, 0, 0])
  const view = new DataView(frame.buffer)
  view.setUint16(1, Math.min(512, Math.max(1, cols)))
  view.setUint16(3, Math.min(512, Math.max(1, rows)))
  return frame
}
