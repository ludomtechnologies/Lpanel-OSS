import { ApiError } from './api/panel'

export function websiteAddress(value: string) {
  const address = value.trim().toLowerCase()
  if (address.length > 253 || !/^[\p{L}\p{N}\p{M}.-]+$/u.test(address)) return ''
  try {
    const host = new globalThis.URL(`https:${address}`).hostname
    const labels = host.split('.')
    if (host.length > 253 || labels.length < 2 || /^\d+$/.test(labels.at(-1) ?? '')) return ''
    return labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ? host : ''
  } catch {
    return ''
  }
}

export function wizardError(error: unknown, fallback: string, conflict = 'This changed while you were working. Refresh the page and check your choices.') {
  if (!(error instanceof ApiError)) return fallback
  if (error.status === 401) return 'Your session ended. Sign in again and retry.'
  if (error.status === 402) return 'Your hosting provider needs to renew the panel license before you can continue.'
  if (error.status === 429) return 'Too many requests were made. Wait a few minutes and try again.'
  if (error.status === 409) return conflict
  return fallback
}

export function generatedPassword() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
  const random = globalThis.crypto.getRandomValues(new Uint32Array(20))
  return Array.from(random, (value) => alphabet[value % alphabet.length]).join('') + '!a7'
}
