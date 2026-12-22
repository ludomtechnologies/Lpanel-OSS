import { useResource } from '../shared/resource'

export { formatDate, useAction, useResource } from '../shared/resource'

export function useSettingsResource<T>(load: (signal: AbortSignal) => Promise<T>, fallback: string | (() => string)) {
  // Match the API's default deadline for an agent RPC.
  return useResource(load, fallback, { timeoutMs: 35_000 })
}

export function splitLines(value: string) {
  return value.split('\n').map((line) => line.trim()).filter(Boolean)
}
