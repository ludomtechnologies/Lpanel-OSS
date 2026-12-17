import { useResource as useSharedResource } from '../shared/resource'
import { settingsRead } from './settings-form'

export { formatDate, useAction, useResource } from '../shared/resource'

export function useSettingsResource<T>(load: (signal: AbortSignal) => Promise<T>, fallback: string) {
  return useSharedResource(settingsRead(load), fallback)
}

export function splitLines(value: string) {
  return value.split('\n').map((line) => line.trim()).filter(Boolean)
}
