import { computed, inject, onScopeDispose, type InjectionKey, type Ref } from 'vue'

export const settingsDraftsKey: InjectionKey<Set<Readonly<Ref<boolean>>>> = Symbol('settings drafts')

export function trackSettingsDraft(isDirty: () => boolean) {
  const dirty = computed(isDirty)
  const drafts = inject(settingsDraftsKey, undefined)
  drafts?.add(dirty)
  onScopeDispose(() => drafts?.delete(dirty))
  return dirty
}

export function settingsRead<T>(load: (signal: globalThis.AbortSignal) => Promise<T>) {
  return (signal: globalThis.AbortSignal) => load(globalThis.AbortSignal.any([signal, globalThis.AbortSignal.timeout(12_000)]))
}
