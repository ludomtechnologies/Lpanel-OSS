import { computed, onMounted, onScopeDispose, ref, watch } from 'vue'

type ThemePreference = 'light' | 'dark' | 'system'
const themeKey = 'lpanel.theme'
const darkQuery = '(prefers-color-scheme: dark)'
type TableDensity = 'comfortable' | 'compact'
const densityKey = 'lpanel.table-density'
const tableDensity = ref<TableDensity>()

function readPreference(key: string) {
  if (!globalThis.document) return null
  try {
    return globalThis.localStorage?.getItem(key)
  } catch {
    return null
  }
}

function writePreference(key: string, value: string) {
  try {
    globalThis.localStorage?.setItem(key, value)
  } catch {
    // Preferences still work for this visit when storage is unavailable.
  }
}

function themePreference(value: string | null | undefined): ThemePreference {
  return value === 'light' || value === 'dark' ? value : 'system'
}

export function useTheme() {
  const preference = ref(themePreference(readPreference(themeKey)))
  const media = globalThis.matchMedia?.(darkQuery)
  const root = globalThis.document?.documentElement

  function applyTheme() {
    if (!root) return
    root.dataset.theme = preference.value === 'system'
      ? (media?.matches ? 'dark' : 'light')
      : preference.value
  }

  function syncTheme(event: StorageEvent) {
    if (event.key === themeKey || event.key === null) {
      preference.value = themePreference(readPreference(themeKey))
    }
  }

  watch(preference, applyTheme)
  onMounted(() => {
    applyTheme()
    media?.addEventListener('change', applyTheme)
    globalThis.addEventListener?.('storage', syncTheme)
  })
  onScopeDispose(() => {
    media?.removeEventListener('change', applyTheme)
    globalThis.removeEventListener?.('storage', syncTheme)
  })
  return computed({
    get: () => preference.value,
    set(value: ThemePreference) {
      preference.value = value
      writePreference(themeKey, value)
    },
  })
}

export function useSidebarPreference(userKey: () => string | null) {
  const collapsed = ref(false)
  const storageKey = () => {
    const user = userKey()
    return user === null ? null : `lpanel.sidebar.${user}`
  }
  watch(storageKey, (key) => {
    collapsed.value = key !== null && readPreference(key) === 'collapsed'
  }, { immediate: true })

  function toggleSidebar() {
    collapsed.value = !collapsed.value
    const key = storageKey()
    if (key !== null) writePreference(key, collapsed.value ? 'collapsed' : 'expanded')
  }

  return { collapsed, toggleSidebar }
}

export function useTableDensity() {
  tableDensity.value ??= readPreference(densityKey) === 'compact' ? 'compact' : 'comfortable'
  return computed({
    get: () => tableDensity.value ?? 'comfortable',
    set(value: TableDensity) {
      tableDensity.value = value
      writePreference(densityKey, value)
    },
  })
}

export function useNavigationPreference(userKey: () => string | null, activeGroup: () => string | undefined, activePath: () => string, expandedByDefault: boolean) {
  const choices = ref<Record<string, boolean>>({})
  const storageKey = () => {
    const user = userKey()
    return user === null ? null : `lpanel.navigation.${user}`
  }
  watch(storageKey, (key) => {
    choices.value = {}
    if (!key) return
    try {
      const stored: unknown = JSON.parse(readPreference(key) ?? '{}')
      if (stored && typeof stored === 'object') {
        choices.value = Object.fromEntries(Object.entries(stored).filter(([, value]) => typeof value === 'boolean'))
      }
    } catch {
      // Use default expansion when stored preferences cannot be read.
    }
  }, { immediate: true })

  const opened = ref<string>()
  watch([storageKey, activeGroup, activePath], ([, group]) => { opened.value = group }, { immediate: true })

  function expanded(label: string) {
    return opened.value === label || (Object.hasOwn(choices.value, label) ? choices.value[label] : expandedByDefault)
  }

  function setExpanded(label: string, value: boolean) {
    if (!value && opened.value === label) opened.value = undefined
    choices.value = { ...choices.value, [label]: value }
    const key = storageKey()
    if (key) writePreference(key, JSON.stringify(choices.value))
  }

  return { expanded, setExpanded }
}
