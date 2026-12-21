import { FileText, Settings2 } from '@lucide/vue'
import { computed, inject, onScopeDispose, provide, shallowReactive, type InjectionKey, type Ref } from 'vue'
import type { LocationQueryRaw, RouteLocationNormalizedLoaded, RouteLocationNamedRaw, RouteMeta, Router } from 'vue-router'

import type { PanelUser } from './api/panel'
import type { Command } from './navigation'
import { panelRouteAllowed } from './route-access'

export type SearchSetting = readonly [label: string, anchor: string, keywords?: string]

declare module 'vue-router' {
  interface RouteMeta {
    keywords?: string
    settings?: readonly SearchSetting[]
    settingsQuery?: (route: RouteLocationNormalizedLoaded) => LocationQueryRaw
  }
}

export function settingCommands(settings: readonly SearchSetting[], context: string, to: RouteLocationNamedRaw): Command[] {
  return settings.map(([label, anchor, keywords]) => ({
    label, to: { ...to, hash: `#${anchor}` }, icon: Settings2, keywords, context,
  }))
}

export function commandKey(command: Command, fullPath: string) {
  return `${fullPath}\n${command.label}`
}

export function panelCommands(router: Router, role: PanelUser['role'], navigation: Command[], contextual: Command[], actions: Command[]) {
  const allowed = (meta: RouteMeta) => meta.public !== true && panelRouteAllowed(meta, role)
  const pages = new Map<string, Command>()
  for (const item of navigation) {
    const route = router.resolve(item.to)
    if (route.name && allowed(route.meta)) pages.set(route.fullPath, item)
  }
  const settings: Command[] = []
  for (const { name, path, meta, redirect, aliasOf } of router.getRoutes()) {
    if (typeof name !== 'string' || typeof meta.label !== 'string' || redirect || aliasOf || path.includes('/:') || !allowed(meta)) continue
    const to = { name }
    const { fullPath } = router.resolve(to)
    const item = pages.get(fullPath)
    const keywords = [meta.keywords, item?.keywords, item?.label, path.replaceAll('/', ' ')].filter(Boolean).join(' ')
    pages.set(fullPath, { label: meta.label, to, icon: item?.icon ?? FileText, keywords })
    settings.push(...settingCommands(meta.settings ?? [], meta.label, { ...to, query: meta.settingsQuery?.(router.currentRoute.value) }))
  }
  const commands = [...pages.values(), ...contextual, ...actions, ...settings]
  const seen = new Set<string>()
  return commands.filter((command) => {
    const route = router.resolve(command.to)
    const key = commandKey(command, route.fullPath)
    if (!route.name || !allowed(route.meta) || seen.has(key)) return false
    seen.add(key)
    return true
  })
}

function normalize(value: string) {
  return value.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim()
}

export function searchCommands(commands: Command[], query: string) {
  const normalized = normalize(query)
  if (!normalized) return commands.filter(({ context }) => !context)
  const words = normalized.split(' ')
  return commands.flatMap((command) => {
    const label = normalize(command.label)
    const searchable = normalize(`${command.label} ${command.context ?? ''} ${command.keywords ?? ''}`)
    if (!words.every((word) => searchable.includes(word))) return []
    const score = label === normalized ? 0 : label.startsWith(normalized) ? 1 : words.every((word) => label.includes(word)) ? 2 : 3
    return [{ command, score }]
  }).sort((a, b) => a.score - b.score).map(({ command }) => command)
}

const contextKey: InjectionKey<(commands: () => Command[]) => void> = Symbol('contextual commands')

export function provideContextCommands(userKey: () => string | null) {
  const sources = shallowReactive(new Set<Readonly<Ref<Command[]>>>())
  provide(contextKey, (commands) => {
    const owner = userKey()
    const source = computed(() => owner && owner === userKey() ? commands() : [])
    sources.add(source)
    onScopeDispose(() => sources.delete(source))
  })
  return computed(() => [...sources].flatMap((source) => source.value))
}

export function useContextCommands(commands: () => Command[]) {
  inject(contextKey, null)?.(commands)
}
