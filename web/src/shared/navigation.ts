import type { Component } from 'vue'
import type { RouteLocationRaw } from 'vue-router'

export type CommandFeature = 'dns' | 'waf'

export interface Command {
  label: string
  to: RouteLocationRaw
  icon: Component
  action?: boolean
  keywords?: string
  context?: string
  site?: boolean
  requires?: CommandFeature
}

export interface NavigationItem extends Command {
  name: string
  badge?: string
}

export interface NavigationGroup {
  label: string
  items: NavigationItem[]
}
