import type { Component } from 'vue'
import type { RouteLocationRaw } from 'vue-router'

export interface Command {
  label: string
  to: RouteLocationRaw
  icon: Component
  action?: boolean
  keywords?: string
  context?: string
}

export interface NavigationItem extends Command {
  name: string
  badge?: string
}

export interface NavigationGroup {
  label: string
  items: NavigationItem[]
}
