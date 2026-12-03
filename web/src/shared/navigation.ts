import type { Component } from 'vue'
import type { RouteLocationRaw } from 'vue-router'

export interface Command {
  label: string
  to: RouteLocationRaw
  icon: Component
  action?: boolean
}

export interface NavigationGroup {
  label: string
  items: Command[]
}
