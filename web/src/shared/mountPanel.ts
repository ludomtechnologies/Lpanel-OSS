import { createPinia } from 'pinia'
import { createApp, type Component } from 'vue'
import { createWebHistory, type RouteRecordRaw } from 'vue-router'

import { createPanelApi, panelApiKey, type PanelRole } from './api/panel'
import { createPanelRouter } from './router'
import { useSessionStore } from './session'
import './panel.css'
import './shell.css'

export function mountPanel(root: Component, login: Component, role: PanelRole, sections?: RouteRecordRaw[], jobView?: Component) {
  const app = createApp(root)
  const pinia = createPinia()
  const api = createPanelApi(role)
  app.provide(panelApiKey, api)
  app.use(pinia)
  app.use(createPanelRouter(createWebHistory(), login, api, useSessionStore(pinia), sections, jobView))
  app.mount('#app')
}
