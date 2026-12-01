import { createPinia } from 'pinia'
import { createApp, type Component } from 'vue'
import { createWebHistory } from 'vue-router'

import { createPanelApi, panelApiKey, type PanelRole } from './api/panel'
import { createPanelRouter } from './router'
import { useSessionStore } from './session'
import './styles.css'

export function mountPanel(root: Component, login: Component, role: PanelRole, home?: Component) {
  const app = createApp(root)
  const pinia = createPinia()
  const api = createPanelApi(role)
  app.provide(panelApiKey, api)
  app.use(pinia)
  app.use(createPanelRouter(createWebHistory(), login, api, useSessionStore(pinia), home))
  app.mount('#app')
}
