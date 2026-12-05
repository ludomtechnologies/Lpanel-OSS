import { createPinia } from 'pinia'
import { createApp, type Component } from 'vue'
import { createWebHistory, START_LOCATION, type RouteRecordRaw } from 'vue-router'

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
  const router = createPanelRouter(createWebHistory(), login, api, useSessionStore(pinia), sections, jobView)
  // Routes with their own document policy must receive fresh HTTP headers.
  const documentPolicy = router.resolve(window.location.pathname).meta.documentPolicy
  router.beforeEach((to, from) => {
    if (to.meta.documentPolicy === documentPolicy) return true
    const url = router.resolve(to).href
    if (from === START_LOCATION) window.location.replace(url)
    else window.location.assign(url)
    return false
  })
  app.use(router)
  app.mount('#app')
}
