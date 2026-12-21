import { createPinia } from 'pinia'
import { createApp, h, provide, type Component } from 'vue'
import { createWebHistory, START_LOCATION, type RouteRecordRaw } from 'vue-router'

import { createPanelApi, panelApiKey, responseData, type PanelRole } from './api/panel'
import { panelBrandingKey } from './branding'
import { followLocale, i18n, t } from './i18n'
import { useResource } from './resource'
import { createPanelRouter } from './router'
import { useSessionStore } from './session'
import './panel.css'
import './shell.css'

export function mountPanel(root: Component, login: Component, role: PanelRole, sections?: RouteRecordRaw[], jobView?: Component) {
  const pinia = createPinia()
  const api = createPanelApi(role)
  const session = useSessionStore(pinia)
  const app = createApp({
    setup() {
      const branding = useResource(async (signal) => responseData(
        await api.client.GET('/api/public/site', { cache: 'no-store', signal }),
      ), t('couldNotLoadBranding'), { keepDataOnError: true })
      provide(panelBrandingKey, branding)
      followLocale(() => session.user?.locale ?? branding.data.value?.default_locale)
      return () => h(root)
    },
  })
  app.provide(panelApiKey, api)
  app.use(pinia)
  app.use(i18n)
  const router = createPanelRouter(createWebHistory(), login, api, session, sections, jobView)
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
