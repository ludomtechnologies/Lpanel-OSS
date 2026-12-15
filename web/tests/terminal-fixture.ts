import { createPinia } from 'pinia'
import { onTestFinished } from 'vitest'
import { h, type Component } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import { createAdminApi } from '../src/admin/api'
import { updateProgress } from '../src/admin/update'
import { createPanelApi, panelApiKey, type PanelUser } from '../src/shared/api/panel'
import AppShell from '../src/shared/components/AppShell.vue'
import { useSessionStore } from '../src/shared/session'
import { renderer, TestNode } from './renderer'

export async function mountAdminTerminal(view: Component, path: string) {
  globalThis.sessionStorage?.removeItem('lpanel.terminal-jobs.admin.1')
  const pinia = createPinia()
  useSessionStore(pinia).user = { id: 1, role: 'admin' } as PanelUser
  const api = createPanelApi('admin', 'https://admin.example.test')
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/', name: 'home', component: { render: () => h('h2', 'Home') } },
      { path, name: 'operation', component: view }],
  })
  const loadUpdate = updateProgress(createAdminApi(api).updates)
  const app = renderer.createApp({ render: () => h(AppShell, { title: 'Lpanel', loadUpdate }) })
  app.provide(panelApiKey, api).use(pinia).use(router)
  await router.push(path)
  const root = new TestNode('root')
  app.mount(root)
  onTestFinished(() => app.unmount())
  return root
}
