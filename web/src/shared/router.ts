import type { Component } from 'vue'
import { createRouter, type Router, type RouterHistory } from 'vue-router'

import type { PanelApi } from './api/panel'
import JobProgress from './components/JobProgress.vue'
import PanelHome from './components/PanelHome.vue'
import type { useSessionStore } from './session'

export function createPanelRouter(
  history: RouterHistory,
  login: Component,
  api: PanelApi,
  session: ReturnType<typeof useSessionStore>,
  home: Component = PanelHome,
) {
  const router = createRouter({
    history,
    routes: [
      { path: '/', name: 'home', component: home },
      { path: '/login', name: 'login', component: login },
      {
        path: '/jobs/:id(\\d+)',
        name: 'job',
        component: JobProgress,
        props: (route) => ({ jobId: String(route.params.id), loadJob: api.job }),
      },
      { path: '/:pathMatch(.*)*', redirect: { name: 'home' } },
    ],
  })

  router.beforeEach(async (to) => {
    if (to.name === 'login' || await session.restore(api)) return true
    return { name: 'login', query: { next: to.fullPath }, replace: true }
  })

  return router
}

export function loginDestination(router: Router, next: unknown) {
  if (typeof next === 'string' && /^\/(?![/\\])/.test(next)) {
    const { name, params, query, hash } = router.resolve(next)
    if (name && name !== 'login') return { name, params, query, hash }
  }
  return { name: 'home' }
}
